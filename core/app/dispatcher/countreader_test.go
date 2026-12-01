package dispatcher

import (
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/perfect-panel/ppanel-node/common/counter"

	"github.com/xtls/xray-core/common/buf"
)

type eofReader struct{ timeout time.Duration }

func (r *eofReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	b := buf.New()
	b.Write([]byte("tail"))
	return buf.MultiBuffer{b}, io.EOF
}
func (r *eofReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	r.timeout = timeout
	return r.ReadMultiBuffer()
}

func TestCounterReaderPreservesFinalBytesAndTimeout(t *testing.T) {
	for _, timed := range []bool{false, true} {
		source := &eofReader{}
		count := &atomic.Int64{}
		reader := &CounterReader{Reader: source, Counter: count}
		var mb buf.MultiBuffer
		var err error
		if timed {
			mb, err = reader.ReadMultiBufferTimeout(50 * time.Millisecond)
		} else {
			mb, err = reader.ReadMultiBuffer()
		}
		if err != io.EOF || mb.Len() != 4 || count.Load() != 4 {
			t.Fatalf("final read: bytes=%d count=%d err=%v", mb.Len(), count.Load(), err)
		}
		buf.ReleaseMulti(mb)
		if timed && source.timeout != 50*time.Millisecond {
			t.Fatalf("timeout = %s", source.timeout)
		}
	}
}

func TestSniffingCachePreservesPayloadReturnedWithEOF(t *testing.T) {
	count := &atomic.Int64{}
	reader := &cachedReader{reader: &CounterReader{Reader: &eofReader{}, Counter: count}}
	sniffed := buf.New()
	defer sniffed.Release()
	if err := reader.Cache(sniffed, time.Second); err != io.EOF {
		t.Fatalf("cache error = %v", err)
	}
	mb, err := reader.ReadMultiBuffer()
	defer buf.ReleaseMulti(mb)
	if mb.Len() != 4 || err != io.EOF || count.Load() != 4 {
		t.Fatalf("cached tail: bytes=%d count=%d err=%v", mb.Len(), count.Load(), err)
	}
}

type drainWriter struct{ bytes int32 }

func (w *drainWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.bytes += mb.Len()
	buf.ReleaseMulti(mb)
	return nil
}

func TestRetiredListenerFencesFinalCounterRead(t *testing.T) {
	scope := counter.NewListenerCounter()
	s := scope.GetCounter("user")
	sink := new(drainWriter)
	w := newCountedWriter(sink, scope, s, &s.DownCounter)
	payload := func() buf.MultiBuffer { b := buf.New(); _, _ = b.Write([]byte("1234")); return buf.MultiBuffer{b} }
	if err := w.WriteMultiBuffer(payload()); err != nil {
		t.Fatal(err)
	}
	scope.Stop()
	if got := s.DownCounter.Swap(0); got != 4 {
		t.Fatal("last count", got)
	}
	if err := w.WriteMultiBuffer(payload()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("late write: %v", err)
	}
	reader := &CounterReader{Reader: &eofReader{}, Scope: scope, Storage: s, Counter: &s.UpCounter}
	if mb, err := reader.ReadMultiBuffer(); !errors.Is(err, net.ErrClosed) || mb.Len() != 0 {
		t.Fatal("late read", mb, err)
	}
	if sink.bytes != 4 || s.DownCounter.Load() != 0 || s.UpCounter.Load() != 0 {
		t.Fatal("transferred bytes after final sample")
	}
	scope.Resume()
	if err := w.WriteMultiBuffer(payload()); err != nil || s.DownCounter.Load() != 4 {
		t.Fatal("rollback failed", err)
	}
}

func TestReboundUserKeepsOnlyTheChargedTail(t *testing.T) {
	scope := counter.NewListenerCounter()
	old := scope.GetCounter("email")
	if !scope.Charge(old, &old.UpCounter, 11) {
		t.Fatal("valid grant rejected")
	}
	if up, down := scope.RetireUser("email"); up != 11 || down != 0 {
		t.Fatalf("tail %d/%d", up, down)
	}
	late := counter.UnregisteredStorage()
	if scope.Charge(late, &late.UpCounter, 7) {
		t.Fatal("late dispatch recreated a revoked grant")
	}
	newUser := scope.GetCounter("email")
	if old == newUser || scope.Charge(old, &old.DownCounter, 3) {
		t.Fatal("new grant revived old connection")
	}
	if !scope.Charge(newUser, &newUser.DownCounter, 5) {
		t.Fatal("new grant rejected")
	}
	if up, down := scope.RetireUser("email"); up != 0 || down != 5 {
		t.Fatalf("new tail %d/%d", up, down)
	}
}
