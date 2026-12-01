package dispatcher

import (
	"net"
	"sync/atomic"
	"time"

	xdispatcher "github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"

	"github.com/perfect-panel/ppanel-node/common/counter"

	"github.com/xtls/xray-core/common/buf"
)

var _ buf.TimeoutReader = (*CounterReader)(nil)

type CounterReader struct {
	Reader  buf.TimeoutReader
	Counter *atomic.Int64
	Scope   *counter.TrafficCounter
	Storage *counter.TrafficStorage
}

func (c *CounterReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	return c.count(c.Reader.ReadMultiBufferTimeout(timeout))
}

func (c *CounterReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	return c.count(c.Reader.ReadMultiBuffer())
}

func (c *CounterReader) count(mb buf.MultiBuffer, err error) (buf.MultiBuffer, error) {
	if size := mb.Len(); size > 0 {
		if c.Scope == nil {
			c.Counter.Add(int64(size))
		} else if !c.Scope.Charge(c.Storage, c.Counter, int64(size)) {
			buf.ReleaseMulti(mb)
			return nil, net.ErrClosed
		}
	}
	return mb, err
}

// countedWriter charges the submitted bytes before handoff, as Xray's stats
// writer does. A stopped listener can no longer forward an unbilled buffer.
type countedWriter struct {
	writer  buf.Writer
	scope   *counter.TrafficCounter
	total   *atomic.Int64
	storage *counter.TrafficStorage
}

func newCountedWriter(w buf.Writer, scope *counter.TrafficCounter, storage *counter.TrafficStorage, total *atomic.Int64) buf.Writer {
	if scope.ListenerScoped() {
		return &countedWriter{writer: w, scope: scope, storage: storage, total: total}
	}
	return &xdispatcher.SizeStatWriter{Writer: w, Counter: &counter.XrayTrafficCounter{V: total}}
}

func (c *countedWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if !c.scope.Charge(c.storage, c.total, int64(mb.Len())) {
		buf.ReleaseMulti(mb)
		return net.ErrClosed
	}
	return c.writer.WriteMultiBuffer(mb)
}
func (c *countedWriter) Close() error { return common.Close(c.writer) }
func (c *countedWriter) Interrupt()   { common.Interrupt(c.writer) }
