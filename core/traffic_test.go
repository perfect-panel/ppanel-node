package core

import (
	"sync"
	"testing"

	"github.com/perfect-panel/ppanel-node/api/panel"
	"github.com/perfect-panel/ppanel-node/common/counter"
	"github.com/perfect-panel/ppanel-node/common/format"
	"github.com/perfect-panel/ppanel-node/core/app/dispatcher"
)

func TestTrafficDrainPreservesConcurrentWrites(t *testing.T) {
	c := New(nil, nil)
	c.dispatcher = &dispatcher.DefaultDispatcher{}
	c.users.uidMap["user"] = 7
	counts := counter.NewTrafficCounter()
	c.dispatcher.Counter.Store("node", counts)
	storage := counts.GetCounter("user")
	const writers, iterations = 8, 50000
	var wg sync.WaitGroup
	for range writers {
		wg.Go(func() {
			for range iterations {
				storage.UpCounter.Add(1)
				storage.DownCounter.Add(2)
			}
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	var up, down int64
	drain := func() {
		values, err := c.GetUserTrafficSlice("node", 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range values {
			up += value.Upload
			down += value.Download
		}
	}
	for {
		drain()
		select {
		case <-done:
			drain()
			if up != writers*iterations || down != 2*writers*iterations {
				t.Fatalf("lost traffic: up=%d down=%d", up, down)
			}
			return
		default:
		}
	}
}

func TestTrafficBelowThresholdIsRetained(t *testing.T) {
	c := New(nil, nil)
	c.dispatcher = &dispatcher.DefaultDispatcher{}
	c.users.uidMap["user"] = 7
	counts := counter.NewTrafficCounter()
	c.dispatcher.Counter.Store("node", counts)
	counts.Tx("user", 50)
	got, _ := c.GetUserTrafficSlice("node", 100)
	if len(got) != 0 {
		t.Fatal("reported below threshold")
	}
	counts.Tx("user", 60)
	got, _ = c.GetUserTrafficSlice("node", 100)
	if len(got) != 1 || got[0].Upload != 110 {
		t.Fatalf("traffic = %+v", got)
	}
}

// A grant can disappear when its subscription node is rebound, before the
// listener itself is removed. The final bytes still belong to the old SID.
func TestListenerUserRebindReturnsLastDelta(t *testing.T) {
	s, _, _, user, _ := protocolServer(t, "vless")
	const tag = "protocol-test"
	s.ResumeListenerAccounting(tag)
	v, _ := s.dispatcher.Counter.Load(tag)
	counts := v.(*counter.TrafficCounter)
	email := format.UserTag(tag, user.Uuid)
	storage := s.users.listenerUserCounter(counts, email)
	counts.Charge(storage, &storage.UpCounter, 9)
	if initial, _ := s.GetUserTrafficSlice(tag, 0); len(initial) != 1 || initial[0].Upload != 9 {
		t.Fatalf("initial: %+v", initial)
	}
	counts.Charge(storage, &storage.DownCounter, 7)
	tail, err := s.DelUsersAndCollect([]panel.UserInfo{user}, tag)
	if err != nil || len(tail) != 1 || tail[0].UID != user.Id || tail[0].Upload != 0 || tail[0].Download != 7 {
		t.Fatalf("tail: %+v %v", tail, err)
	}
	if counts.Charge(storage, &storage.UpCounter, 10) {
		t.Fatal("old flow charged after user removal")
	}
	late := s.users.listenerUserCounter(counts, email)
	if counts.Charge(late, &late.UpCounter, 3) {
		t.Fatal("revoked grant recreated")
	}
}
