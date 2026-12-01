package counter

import (
	"sync"
	"sync/atomic"
)

type TrafficCounter struct {
	Counters sync.Map
	// gate is present on instance-scoped counters only. Closing it linearizes
	// the last charge with the final snapshot, including late writes by Xray.
	gate *listenerGate
}

type listenerGate struct {
	sync.RWMutex
	stopped bool
}

func NewListenerCounter() *TrafficCounter { return &TrafficCounter{gate: &listenerGate{}} }

func (c *TrafficCounter) ListenerScoped() bool { return c.gate != nil }

func (c *TrafficCounter) setStopped(stopped bool) {
	if c.gate != nil {
		c.gate.Lock()
		c.gate.stopped = stopped
		c.gate.Unlock()
	}
}
func (c *TrafficCounter) Stop()   { c.setStopped(true) }
func (c *TrafficCounter) Resume() { c.setStopped(false) }

// Charge returns whether this buffer belongs to a live listener. A caller
// must release the buffer instead of forwarding it after Stop.
func (c *TrafficCounter) Charge(user *TrafficStorage, total *atomic.Int64, size int64) bool {
	if c.gate != nil {
		c.gate.RLock()
		defer c.gate.RUnlock()
		if c.gate.stopped || user == nil || user.retired {
			return false
		}
	}
	total.Add(size)
	return true
}

type TrafficStorage struct {
	retired     bool // protected by the listener gate
	UpCounter   atomic.Int64
	DownCounter atomic.Int64
}

func NewTrafficCounter() *TrafficCounter {
	return &TrafficCounter{}
}

func (c *TrafficCounter) GetCounter(uuid string) *TrafficStorage {
	if cts, ok := c.Counters.Load(uuid); ok {
		return cts.(*TrafficStorage)
	}
	newStorage := &TrafficStorage{}
	if cts, loaded := c.Counters.LoadOrStore(uuid, newStorage); loaded {
		return cts.(*TrafficStorage)
	}
	return newStorage
}

// UnregisteredStorage rejects writes by a previously authenticated connection
// which reached dispatch only after its user was removed.
func UnregisteredStorage() *TrafficStorage { return &TrafficStorage{retired: true} }

// RetireUser atomically excludes later charges and takes the tail received
// since the last periodic sample. Legacy counters retain their old lifetime.
func (c *TrafficCounter) RetireUser(email string) (up, down int64) {
	if c.gate == nil {
		c.Delete(email)
		return 0, 0
	}
	c.gate.Lock()
	defer c.gate.Unlock()
	value, ok := c.Counters.LoadAndDelete(email)
	if !ok {
		return 0, 0
	}
	storage := value.(*TrafficStorage)
	storage.retired = true
	return storage.UpCounter.Swap(0), storage.DownCounter.Swap(0)
}
func (c *TrafficCounter) GetUpCount(uuid string) int64 {
	if cts, ok := c.Counters.Load(uuid); ok {
		return cts.(*TrafficStorage).UpCounter.Load()
	}
	return 0
}

func (c *TrafficCounter) GetDownCount(uuid string) int64 {
	if cts, ok := c.Counters.Load(uuid); ok {
		return cts.(*TrafficStorage).DownCounter.Load()
	}
	return 0
}

func (c *TrafficCounter) Len() int {
	length := 0
	c.Counters.Range(func(_, _ interface{}) bool {
		length++
		return true
	})
	return length
}

func (c *TrafficCounter) Reset(uuid string) {
	if cts, ok := c.Counters.Load(uuid); ok {
		cts.(*TrafficStorage).UpCounter.Store(0)
		cts.(*TrafficStorage).DownCounter.Store(0)
	}
}

func (c *TrafficCounter) Delete(uuid string) {
	c.Counters.Delete(uuid)
}

func (c *TrafficCounter) Rx(uuid string, n int) {
	cts := c.GetCounter(uuid)
	cts.DownCounter.Add(int64(n))
}

func (c *TrafficCounter) Tx(uuid string, n int) {
	cts := c.GetCounter(uuid)
	cts.UpCounter.Add(int64(n))
}
