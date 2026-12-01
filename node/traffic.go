package node

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"

	"github.com/perfect-panel/ppanel-node/api/panel"
)

// Match the panel's per-subscription admission bound, and keep SQL/HTTP
// request size bounded when many users accumulate traffic during an outage.
const maxTrafficReportBytes int64 = 10 << 40
const maxTrafficReportUsers = 1000

type trafficBatch struct {
	client   *panel.NodeClient
	users    map[int]panel.UserTraffic
	inflight []panel.UserTraffic
	reportID string
}

// trafficQueue survives core replacement, including reports for removed nodes.
// An uncertain send is frozen until ACK. New deltas accumulate separately.
type trafficQueue struct {
	mu      sync.Mutex
	pending map[*panel.NodeClient]*trafficBatch
}

func newTrafficQueue() *trafficQueue {
	return &trafficQueue{pending: make(map[*panel.NodeClient]*trafficBatch)}
}

func (q *trafficQueue) add(client *panel.NodeClient, traffic []panel.UserTraffic) {
	if len(traffic) == 0 {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	batch := q.pending[client]
	if batch == nil {
		batch = &trafficBatch{client: client, users: make(map[int]panel.UserTraffic)}
		q.pending[client] = batch
	}
	for _, delta := range traffic {
		value := batch.users[delta.UID]
		value.UID = delta.UID
		value.Upload += delta.Upload
		value.Download += delta.Download
		batch.users[delta.UID] = value
	}
}

// Migrate only legacy batches already present when the actual cutover succeeds.
// A future rollback may create a fresh v1 client for the same protocol; its
// samples must never be mixed into an old listener revision.
func (q *trafficQueue) upgradeLegacy(controllers []*Controller) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	for key, batch := range q.pending {
		old := batch.client
		if old.ListenerID != "" {
			continue
		}
		for _, c := range controllers {
			next := c.apiClient
			if !c.started || next.ListenerID == "" || c.info.Protocol.CertificateSlot != c.info.Type ||
				old.APIHost != next.APIHost || old.NodeId != next.NodeId || old.NodeType != next.NodeType || old.SecretKey != next.SecretKey {
				continue
			}
			if next.Outbox != nil {
				// Make the sampled bytes durable before publishing the candidate.
				// The receipt namespace of this listener also covers its v1 batches.
				if err := batch.submit(context.Background(), next); err != nil {
					return err
				}
				delete(q.pending, key)
			} else {
				batch.client = next
			}
			break
		}
	}
	return nil
}

// persist freezes the last sampled batches on disk across shutdown and reload,
// including when network delivery is unavailable. Legacy clients retain their
// in-memory batches until the existing v1 reporting path succeeds.
func (q *trafficQueue) persist() error { return q.flush(context.Background(), true) }

func (q *trafficQueue) report(ctx context.Context) error { return q.flush(ctx, false) }

func (q *trafficQueue) flush(ctx context.Context, localOnly bool) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	var result error
	for key, batch := range q.pending {
		if localOnly && (batch.client.ListenerID == "" || batch.client.Outbox == nil) {
			continue
		}
		if ctx.Err() != nil {
			return errors.Join(result, ctx.Err())
		}
		if err := batch.submit(ctx, batch.client); err != nil {
			result = errors.Join(result, err)
			continue
		}
		delete(q.pending, key)
	}
	return result
}

// submit consumes each immutable chunk only after the client takes ownership
// (durable local publication for a configured listener, panel ACK otherwise).
func (batch *trafficBatch) submit(ctx context.Context, client *panel.NodeClient) error {
	for batch.inflight != nil || len(batch.users) > 0 {
		if batch.inflight == nil {
			batch.reportID = rand.Text()
			batch.inflight = make([]panel.UserTraffic, 0, min(len(batch.users), maxTrafficReportUsers))
			for id, pending := range batch.users {
				part := pending
				part.Upload = min(part.Upload, maxTrafficReportBytes)
				part.Download = min(part.Download, maxTrafficReportBytes-part.Upload)
				batch.inflight = append(batch.inflight, part)
				if part == pending {
					delete(batch.users, id)
				} else {
					pending.Upload -= part.Upload
					pending.Download -= part.Download
					batch.users[id] = pending
				}
				if len(batch.inflight) == maxTrafficReportUsers {
					break
				}
			}
		}
		if err := client.ReportTrafficBatch(ctx, batch.reportID, batch.inflight); err != nil {
			return err
		}
		batch.inflight = nil
	}
	return nil
}

func (c *Controller) collectTraffic(threshold int) []panel.UserTraffic {
	traffic, _ := c.server.GetUserTrafficSlice(c.tag, threshold)
	c.traffic.add(c.apiClient, traffic)
	return traffic
}
