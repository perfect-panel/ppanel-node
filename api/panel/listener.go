package panel

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/perfect-panel/ppanel-node/common/trafficoutbox"
	"github.com/perfect-panel/ppanel-node/conf"

	"github.com/google/uuid"
)

func validListenerID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id.Version() == 4 && id.Variant() == uuid.RFC4122 && id.String() == value
}

// In compatibility mode the body revision is zero. After an explicit
// rollback the header supplies the revision of that compatibility config.
type listenerGeneration struct {
	active   int64
	rollback int64
}

func (next listenerGeneration) validateAfter(previous listenerGeneration) error {
	if next.active < 0 || next.rollback < 0 || next.active > 0 && next.rollback > 0 {
		return fmt.Errorf("invalid listener generation (active %d, rollback %d)", next.active, next.rollback)
	}
	if next.active > 0 {
		if next.active < previous.active || next.active <= previous.rollback {
			return fmt.Errorf("stale listener revision %d (applied %d, rollback %d)", next.active, previous.active, previous.rollback)
		}
	} else if next.rollback < previous.rollback || previous.active > 0 && next.rollback <= previous.active {
		return fmt.Errorf("listener rollback %d does not confirm a current compatibility configuration", next.rollback)
	}
	return nil
}

// ValidateTransition checks a candidate against an active listener revision.
func (r *ServerConfigResponse) ValidateTransition(applied int64) error {
	next := listenerGeneration{active: r.Data.ListenerRevision, rollback: r.RollbackRevision}
	return next.validateAfter(listenerGeneration{active: applied})
}

func validateListeners(d *Data, capability string) error {
	strict := d.ListenerRevision > 0
	if strict && capability != listenerCapability {
		return fmt.Errorf("panel did not confirm listener capability")
	}
	seen := make(map[string]bool, len(*d.Protocols))
	for _, p := range *d.Protocols {
		if !strict && p.ListenerID == "" && p.CertificateSlot == "" {
			continue
		}
		if !strict || !validListenerID(p.ListenerID) || seen[p.ListenerID] {
			return fmt.Errorf("invalid or duplicate listener ID")
		}
		seen[p.ListenerID] = true
		if p.CertificateSlot != "" && p.CertificateSlot != p.Type && p.CertificateSlot != p.ListenerID {
			return fmt.Errorf("invalid certificate slot")
		}
	}
	return nil
}

func (n *NodeInfo) CertificateBase() string {
	slot := n.Type
	if p := n.Protocol; p != nil && p.ListenerID != "" {
		slot = p.CertificateSlot
		if slot == "" {
			slot = p.ListenerID
		}
	}
	return slot + strconv.Itoa(n.Id)
}
func (c *NodeClient) endpoint(old string) string {
	if c.ListenerRevision <= 0 {
		return old
	}
	path := strings.TrimPrefix(old, "/v1/server/")
	if path == "status" {
		return fmt.Sprintf("/v2/server/%d/status", c.NodeId)
	}
	switch path {
	case "push":
		path = "traffic"
	case "user":
		path = "users"
	}
	return fmt.Sprintf("/v2/server/%d/listeners/%s/%s", c.NodeId, c.ListenerID, path)
}

func ReplayTraffic(ctx context.Context, config conf.ServerApiConfig, protobuf bool, b trafficoutbox.Batch[UserTraffic]) error {
	if !validListenerID(b.Listener) || b.Revision <= 0 {
		return fmt.Errorf("invalid listener in traffic outbox")
	}
	c, err := NewNodeClient(&conf.NodeApiConfig{APIHost: config.ApiHost, NodeID: config.ServerId, NodeType: b.Protocol, ListenerRevision: b.Revision, ListenerID: b.Listener, SecretKey: config.SecretKey, Timeout: config.Timeout, UseProtobuf: protobuf})
	if err != nil {
		return err
	}
	defer c.Client.GetClient().CloseIdleConnections()
	return c.sendTraffic(ctx, b.ID, b.Traffic)
}
