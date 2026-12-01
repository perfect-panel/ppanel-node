package node

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/perfect-panel/ppanel-node/common/trafficoutbox"

	"github.com/perfect-panel/ppanel-node/common/task"

	"github.com/perfect-panel/ppanel-node/api/panel"
	"github.com/perfect-panel/ppanel-node/common/logx"
	"github.com/perfect-panel/ppanel-node/conf"
	vCore "github.com/perfect-panel/ppanel-node/core"
)

type Node struct {
	deliver          func(context.Context) error
	listenerRevision int64
	machineStatus    *panel.NodeClient
	upgradeLegacy    bool
	controllers      []*Controller
	traffic          *trafficQueue
	reportPeriodic   *task.Task
	pushInterval     time.Duration
}

func New(core *vCore.XrayCore, config *conf.Conf, serverconfig *panel.ServerConfigResponse) (*Node, error) {
	node := &Node{
		controllers: make([]*Controller, 0, len(*serverconfig.Data.Protocols)),
		traffic:     newTrafficQueue(),
	}
	node.listenerRevision = serverconfig.Data.ListenerRevision
	if node.listenerRevision > 0 {
		node.machineStatus = panel.NewListenerStatusClient(&config.ApiConfig, node.listenerRevision, serverconfig.UseProtobuf)
	}
	box := trafficoutbox.New[panel.UserTraffic](config.TrafficDirectory, config.ApiConfig.ApiHost, config.ApiConfig.ServerId)
	node.deliver = func(ctx context.Context) error {
		return box.Replay(ctx, func(ctx context.Context, b trafficoutbox.Batch[panel.UserTraffic]) error {
			return panel.ReplayTraffic(ctx, config.ApiConfig, serverconfig.UseProtobuf, b)
		})
	}
	pushinterval := serverconfig.Data.PushInterval
	if pushinterval <= 0 {
		pushinterval = 60
	}
	pullinterval := serverconfig.Data.PullInterval
	if pullinterval <= 0 {
		pullinterval = 60
	}
	node.pushInterval = time.Duration(pushinterval) * time.Second
	for _, nodeconfig := range *serverconfig.Data.Protocols {
		if !panel.IsSupportedProtocol(nodeconfig.Type) {
			logx.Component("node").WithField("protocol", nodeconfig.Type).Warn("节点不支持该协议，已跳过对应配置")
			continue
		}
		n := &panel.NodeInfo{
			Id:                     config.ApiConfig.ServerId,
			Type:                   nodeconfig.Type,
			TrafficReportThreshold: serverconfig.Data.TrafficReportThreshold,
			PushInterval:           pushinterval,
			PullInterval:           pullinterval,
			ACMEEmail:              config.ApiConfig.ACMEEmail,
			ACMECADirURL:           config.ApiConfig.ACMECADirURL,
			Protocol:               &nodeconfig,
		}
		p, err := panel.NewNodeClient(&conf.NodeApiConfig{
			APIHost:          config.ApiConfig.ApiHost,
			NodeType:         nodeconfig.Type,
			ListenerID:       nodeconfig.ListenerID,
			ListenerRevision: serverconfig.Data.ListenerRevision,
			NodeID:           config.ApiConfig.ServerId,
			SecretKey:        config.ApiConfig.SecretKey,
			Timeout:          config.ApiConfig.Timeout,
			UseProtobuf:      serverconfig.UseProtobuf,
		})
		if err != nil {
			return nil, err
		}
		p.Outbox = box
		controller := NewController(core, p, n)
		controller.traffic = node.traffic
		node.controllers = append(node.controllers, controller)
	}

	return node, nil
}

func (n *Node) Prepare() error {
	for _, c := range n.controllers {
		if c != nil && c.info.Protocol.Enable {
			if err := c.Prepare(); err != nil {
				return err
			}
		}
	}
	return nil
}

// InheritTraffic keeps unacknowledged reports even if a protocol is removed.
func (n *Node) InheritTraffic(old *Node) {
	if old == nil {
		return
	}
	n.traffic = old.traffic
	n.upgradeLegacy = old.listenerRevision == 0 && n.listenerRevision > 0
	for _, c := range n.controllers {
		c.traffic = n.traffic
	}
}

func (n *Node) Start() error {
	if err := n.Prepare(); err != nil {
		return err
	}
	for i := range n.controllers {
		if n.controllers[i] == nil {
			continue
		}
		if !n.controllers[i].info.Protocol.Enable {
			continue
		}
		err := n.controllers[i].Start()
		if err != nil {
			_ = n.Stop()
			return fmt.Errorf("启动节点 [%s-%s-%d] 失败: %s",
				n.controllers[i].apiClient.APIHost,
				n.controllers[i].info.Type,
				n.controllers[i].info.Id,
				err)
		}
	}
	// Every candidate inbound is now bound. The previous generation stopped and
	// sampled its last bytes before Start, so nothing can append to its batches.
	if n.upgradeLegacy {
		if err := n.traffic.upgradeLegacy(n.controllers); err != nil {
			_ = n.Stop()
			return fmt.Errorf("persist listener cutover traffic: %w", err)
		}
		n.upgradeLegacy = false
	}
	if n.reportPeriodic == nil {
		n.reportPeriodic = &task.Task{Name: "reportNode", Interval: n.pushInterval, Execute: n.report}
		_ = n.reportPeriodic.Start(false)
	}
	return nil
}

func (n *Node) report(ctx context.Context) error {
	for _, c := range n.controllers {
		if c.started {
			c.collectTraffic(max(c.info.TrafficReportThreshold, 0))
		}
	}
	// Traffic ACKs take priority over online/status calls, which may time out.
	result := n.FlushTraffic(ctx)
	pins := make(map[string]string)
	for _, c := range n.controllers {
		if !c.started {
			continue
		}
		if c.apiClient.ListenerRevision == 0 {
			result = errors.Join(result, reportMachineStatus(ctx, c.apiClient, nil))
			continue
		}
		if pin := c.apiClient.Client.Header.Get(panel.CertificateSHA256Header); pin != "" {
			pins[c.apiClient.ListenerID] = pin
		}
	}
	if n.machineStatus != nil {
		result = errors.Join(result, reportMachineStatus(ctx, n.machineStatus, pins))
	}

	return result
}

func (n *Node) Stop() error {
	if n == nil {
		return nil
	}
	if n.reportPeriodic != nil {
		n.reportPeriodic.Close()
		n.reportPeriodic = nil
	}
	var result error
	for _, c := range n.controllers {
		result = errors.Join(result, c.Stop())
	}
	if n.traffic != nil {
		result = errors.Join(result, n.traffic.persist())
	}
	return result
}

func (n *Node) Close() {
	if n == nil {
		return
	}
	_ = n.Stop()
	for _, c := range n.controllers {
		if c == nil {
			continue
		}
		if err := c.Close(); err != nil {
			logx.Node(c.tag).WithError(err).Error("关闭节点控制器失败")
		}
	}
	n.controllers = nil
}

// FlushTraffic attempts final delivery after Stop has collected the last batch.
func (n *Node) FlushTraffic(ctx context.Context) error {
	err := n.traffic.report(ctx)
	if n.deliver != nil {
		err = errors.Join(err, n.deliver(ctx))
	}
	return err
}

func (n *Node) ListenerRevision() int64 {
	if n == nil {
		return 0
	}
	return n.listenerRevision
}
