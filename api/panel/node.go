package panel

import (
	"context"
	"fmt"
	"path"
	"time"

	serverv1 "github.com/perfect-panel/ppanel-node/api/server/v1"
)

type NodeInfo struct {
	Id                     int
	Type                   string
	PushInterval           int
	PullInterval           int
	TrafficReportThreshold int
	ACMEEmail              string
	ACMECADirURL           string
	Protocol               *Protocol
}

type ServerPushStatusRequest struct {
	ListenerRevision     int64             `json:"listener_revision,omitempty"`
	ListenerCertificates map[string]string `json:"listener_certificates,omitempty"`
	Cpu                  float64           `json:"cpu"`
	Mem                  float64           `json:"mem"`
	Disk                 float64           `json:"disk"`
	UpdatedAt            int64             `json:"updated_at"`
}

type NodeStatus struct {
	ListenerCertificates map[string]string
	CPU                  float64
	Mem                  float64
	Disk                 float64
	Uptime               uint64
}

func (c *NodeClient) ReportNodeStatus(nodeStatus *NodeStatus) (err error) {
	return c.ReportNodeStatusContext(context.Background(), nodeStatus)
}

func (c *NodeClient) ReportNodeStatusContext(ctx context.Context, nodeStatus *NodeStatus) error {
	if c.UseProtobuf {
		return c.reportNodeStatusProtobuf(ctx, nodeStatus)
	}
	p := c.endpoint("/v1/server/status")
	status := ServerPushStatusRequest{
		ListenerRevision:     c.ListenerRevision,
		ListenerCertificates: nodeStatus.ListenerCertificates,
		Cpu:                  nodeStatus.CPU,
		Mem:                  nodeStatus.Mem,
		Disk:                 nodeStatus.Disk,
		UpdatedAt:            time.Now().UnixMilli(),
	}
	r, err := c.Client.R().SetContext(ctx).SetBody(status).ForceContentType("application/json").Post(p)
	if err != nil {
		return fmt.Errorf("访问 %s 失败: %v", path.Join(c.APIHost+p), safeTransportError(err))
	}
	return checkPanelResponse(r, path.Join(c.APIHost+p))
}

func (c *NodeClient) reportNodeStatusProtobuf(ctx context.Context, nodeStatus *NodeStatus) error {
	p := c.endpoint("/v1/server/status")
	request := c.Client.R().SetContext(ctx)
	if err := setProtobufRequestBody(request, &serverv1.PushServerStatusRequest{
		ListenerRevision:     c.ListenerRevision,
		ListenerCertificates: nodeStatus.ListenerCertificates,
		Cpu:                  nodeStatus.CPU,
		Mem:                  nodeStatus.Mem,
		Disk:                 nodeStatus.Disk,
		UpdatedAt:            time.Now().UnixMilli(),
	}); err != nil {
		return err
	}
	r, err := request.Post(p)
	if err != nil {
		return fmt.Errorf("访问 %s 失败: %v", path.Join(c.APIHost+p), safeTransportError(err))
	}
	return checkPanelResponse(r, path.Join(c.APIHost+p))
}
