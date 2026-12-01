package panel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"

	"google.golang.org/protobuf/proto"

	serverv1 "github.com/perfect-panel/ppanel-node/api/server/v1"
)

type ServerConfigResponse struct {
	RollbackRevision int64  `json:"-"`
	Code             int    `json:"code"`
	Msg              string `json:"msg"`
	Data             *Data  `json:"data"`
	UseProtobuf      bool   `json:"-"`
}

type Data struct {
	ListenerRevision       int64       `json:"listener_revision,omitempty"`
	TrafficReportThreshold int         `json:"traffic_report_threshold"`
	PushInterval           int         `json:"push_interval"`
	PullInterval           int         `json:"pull_interval"`
	IPStrategy             string      `json:"ip_strategy"`
	DNS                    *[]DNSItem  `json:"dns"`
	Block                  *[]string   `json:"block"`
	Outbound               *[]Outbound `json:"outbound"`
	Protocols              *[]Protocol `json:"protocols"`
	Total                  int         `json:"total"`
}

type DNSItem struct {
	Proto      string   `json:"proto"`
	Address    string   `json:"address"`
	ServerName string   `json:"server_name"`
	Domains    []string `json:"domains"`
}

type Outbound struct {
	Name                 string   `json:"name"`
	Protocol             string   `json:"protocol"`
	Address              string   `json:"address"`
	Port                 int      `json:"port"`
	User                 string   `json:"user"`
	Password             string   `json:"password"`
	UUID                 string   `json:"uuid"`
	Cipher               string   `json:"cipher"`
	Security             string   `json:"security"`
	SNI                  string   `json:"sni"`
	AllowInsecure        bool     `json:"allow_insecure"`
	Fingerprint          string   `json:"fingerprint"`
	Transport            string   `json:"transport"`
	Host                 string   `json:"host"`
	Path                 string   `json:"path"`
	ServiceName          string   `json:"service_name"`
	Flow                 string   `json:"flow"`
	UoT                  bool     `json:"uot"`
	UoTVersion           int      `json:"uot_version"`
	CongestionController string   `json:"congestion_controller"`
	UDPStream            bool     `json:"udp_stream"`
	ReduceRTT            bool     `json:"reduce_rtt"`
	Heartbeat            int      `json:"heartbeat"`
	RealityPublicKey     string   `json:"reality_public_key"`
	RealityShortID       string   `json:"reality_short_id"`
	SpiderX              string   `json:"spider_x"`
	Settings             string   `json:"settings"`
	StreamSettings       string   `json:"stream_settings"`
	Rules                []string `json:"rules"`
}

type Protocol struct {
	ListenerID              string   `json:"listener_id,omitempty"`
	CertificateSlot         string   `json:"certificate_slot,omitempty"`
	Type                    string   `json:"type"`
	Version                 int      `json:"version"`
	Mode                    string   `json:"mode"`
	Network                 string   `json:"network"`
	ALPN                    []string `json:"alpn"`
	Port                    int      `json:"port"`
	Enable                  bool     `json:"enable"`
	Security                string   `json:"security"`
	SNI                     string   `json:"sni"`
	AllowInsecure           bool     `json:"allow_insecure"`
	Fingerprint             string   `json:"fingerprint"`
	RealityServerAddr       string   `json:"reality_server_addr"`
	RealityServerPort       int      `json:"reality_server_port"`
	RealityPrivateKey       string   `json:"reality_private_key"`
	RealityPublicKey        string   `json:"reality_public_key"`
	RealityShortID          string   `json:"reality_short_id"`
	Transport               string   `json:"transport"`
	Host                    string   `json:"host"`
	Path                    string   `json:"path"`
	ServiceName             string   `json:"service_name"`
	Cipher                  string   `json:"cipher"`
	ServerKey               string   `json:"server_key"`
	Flow                    string   `json:"flow"`
	UoT                     bool     `json:"uot"`
	UoTVersion              int      `json:"uot_version"`
	AcceptProxyProtocol     bool     `json:"accept_proxy_protocol"`
	HopPorts                string   `json:"hop_ports"`
	HopInterval             int      `json:"hop_interval"`
	ObfsPassword            string   `json:"obfs_password"`
	DisableSNI              bool     `json:"disable_sni"`
	ReduceRTT               bool     `json:"reduce_rtt"`
	UDPRelayMode            string   `json:"udp_relay_mode"`
	CongestionController    string   `json:"congestion_controller"`
	Multiplex               string   `json:"multiplex"`
	PaddingScheme           string   `json:"padding_scheme"`
	UpMbps                  int      `json:"up_mbps"`
	DownMbps                int      `json:"down_mbps"`
	Obfs                    string   `json:"obfs"`
	ObfsHost                string   `json:"obfs_host"`
	ObfsPath                string   `json:"obfs_path"`
	XHTTPMode               string   `json:"xhttp_mode"`
	XHTTPExtra              string   `json:"xhttp_extra"`
	Encryption              string   `json:"encryption"`
	EncryptionMode          string   `json:"encryption_mode"`
	EncryptionRTT           string   `json:"encryption_rtt"`
	EncryptionTicket        string   `json:"encryption_ticket"`
	EncryptionServerPadding string   `json:"encryption_server_padding"`
	EncryptionPrivateKey    string   `json:"encryption_private_key"`
	EncryptionClientPadding string   `json:"encryption_client_padding"`
	EncryptionPassword      string   `json:"encryption_password"`
	EchEnable               bool     `json:"ech_enable"`
	EchServerName           string   `json:"ech_server_name"`
	Ratio                   float64  `json:"ratio"`
	CertMode                string   `json:"cert_mode"`
	CertDNSProvider         string   `json:"cert_dns_provider"`
	CertDNSEnv              string   `json:"cert_dns_env"`
}

func GetServerConfig(ctx context.Context, c *ServerClient) (*ServerConfigResponse, error) {
	return c.fetchConfig(ctx, false)
}

// ConfigChanged checks the applied representation without accepting an
// unstarted generation. A failed reload must be offered again on the next poll.
func (c *ServerClient) ConfigChanged(ctx context.Context) (bool, error) {
	resp, err := c.fetchConfig(ctx, true)
	return resp != nil, err
}

func (c *ServerClient) fetchConfig(ctx context.Context, probe bool) (*ServerConfigResponse, error) {
	client := c.Client
	path := fmt.Sprintf("/v2/server/%d", c.ServerId)
	request := client.R().
		SetContext(ctx).SetHeader("X-PPanel-Capabilities", listenerCapability)
	if c.ServerConfigEtag != "" {
		request.SetHeader("If-None-Match", c.ServerConfigEtag)
	}
	setProtobufResponseAccept(request)
	r, err := request.Get(path)

	// 优先检查错误,避免处理无效响应
	if err != nil {
		return nil, fmt.Errorf("访问 %s 失败: %v", client.BaseURL+path, safeTransportError(err))
	}

	if err := checkHTTPResponse(r, client.BaseURL+path); err != nil {
		return nil, err
	}

	defer func() {
		if r.RawBody() != nil {
			r.RawBody().Close()
		}
	}()
	capability := r.Header().Get("X-PPanel-Capabilities")
	var rollback int64
	if raw := r.Header().Get("X-PPanel-Listener-Rollback"); capability == listenerCapability && raw != "" {
		rollback, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || rollback <= 0 {
			return nil, fmt.Errorf("invalid listener rollback revision %q", raw)
		}
	}
	previous := c.generation
	if r.StatusCode() == http.StatusNotModified {
		if c.ServerConfigEtag == "" || c.responseBodyHash == "" {
			return nil, fmt.Errorf("conditional response without a cached server configuration")
		}
		if previous.active > 0 && capability != listenerCapability {
			return nil, fmt.Errorf("listener capability missing on conditional response")
		}
		if rollback != previous.rollback {
			// Only the header changed. Remember its revision without restarting listeners.
			next := listenerGeneration{active: previous.active, rollback: rollback}
			if err := next.validateAfter(previous); err != nil {
				return nil, err
			}
			c.generation = next
		}
		return nil, nil
	}

	body := r.Body()
	resp := &ServerConfigResponse{}
	if isProtobufResponse(r) {
		message := &serverv1.QueryServerProtocolConfigResponse{}
		if err := proto.Unmarshal(body, message); err != nil {
			return nil, fmt.Errorf("解码 Protobuf 响应体失败: %w", err)
		}
		resp = serverConfigResponseFromProtobuf(message)
	} else if err := json.Unmarshal(body, resp); err != nil {
		return nil, fmt.Errorf("解码响应体失败: %s", err)
	}
	resp.UseProtobuf = isProtobufResponse(r)
	if err := checkPanelEnvelope(resp.Code, resp.Msg, client.BaseURL+path); err != nil {
		return nil, err
	}
	if resp.Data == nil {
		return nil, fmt.Errorf("服务端配置为空")
	}
	if resp.Data.Protocols == nil {
		return nil, fmt.Errorf("协议配置为空")
	}
	resp.RollbackRevision = rollback
	next := listenerGeneration{active: resp.Data.ListenerRevision, rollback: rollback}
	if err := next.validateAfter(previous); err != nil {
		return nil, err
	}
	if err := validateListeners(resp.Data, capability); err != nil {
		return nil, err
	}
	hash := sha256.Sum256(body)
	newBodyHash := hex.EncodeToString(hash[:])
	changed := c.responseBodyHash != newBodyHash || c.UseProtobuf != resp.UseProtobuf
	if changed && probe {
		return resp, nil
	}
	c.UseProtobuf = resp.UseProtobuf
	c.ServerConfigEtag = r.Header().Get("ETag")
	c.responseBodyHash = newBodyHash
	c.generation = next
	if !changed {
		return nil, nil
	}
	return resp, nil
}
