package node

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/perfect-panel/ppanel-node/api/panel"
	"github.com/perfect-panel/ppanel-node/conf"
)

func TestNewSkipsUnsupportedProtocols(t *testing.T) {
	protocols := []panel.Protocol{
		{Type: "wireguard", Enable: true, Port: 51820},
		{Type: "vless", Enable: true, Port: 443, Transport: "tcp"},
	}
	node, err := New(nil, &conf.Conf{ApiConfig: conf.ServerApiConfig{
		ApiHost: "https://panel.example", ServerId: 7,
		ACMEEmail: "admin@example.test", ACMECADirURL: "https://acme.example.test/directory",
	}}, &panel.ServerConfigResponse{Data: &panel.Data{Protocols: &protocols}})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if len(node.controllers) != 1 || node.controllers[0].info.Type != "vless" {
		t.Fatalf("controllers = %+v, want only supported vless protocol", node.controllers)
	}
	if got := node.controllers[0].info.ACMEEmail; got != "admin@example.test" {
		t.Fatalf("ACMEEmail = %q, want admin@example.test", got)
	}
	if got := node.controllers[0].info.ACMECADirURL; got != "https://acme.example.test/directory" {
		t.Fatalf("ACMECADirURL = %q, want configured ACME directory", got)
	}
}

func TestEmptyListenerSetStillReportsMachineStatus(t *testing.T) {
	heartbeats := make(chan panel.ServerPushStatusRequest, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/server/7/status" || r.URL.Query().Get("protocol") != "" {
			t.Errorf("unexpected heartbeat destination %s", r.URL.Path)
		}
		var status panel.ServerPushStatusRequest
		if err := json.NewDecoder(r.Body).Decode(&status); err != nil {
			t.Error(err)
		}
		heartbeats <- status
		_, _ = w.Write([]byte(`{"code":200}`))
	}))
	defer server.Close()
	ps := []panel.Protocol{}
	n, err := New(nil, &conf.Conf{ApiConfig: conf.ServerApiConfig{ApiHost: server.URL, ServerId: 7}}, &panel.ServerConfigResponse{Data: &panel.Data{ListenerRevision: 42, Protocols: &ps}})
	if err != nil {
		t.Fatal(err)
	}
	if err = n.report(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case h := <-heartbeats:
		if h.ListenerRevision != 42 || len(h.ListenerCertificates) != 0 {
			t.Fatal("wrong generation heartbeat", h)
		}
	default:
		t.Fatal("no machine heartbeat")
	}
}
