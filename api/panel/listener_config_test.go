package panel

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/perfect-panel/ppanel-node/conf"
)

func TestRollbackRevisionSurvivesPollingAndReload(t *testing.T) {
	const etag = `"legacy"`
	steps := []struct {
		path, conditional, rollback, responseETag string
		status, active                            int
	}{
		{"/v2/server/7", "", "4", etag, 200, 0},
		{"/v2/server/7", etag, "6", etag, 304, 0},
		{"/v2/server/7", etag, "5", etag, 304, 0},
		{"/v2/server/7", "", "", "", 200, 5},    // Full reload after credential rotation.
		{"/v2/server/7", "", "", "", 200, 1},    // The same local server ID on another panel.
		{"/v2/server/8", "", "", "", 200, 1},    // A different server starts its own history.
		{"/v2/server/7", etag, "7", "", 200, 0}, // Same config body, no longer offering an ETag.
		{"/v2/server/7", "", "", "", 200, 7},
		{"/v2/server/7", "", "", `"new"`, 200, 8},
		{"/v2/server/7", "", "", `"new"`, 200, 8},
	}
	var calls atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(calls.Add(1)) - 1
		if i >= len(steps) {
			t.Error("unexpected config request")
			http.Error(w, "unexpected request", 500)
			return
		}
		step := steps[i]
		if got := r.Header.Get("If-None-Match"); r.URL.Path != step.path || got != step.conditional {
			t.Errorf("request %d: path %q validator %q, want %q %q", i, r.URL.Path, got, step.path, step.conditional)
		}
		w.Header().Set("X-PPanel-Capabilities", listenerCapability)
		if step.rollback != "" {
			w.Header().Set("X-PPanel-Listener-Rollback", step.rollback)
		}
		if step.responseETag != "" {
			w.Header().Set("ETag", step.responseETag)
		}
		w.WriteHeader(step.status)
		if step.status == http.StatusOK {
			fmt.Fprintf(w, `{"code":200,"data":{"protocols":[],"listener_revision":%d}}`, step.active)
		}
	})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	cfg := conf.ServerApiConfig{ApiHost: server.URL, ServerId: 7}
	client := NewServerClient(&cfg)
	if res, err := GetServerConfig(t.Context(), client); err != nil || res == nil || res.RollbackRevision != 4 {
		t.Fatalf("initial compatibility config: %+v, %v", res, err)
	}
	if changed, err := client.ConfigChanged(t.Context()); changed || err != nil {
		t.Fatalf("header-only 304 requested a listener restart: changed=%v, err=%v", changed, err)
	}
	if _, err := client.ConfigChanged(t.Context()); err == nil {
		t.Fatal("accepted stale rollback header")
	}
	cfg.ApiHost = server.URL + "/"
	cfg.SecretKey = "rotated"
	if _, err := GetServerConfig(t.Context(), client.ReloadClient(&cfg)); err == nil {
		t.Fatal("reloading the same server lost the rollback revision")
	}
	otherPanel := httptest.NewServer(handler)
	t.Cleanup(otherPanel.Close)
	other := cfg
	other.ApiHost = otherPanel.URL
	if res, err := GetServerConfig(t.Context(), client.ReloadClient(&other)); err != nil || res == nil || res.Data.ListenerRevision != 1 {
		t.Fatalf("another panel inherited a rollback: %+v, %v", res, err)
	}
	cfg.ServerId = 8
	if res, err := GetServerConfig(t.Context(), client.ReloadClient(&cfg)); err != nil || res == nil || res.Data.ListenerRevision != 1 {
		t.Fatalf("another server inherited a rollback: %+v, %v", res, err)
	}
	if changed, err := client.ConfigChanged(t.Context()); changed || err != nil {
		t.Fatalf("header-only 200 requested a listener restart: changed=%v, err=%v", changed, err)
	}
	if _, err := client.ConfigChanged(t.Context()); err == nil {
		t.Fatal("reopened an instance at the confirmed rollback revision")
	}
	for range 2 {
		if changed, err := client.ConfigChanged(t.Context()); !changed || err != nil {
			t.Fatalf("unapplied newer config must be offered again: changed=%v, err=%v", changed, err)
		}
	}
	if int(calls.Load()) != len(steps) {
		t.Fatalf("got %d requests, want %d", calls.Load(), len(steps))
	}
}
