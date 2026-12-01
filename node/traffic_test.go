package node

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"github.com/perfect-panel/ppanel-node/api/panel"
	"github.com/perfect-panel/ppanel-node/conf"
)

func TestTrafficRetriesAndSurvivesRemovedNode(t *testing.T) {
	var mu sync.Mutex
	var requests []panel.ServerPushUserTrafficRequest
	var ids []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body panel.ServerPushUserTrafficRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		mu.Lock()
		requests = append(requests, body)
		ids = append(ids, r.Header.Get("Idempotency-Key"))
		count := len(requests)
		mu.Unlock()
		if count == 1 {
			w.WriteHeader(503)
			return
		}
		fmt.Fprint(w, `{"code":200}`)
	}))
	defer server.Close()
	client, err := panel.NewNodeClient(&conf.NodeApiConfig{APIHost: server.URL, NodeType: "vless", NodeID: 1})
	if err != nil {
		t.Fatal(err)
	}
	old := &Node{traffic: newTrafficQueue()}
	old.traffic.add(client, []panel.UserTraffic{{UID: 7, Upload: 10, Download: 20}})
	if old.traffic.report(context.Background()) == nil {
		t.Fatal("expected failed report")
	}
	old.traffic.add(client, []panel.UserTraffic{{UID: 7, Upload: 5, Download: 7}})
	next := &Node{} // The protocol was removed in the new configuration.
	next.InheritTraffic(old)
	if err := next.report(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := next.report(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(requests) != 3 {
		t.Fatalf("reports = %d", len(requests))
	}
	if ids[0] == "" || ids[0] != ids[1] || ids[2] == "" || ids[1] == ids[2] {
		t.Fatalf("report IDs: %v", ids)
	}
	if !slices.Equal(requests[0].Traffic, requests[1].Traffic) {
		t.Fatal("retry changed the batch payload")
	}
	got := requests[2].Traffic
	if len(got) != 1 || got[0].Upload != 5 || got[0].Download != 7 {
		t.Fatalf("retry = %+v", got)
	}
}

func TestTrafficQueueSplitsOversizedDelta(t *testing.T) {
	var batches int
	var upload, download int64
	ids := map[string]bool{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b panel.ServerPushUserTrafficRequest
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			t.Error(err)
			return
		}
		id := r.Header.Get("Idempotency-Key")
		if id == "" || ids[id] || len(b.Traffic) != 1 {
			t.Error("invalid split batch")
			return
		}
		ids[id] = true
		batches++
		v := b.Traffic[0]
		if v.Upload+v.Download > maxTrafficReportBytes {
			t.Error("exceeded panel limit")
		}
		upload += v.Upload
		download += v.Download
		_, _ = fmt.Fprint(w, `{"code":200}`)
	}))
	defer server.Close()
	c, err := panel.NewNodeClient(&conf.NodeApiConfig{APIHost: server.URL, NodeType: "vless", NodeID: 1})
	if err != nil {
		t.Fatal(err)
	}
	q := newTrafficQueue()
	q.add(c, []panel.UserTraffic{{UID: 7, Upload: maxTrafficReportBytes + 1, Download: 2}})
	if err := q.report(t.Context()); err != nil {
		t.Fatal(err)
	}
	if batches != 2 || upload != maxTrafficReportBytes+1 || download != 2 {
		t.Fatal("lost traffic across split")
	}
}

func TestListenerSpoolSurvivesRemovalAndRestart(t *testing.T) {
	const id = "d6c98765-a28b-4708-8d40-d86a1c40d916"
	var paths, ids []string
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		ids = append(ids, r.Header.Get("Idempotency-Key"))
		if len(paths) > 1 {
			w.Header().Set("Idempotency-Key", ids[len(ids)-1])
		}
		fmt.Fprint(w, `{"code":200}`)
	}))
	defer receiver.Close()
	cfg := &conf.Conf{TrafficDirectory: t.TempDir(), ApiConfig: conf.ServerApiConfig{ApiHost: receiver.URL, ServerId: 7}}
	makeNode := func(ps []panel.Protocol) *Node {
		n, e := New(nil, cfg, &panel.ServerConfigResponse{Data: &panel.Data{Protocols: &ps, ListenerRevision: 1}})
		if e != nil {
			t.Fatal(e)
		}
		return n
	}
	a := makeNode([]panel.Protocol{{Type: "vless", ListenerID: id}})
	a.traffic.add(a.controllers[0].apiClient, []panel.UserTraffic{{UID: 2, Upload: 16}})
	if err := a.FlushTraffic(t.Context()); err == nil {
		t.Fatal("missing receipt acknowledged")
	}
	b := makeNode(nil)
	if err := b.FlushTraffic(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := b.FlushTraffic(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 || ids[0] == "" || ids[0] != ids[1] || paths[1] != "/v2/server/7/listeners/"+id+"/traffic" {
		t.Fatalf("%v %v", paths, ids)
	}
}

func TestLegacyPendingBatchChangesDestinationOnlyAtCutover(t *testing.T) {
	const id = "6681a48f-6d42-4b71-93bf-1d2637db9874"
	type attempt struct {
		path, id, revision string
		upload             int64
	}
	var attempts []attempt
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body panel.ServerPushUserTrafficRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Traffic) != 1 {
			t.Error("invalid traffic")
			return
		}
		report := attempt{r.URL.Path, r.Header.Get("Idempotency-Key"), r.Header.Get("X-PPanel-Listener-Revision"), body.Traffic[0].Upload}
		attempts = append(attempts, report)
		if len(attempts) <= 2 {
			w.WriteHeader(503)
			return
		}
		w.Header().Set("Idempotency-Key", report.id)
		fmt.Fprint(w, `{"code":200}`)
	}))
	defer receiver.Close()
	cfg := conf.Conf{ApiConfig: conf.ServerApiConfig{ApiHost: receiver.URL, ServerId: 7}}
	makeNode := func(revision int64, listenerID string) *Node {
		ps := []panel.Protocol{{Type: "vless", ListenerID: listenerID}}
		if listenerID != "" {
			ps[0].CertificateSlot = "vless"
		}
		n, err := New(nil, &cfg, &panel.ServerConfigResponse{Data: &panel.Data{Protocols: &ps, ListenerRevision: revision}})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	old := makeNode(0, "")
	old.traffic.add(old.controllers[0].apiClient, []panel.UserTraffic{{UID: 1, Upload: 17}})
	if err := old.FlushTraffic(t.Context()); err == nil {
		t.Fatal("simulated lost receipt acknowledged")
	}
	next := makeNode(5, id)
	next.InheritTraffic(old)
	if err := old.FlushTraffic(t.Context()); err == nil {
		t.Fatal("expected retry failure")
	}
	if attempts[1].path != "/v1/server/push" {
		t.Fatal("candidate changed active queue", attempts)
	}
	next.controllers[0].started = true
	if err := next.traffic.upgradeLegacy(next.controllers); err != nil {
		t.Fatal(err)
	}
	// Rollback produces a new protocol client before the migrated batch has been acknowledged.
	rollback := makeNode(0, "")
	rollback.InheritTraffic(next)
	rollback.traffic.add(rollback.controllers[0].apiClient, []panel.UserTraffic{{UID: 1, Upload: 23}})
	if err := rollback.FlushTraffic(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 4 {
		t.Fatal(attempts)
	}
	final := map[int64]attempt{}
	for _, entry := range attempts[2:] {
		final[entry.upload] = entry
	}
	if final[17].path != "/v2/server/7/listeners/"+id+"/traffic" || final[17].id != attempts[0].id || final[17].revision != "5" {
		t.Fatalf("old batch lost identity: %+v", attempts)
	}
	if final[23].path != "/v1/server/push" || final[23].id == attempts[0].id || final[23].revision != "" {
		t.Fatalf("rollback misattributed new bytes: %+v", attempts)
	}
}

func TestListenerCutoverPersistsLegacyTailBeforeNextReport(t *testing.T) {
	const id = "6681a48f-6d42-4b71-93bf-1d2637db9874"
	var paths, ids []string
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		ids = append(ids, r.Header.Get("Idempotency-Key"))
		if r.URL.Path == "/v1/server/push" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Idempotency-Key", r.Header.Get("Idempotency-Key"))
		fmt.Fprint(w, `{"code":200}`)
	}))
	defer h.Close()
	cfg := &conf.Conf{TrafficDirectory: t.TempDir(), ApiConfig: conf.ServerApiConfig{ApiHost: h.URL, ServerId: 7}}
	makeNode := func(revision int64, p ...panel.Protocol) *Node {
		n, err := New(nil, cfg, &panel.ServerConfigResponse{Data: &panel.Data{ListenerRevision: revision, Protocols: &p}})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	old := makeNode(0, panel.Protocol{Type: "vless"})
	old.traffic.add(old.controllers[0].apiClient, []panel.UserTraffic{{UID: 4, Upload: 10}})
	if err := old.traffic.report(t.Context()); err == nil {
		t.Fatal("expected uncertain legacy send")
	}
	next := makeNode(1, panel.Protocol{Enable: true, Type: "vless", ListenerID: id, CertificateSlot: "vless"})
	next.InheritTraffic(old)
	next.controllers[0].started = true
	if err := next.traffic.upgradeLegacy(next.controllers); err != nil {
		t.Fatal(err)
	}
	// Simulate losing all in-memory controllers before the first reporting tick.
	empty := makeNode(2)
	if err := empty.FlushTraffic(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(paths) != 2 || paths[1] != "/v2/server/7/listeners/"+id+"/traffic" || ids[0] == "" || ids[0] != ids[1] {
		t.Fatalf("cutover did not preserve the immutable batch: %v %v", paths, ids)
	}
}
