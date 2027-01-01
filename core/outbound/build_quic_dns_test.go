package outbound

import (
	"testing"

	"github.com/perfect-panel/ppanel-node/api/panel"
	xnet "github.com/xtls/xray-core/common/net"
)

func TestBuildAddsQUICGuardRulesForCustomDNS(t *testing.T) {
	dnsItems := []panel.DNSItem{
		{
			Address: "8.8.8.8",
			Domains: []string{"suffix:netflix.com", "keyword:disney"},
		},
	}
	block := []string{}
	outbound := []panel.Outbound{}
	protocols := []panel.Protocol{}

	result, err := Build(&panel.ServerConfigResponse{
		Data: &panel.Data{
			IPStrategy: "prefer_ipv4",
			DNS:        &dnsItems,
			Block:      &block,
			Outbound:   &outbound,
			Protocols:  &protocols,
		},
	}, false)
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}

	rules := result.Router.GetRule()
	// Default DNS (port 53) + 3 QUIC guard rules = 4
	if len(rules) != 4 {
		t.Fatalf("router rules len = %d, want 4", len(rules))
	}

	checkUDP443 := func(idx int, wantTag string) {
		t.Helper()
		r := rules[idx]
		if r.GetTag() != wantTag {
			t.Fatalf("rule[%d] outboundTag = %q, want %q", idx, r.GetTag(), wantTag)
		}
		if len(r.GetNetworks()) != 1 || r.GetNetworks()[0] != xnet.Network_UDP {
			t.Fatalf("rule[%d] networks = %v, want [UDP]", idx, r.GetNetworks())
		}
		ports := r.GetPortList().GetRange()
		if len(ports) != 1 || ports[0].From != 443 || ports[0].To != 443 {
			t.Fatalf("rule[%d] ports = %v, want 443-443", idx, ports)
		}
	}

	// Rule 1: UDP 443 + custom DNS domains -> block
	checkUDP443(1, BlockTag)
	if len(rules[1].GetDomain()) != 2 {
		t.Fatalf("rule[1] domains = %v, want 2 custom DNS domains", rules[1].GetDomain())
	}

	// Rule 2: UDP 443 + protocol quic -> Default
	checkUDP443(2, DefaultTag)
	if len(rules[2].GetProtocol()) != 1 || rules[2].GetProtocol()[0] != "quic" {
		t.Fatalf("rule[2] protocol = %v, want [quic]", rules[2].GetProtocol())
	}

	// Rule 3: UDP 443 (unsniffed fallback) -> block
	checkUDP443(3, BlockTag)
	if len(rules[3].GetDomain()) != 0 || len(rules[3].GetProtocol()) != 0 {
		t.Fatalf("rule[3] expected catch-all UDP 443 rule, got domain=%v protocol=%v", rules[3].GetDomain(), rules[3].GetProtocol())
	}
}

func TestBuildSkipsQUICGuardRulesWithoutCustomDNSDomains(t *testing.T) {
	dnsItems := []panel.DNSItem{
		{
			Address: "8.8.8.8",
			Domains: nil,
		},
	}
	block := []string{}
	outbound := []panel.Outbound{}
	protocols := []panel.Protocol{}

	result, err := Build(&panel.ServerConfigResponse{
		Data: &panel.Data{
			IPStrategy: "prefer_ipv4",
			DNS:        &dnsItems,
			Block:      &block,
			Outbound:   &outbound,
			Protocols:  &protocols,
		},
	}, false)
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}

	if got := len(result.Router.GetRule()); got != 1 {
		t.Fatalf("router rules len = %d, want 1 (only default DNS rule)", got)
	}
}
