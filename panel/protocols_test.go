package panel

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestProtocolRuleIncludesUserFallbackWithoutChangingTheTable(t *testing.T) {
	isolateFleetPlan(t)
	raw := `{"inbounds":[{"tag":"vpn-qwdtt"},{"tag":"vpn-qwdtt-user-abc"},{"tag":"vpn-wdtt-user-def"}],"routing":{"rules":[{"inboundTag":["vpn-qwdtt-user-abc"],"domain":["example.com"],"outboundTag":"blocked"},{"inboundTag":["vpn-qwdtt"],"outboundTag":"proxy"}]}}`
	compiled, err := compileProtocolRouting(raw)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Routing struct {
			Rules []struct {
				InboundTag []string `json:"inboundTag"`
			} `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal([]byte(compiled), &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Routing.Rules[1].InboundTag) != 1 {
		t.Fatal("user rule changed")
	}
	tags := cfg.Routing.Rules[2].InboundTag
	if len(tags) != 2 || tags[1] != "vpn-qwdtt-user-abc" {
		t.Fatalf("protocol fallback=%v", tags)
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Routing.Rules[1].InboundTag) != 1 {
		t.Fatal("original routing table mutated")
	}
}

func TestSOCKSRoutingGuardsResolvedPrivateNamesAndKeepsQuotaCounters(t *testing.T) {
	isolateFleetPlan(t)
	compiled, err := compileProtocolRouting(`{"inbounds":[{"tag":"vpn-edge-dnstt-test-user-abc","protocol":"socks"}],"routing":{"domainStrategy":"AsIs","rules":[]},"policy":{"system":{"statsInboundUplink":false}}}`)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]interface{}
	if err := json.Unmarshal([]byte(compiled), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg["routing"].(map[string]interface{})["domainStrategy"] != "IPOnDemand" {
		t.Fatal("SOCKS private destinations must be resolved before routing")
	}
	system := cfg["policy"].(map[string]interface{})["system"].(map[string]interface{})
	if system["statsInboundUplink"] != true || system["statsInboundDownlink"] != true {
		t.Fatal("quota counters must stay enabled")
	}
}

func TestPsiphonWarpProxyInboundIsGeneratedOnlyWhenWarpExists(t *testing.T) {
	cfg := map[string]interface{}{
		"inbounds": []interface{}{},
		"outbounds": []interface{}{
			map[string]interface{}{"tag": "warp", "protocol": "wireguard"},
			map[string]interface{}{"tag": "direct", "protocol": "freedom"},
		},
		"routing": map[string]interface{}{"rules": []interface{}{
			map[string]interface{}{"outboundTag": "direct"},
		}},
	}
	if err := injectPsiphonWarpProxy(cfg); err != nil {
		t.Fatal(err)
	}
	inbounds := cfg["inbounds"].([]interface{})
	if len(inbounds) != 1 {
		t.Fatalf("expected one internal Xray SOCKS inbound, got %d", len(inbounds))
	}
	inbound := inbounds[0].(map[string]interface{})
	if inbound["tag"] != psiphonWarpProxyInboundTag || inbound["listen"] != "127.0.0.1" ||
		inbound["port"] != psiphonWarpProxyPort || inbound["protocol"] != "socks" {
		t.Fatalf("unexpected internal inbound: %+v", inbound)
	}
	rules := cfg["routing"].(map[string]interface{})["rules"].([]interface{})
	firstRule := rules[0].(map[string]interface{})
	if firstRule["outboundTag"] != "warp" ||
		firstRule["inboundTag"].([]interface{})[0] != psiphonWarpProxyInboundTag {
		t.Fatalf("internal SOCKS traffic is not explicitly routed to WARP: %+v", firstRule)
	}
	runtimeJSON, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	userJSON, err := stripPsiphonWarpProxyRuntime(string(runtimeJSON))
	if err != nil {
		t.Fatal(err)
	}
	var userConfig map[string]interface{}
	if err := json.Unmarshal([]byte(userJSON), &userConfig); err != nil {
		t.Fatal(err)
	}
	if got := len(userConfig["inbounds"].([]interface{})); got != 0 {
		t.Fatalf("generated inbound leaked into user-editable settings: %d", got)
	}
	if err := injectPsiphonWarpProxy(cfg); err != nil {
		t.Fatal(err)
	}
	if got := len(cfg["inbounds"].([]interface{})); got != 1 {
		t.Fatalf("recompilation duplicated the generated inbound: %d", got)
	}

	cfg["outbounds"] = []interface{}{map[string]interface{}{"tag": "direct", "protocol": "freedom"}}
	if err := injectPsiphonWarpProxy(cfg); err != nil {
		t.Fatal(err)
	}
	if got := len(cfg["inbounds"].([]interface{})); got != 0 {
		t.Fatalf("internal inbound remained after removing WARP: %d", got)
	}
	if got := len(cfg["routing"].(map[string]interface{})["rules"].([]interface{})); got != 1 {
		t.Fatalf("internal WARP routing rule remained after removing WARP: %d", got)
	}
}

func TestCompileProtocolRoutingAddsWarpProxyInbound(t *testing.T) {
	isolateFleetPlan(t)
	compiled, err := compileProtocolRouting(`{"outbounds":[{"tag":"warp","protocol":"wireguard"}],"routing":{"rules":[]}}`)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]interface{}
	if err := json.Unmarshal([]byte(compiled), &cfg); err != nil {
		t.Fatal(err)
	}
	inbounds := cfg["inbounds"].([]interface{})
	if len(inbounds) != 1 || inbounds[0].(map[string]interface{})["tag"] != psiphonWarpProxyInboundTag {
		t.Fatalf("compiled Xray config is missing the internal WARP proxy inbound: %v", inbounds)
	}
}

func TestPsiphonUserRoutesSendTCPToCountryAndBlockUDPAfterGuards(t *testing.T) {
	cfg := map[string]interface{}{
		"outbounds": []interface{}{
			map[string]interface{}{"tag": "direct", "protocol": "freedom"},
		},
		"routing": map[string]interface{}{
			"rules": []interface{}{
				map[string]interface{}{"inboundTag": []interface{}{"api"}, "outboundTag": "api"},
				map[string]interface{}{"inboundTag": []interface{}{"vpn-user-test"}, "outboundTag": "wdtt-local-block"},
				map[string]interface{}{"outboundTag": "direct"},
			},
		},
	}
	children := map[string][]string{
		"vpn-user-test": {"vpn-wg-user-device"},
	}
	if err := injectPsiphonRoutes(cfg, children, []psiphonUserRoute{{SubID: "test", Region: "JP"}}); err != nil {
		t.Fatal(err)
	}
	rules := cfg["routing"].(map[string]interface{})["rules"].([]interface{})
	if rules[0].(map[string]interface{})["outboundTag"] != "api" ||
		rules[1].(map[string]interface{})["outboundTag"] != "wdtt-local-block" {
		t.Fatal("Psiphon rules must not precede API or private-address guards")
	}
	dnsRule := rules[2].(map[string]interface{})
	if dnsRule["network"] != "udp" || dnsRule["port"] != "53" ||
		dnsRule["outboundTag"] != "wdtt-psiphon-dns-jp" {
		t.Fatalf("unexpected DNS route: %+v", dnsRule)
	}
	tcpRule := rules[3].(map[string]interface{})
	if tcpRule["network"] != "tcp" || tcpRule["outboundTag"] != "wdtt-psiphon-jp" {
		t.Fatalf("unexpected TCP route: %+v", tcpRule)
	}
	inbounds := tcpRule["inboundTag"].([]interface{})
	if len(inbounds) != 2 || inbounds[1] != "vpn-wg-user-device" {
		t.Fatalf("Psiphon route did not include protocol aliases: %v", inbounds)
	}
	udpRule := rules[4].(map[string]interface{})
	if udpRule["network"] != "udp" || udpRule["outboundTag"] != "wdtt-psiphon-udp-block" {
		t.Fatalf("unexpected UDP route: %+v", udpRule)
	}
	outbounds := cfg["outbounds"].([]interface{})
	foundSOCKS, foundUDPBlock, foundDNS := false, false, false
	for _, entry := range outbounds {
		outbound := entry.(map[string]interface{})
		switch outbound["tag"] {
		case "wdtt-psiphon-jp":
			foundSOCKS = outbound["protocol"] == "socks"
		case "wdtt-psiphon-udp-block":
			foundUDPBlock = outbound["protocol"] == "blackhole"
		case "wdtt-psiphon-dns-jp":
			settings := outbound["settings"].(map[string]interface{})
			foundDNS = outbound["protocol"] == "freedom" && settings["redirect"] == "127.0.0.1:31017"
		}
	}
	if !foundSOCKS || !foundUDPBlock || !foundDNS {
		t.Fatal("expected Psiphon SOCKS, DNS-over-HTTPS redirection, and fail-closed UDP")
	}
}

func TestPsiphonFallbackKeepsDefaultRouteUntilWorkerIsHealthy(t *testing.T) {
	newConfig := func() map[string]interface{} {
		return map[string]interface{}{
			"outbounds": []interface{}{
				map[string]interface{}{"tag": "direct", "protocol": "freedom"},
				map[string]interface{}{"tag": "wdtt-psiphon-jp", "protocol": "socks"},
			},
			"routing": map[string]interface{}{
				"rules": []interface{}{
					map[string]interface{}{"inboundTag": []interface{}{"api"}, "outboundTag": "api"},
					map[string]interface{}{"inboundTag": []interface{}{"vpn-user-test"}, "outboundTag": "wdtt-local-block"},
					map[string]interface{}{"inboundTag": []interface{}{"vpn-user-test"}, "outboundTag": "wdtt-psiphon-jp"},
					map[string]interface{}{"outboundTag": "direct"},
				},
			},
		}
	}
	route := psiphonUserRoute{SubID: "test", Region: "JP", FallbackDirect: true}

	cfg := newConfig()
	if err := injectPsiphonRoutes(cfg, nil, []psiphonUserRoute{route}); err != nil {
		t.Fatal(err)
	}
	rules := cfg["routing"].(map[string]interface{})["rules"].([]interface{})
	if len(rules) != 3 || rules[2].(map[string]interface{})["outboundTag"] != "direct" {
		t.Fatalf("inactive worker should preserve the user's ordinary route: %+v", rules)
	}
	for _, outbound := range cfg["outbounds"].([]interface{}) {
		if strings.HasPrefix(outbound.(map[string]interface{})["tag"].(string), "wdtt-psiphon-") {
			t.Fatal("inactive fallback route should not keep Psiphon outbounds")
		}
	}

	cfg = newConfig()
	route.WorkerActive = true
	if err := injectPsiphonRoutes(cfg, nil, []psiphonUserRoute{route}); err != nil {
		t.Fatal(err)
	}
	rules = cfg["routing"].(map[string]interface{})["rules"].([]interface{})
	if rules[2].(map[string]interface{})["outboundTag"] != "wdtt-psiphon-dns-jp" {
		t.Fatalf("healthy worker should restore Psiphon routing: %+v", rules)
	}
}

func isolateFleetPlan(t *testing.T) {
	t.Helper()
	previous := fleetDirectory
	fleetDirectory = t.TempDir()
	t.Cleanup(func() { fleetDirectory = previous })
}
