package panel

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestMRTTAssignEvenOverAccounts(t *testing.T) {
	providers := map[string]string{"max-1": "max", "max-2": "max", "max-3": "max", "vk-1": "vk"}
	pool := []string{"max-1", "max-2", "max-3", "vk-1"}
	var subs []string
	for i := 0; i < 10; i++ {
		subs = append(subs, fmt.Sprintf("sub-%d", i))
	}
	got := mrttAssignInbound(subs, pool, mrttLabConfig{}, providers)
	load := map[string]int{}
	for _, sub := range subs {
		if len(got[sub]["max"]) != 1 || len(got[sub]["vk"]) != 1 || got[sub]["vk"][0] != "vk-1" {
			t.Fatal("subscription left without an account", sub, got[sub])
		}
		load[got[sub]["max"][0]]++
	}
	if load["max-1"] < 3 || load["max-2"] < 3 || load["max-3"] < 3 {
		t.Fatal("uneven", load)
	}
	more := mrttAssignInbound(append(subs, "sub-new"), pool, mrttLabConfig{}, providers)
	moved := 0
	for _, sub := range subs {
		if fmt.Sprint(more[sub]["max"]) != fmt.Sprint(got[sub]["max"]) {
			moved++
		}
	}
	if moved > 3 {
		t.Fatal("too many moved", moved)
	}
}

func TestMRTTAssignChoicesCountTowardsTheLoad(t *testing.T) {
	providers := map[string]string{"max-1": "max", "max-2": "max"}
	cfg := mrttLabConfig{Users: map[string]map[string]mrttAccountSelection{
		"a": {"max": {"max-1"}},
		"b": {"max": {"max-1"}},
		"c": {"max": {"-"}},
	}}
	got := mrttAssignInbound([]string{"a", "b", "c", "d", "e"}, []string{"max-1", "max-2"}, cfg, providers)
	if fmt.Sprint(got["a"]["max"]) != "[max-1]" || fmt.Sprint(got["b"]["max"]) != "[max-1]" {
		t.Fatal("choice ignored", got)
	}
	if _, ok := got["c"]; ok {
		t.Fatal("opted-out subscription got an account", got["c"])
	}
	if fmt.Sprint(got["d"]["max"]) != "[max-2]" || fmt.Sprint(got["e"]["max"]) != "[max-2]" {
		t.Fatal("automatic subscriptions not sent to the free account", got)
	}
}

func TestMRTTAssignSeveralExplicitAccountsOfOneProvider(t *testing.T) {
	providers := map[string]string{"vk-1": "vk", "vk-2": "vk", "vk-3": "vk"}
	cfg := mrttLabConfig{Users: map[string]map[string]mrttAccountSelection{
		"a": {"vk": {"vk-1", "vk-2"}},
		"b": {"vk": {"-"}},
	}}
	got := mrttAssignInbound([]string{"a", "b", "c"}, []string{"vk-1", "vk-2", "vk-3"}, cfg, providers)
	if fmt.Sprint(got["a"]["vk"]) != "[vk-1 vk-2]" {
		t.Fatal("explicit account list ignored", got["a"])
	}
	if _, ok := got["b"]; ok {
		t.Fatal("opted-out subscription got an account", got["b"])
	}
	if got["c"]["vk"][0] == "" {
		t.Fatal("automatic subscription left without an account", got["c"])
	}
}

func TestMRTTAssignSeveralExplicitOKAccounts(t *testing.T) {
	providers := map[string]string{"ok-1": "ok", "ok-2": "ok"}
	cfg := mrttLabConfig{Users: map[string]map[string]mrttAccountSelection{
		"a": {"ok": {"ok-1", "ok-2"}},
	}}
	got := mrttAssignInbound([]string{"a"}, []string{"ok-1", "ok-2"}, cfg, providers)
	if fmt.Sprint(got["a"]["ok"]) != "[ok-1 ok-2]" {
		t.Fatal("OK account list ignored", got["a"])
	}
}

func TestMRTTAccountSelectionAcceptsOldAndNewJSON(t *testing.T) {
	var cfg mrttLabConfig
	if err := json.Unmarshal([]byte(`{"users":{"sub":{"vk":"vk-1","max":["max-1","max-2"]}}}`), &cfg); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(cfg.Users["sub"]["vk"]) != "[vk-1]" || fmt.Sprint(cfg.Users["sub"]["max"]) != "[max-1 max-2]" {
		t.Fatal("selection JSON not decoded", cfg.Users)
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"vk":["vk-1"]`) || !strings.Contains(string(encoded), `"max":["max-1","max-2"]`) {
		t.Fatal("selection JSON not normalized", string(encoded))
	}
}

// A node whose inbound was never set up in the lab (new or reinstalled) hands out every account.
func TestMRTTPoolOfUnsetInboundIsEveryAccount(t *testing.T) {
	providers := map[string]string{"max-1": "max", "vk-1": "vk"}
	cfg := mrttLabConfig{Inbounds: map[string]mrttInboundLab{"mrtt": {Accounts: []string{"vk-1"}}, "off": {Accounts: []string{}}}}
	if pool := mrttPool("n-new--mrtt", cfg, providers); len(pool) != 2 {
		t.Fatal(pool)
	}
	if pool := mrttPool("mrtt", cfg, providers); len(pool) != 1 || pool[0] != "vk-1" {
		t.Fatal(pool)
	}
	if pool := mrttPool("off", cfg, providers); len(pool) != 0 {
		t.Fatal("an emptied list must stay empty", pool)
	}
}
