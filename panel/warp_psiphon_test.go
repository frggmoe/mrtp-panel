package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon"
)

func TestPsiphonDefaultBootstrapIsComplete(t *testing.T) {
	raw, err := psiphonConfigForWarp("", "DE", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	config, err := psiphon.LoadConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	if config.PropagationChannelId != psiphonPropagationChannelID ||
		config.SponsorId != psiphonSponsorID ||
		config.RemoteServerListSignaturePublicKey == "" ||
		config.ServerEntrySignaturePublicKey == "" ||
		config.ExchangeObfuscationKey == "" {
		t.Fatalf("built-in Psiphon bootstrap is incomplete: %+v", config)
	}
	if len(config.RemoteServerListURLs) != len(psiphonRemoteServerListURLs) ||
		len(config.ObfuscatedServerListRootURLs) != len(psiphonObfuscatedServerListURLs) {
		t.Fatalf("built-in Psiphon server sources are incomplete: remote=%d obfuscated=%d",
			len(config.RemoteServerListURLs), len(config.ObfuscatedServerListRootURLs))
	}
}

func TestPsiphonConfigForWarpPinsRegionAndDisablesFallback(t *testing.T) {
	raw := `{
		"PropagationChannelId":"channel",
		"SponsorId":"sponsor",
		"TargetServerEntry":"server-entry",
		"EnableLightProxy":true,
		"EnableLightProxyFallback":true,
		"EnablePersonalLightProxyTunnels":true,
		"DisableLocalHTTPProxy":false,
		"DisableLocalSocksProxy":true,
		"TunnelPoolSize":4,
		"PacketTunnelTunFileDescriptor":11,
		"SplitTunnelOwnRegion":true,
		"SplitTunnelRegions":["US"],
		"EnableUpgradeDownload":true
	}`
	got, err := psiphonConfigForWarp(raw, " de ", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	config, err := psiphon.LoadConfig(got)
	if err != nil {
		t.Fatal(err)
	}
	if config.EgressRegion != "DE" || config.ListenInterface != "127.0.0.1" {
		t.Fatalf("unexpected tunnel config: region=%q listen=%q", config.EgressRegion, config.ListenInterface)
	}
	if config.EnableLightProxy || config.EnableLightProxyFallback || config.EnablePersonalLightProxyTunnels {
		t.Fatal("Psiphon light-proxy fallback must be disabled for country-pinned registration")
	}
	if !config.DisableLocalHTTPProxy || config.DisableLocalSocksProxy {
		t.Fatal("expected only the local SOCKS proxy to be enabled")
	}
	if config.TunnelPoolSize != 1 || config.PacketTunnelTunFileDescriptor != 0 ||
		config.SplitTunnelOwnRegion || len(config.SplitTunnelRegions) != 0 {
		t.Fatal("expected one SOCKS tunnel and no packet-tunnel device")
	}
	if config.EnableUpgradeDownload {
		t.Fatal("automatic Psiphon upgrade downloads must be disabled")
	}
}

func TestPsiphonConfigRequiresBootstrapAndCountryCode(t *testing.T) {
	raw := `{"PropagationChannelId":"channel","SponsorId":"sponsor"}`
	if _, err := psiphonConfigForWarp(raw, "DE", t.TempDir()); err == nil {
		t.Fatal("expected missing server bootstrap configuration to fail")
	}
	if _, err := psiphonConfigForWarp(raw, "Germany", t.TempDir()); err == nil {
		t.Fatal("expected non-ISO country code to fail")
	}
	if _, err := psiphonConfigForWarp("", "ZZ", t.TempDir()); err == nil {
		t.Fatal("expected unsupported egress region to fail")
	}
}

func TestPsiphonRegionOptionsAreJson(t *testing.T) {
	data, err := psiphonWarpRegionOptions()
	if err != nil {
		t.Fatal(err)
	}
	var regions []psiphonWarpRegion
	if err := json.Unmarshal(data, &regions); err != nil {
		t.Fatal(err)
	}
	foundGermany, foundUS := false, false
	for _, region := range regions {
		foundGermany = foundGermany || region.Code == "DE"
		foundUS = foundUS || region.Code == "US"
	}
	if !foundGermany || !foundUS {
		t.Fatalf("expected supported region options to include DE and US: %+v", regions)
	}
}

func TestVerifyWarpEgressRegionFailsClosed(t *testing.T) {
	originalURL := warpEgressCheckURL
	t.Cleanup(func() { warpEgressCheckURL = originalURL })

	tests := []struct {
		name string
		body string
		want bool
	}{
		{name: "matching country", body: "fl=abc\nloc=DE\n", want: true},
		{name: "different country", body: "loc=US\n", want: false},
		{name: "country missing", body: "fl=abc\n", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()
			warpEgressCheckURL = server.URL
			err := verifyWarpEgressRegion(context.Background(), server.Client(), "DE")
			if (err == nil) != tt.want {
				t.Fatalf("verifyWarpEgressRegion() error = %v, want success %v", err, tt.want)
			}
		})
	}
}
