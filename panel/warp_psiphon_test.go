package panel

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon"
)

func TestPsiphonTunnelStartErrorHandlesNilTunnel(t *testing.T) {
	err := psiphonTunnelStartError(nil, errors.New("clientlib: StartTunnel called multiple times"), "US")
	if err == nil || !strings.Contains(err.Error(), "US") {
		t.Fatalf("expected a region-specific start error, got %v", err)
	}
	if err := psiphonTunnelStartError(nil, nil, "US"); err == nil {
		t.Fatal("expected a missing tunnel to return an error")
	}
}

func TestPsiphonTunnelStartErrorExplainsTimeout(t *testing.T) {
	err := psiphonTunnelStartError(nil, context.DeadlineExceeded, "CA")
	if err == nil || !strings.Contains(err.Error(), "ожидания запуска") || !strings.Contains(err.Error(), "CA") {
		t.Fatalf("expected an explicit region-specific timeout, got %v", err)
	}
}

func TestSanitizePsiphonNoticeHidesURLsAndPaths(t *testing.T) {
	message := sanitizePsiphonNotice(`fetch https://example.test/private/path?token=secret; proxy socks5://user:password@proxy.test:1080 failed at /var/lib/psiphon/cache`)
	if !strings.Contains(message, "host=example.test") || strings.Contains(message, "secret") ||
		strings.Contains(message, "user") || strings.Contains(message, "password") ||
		!strings.Contains(message, "host=proxy.test") ||
		strings.Contains(message, "/private/path") || strings.Contains(message, "/var/lib/psiphon") ||
		!strings.Contains(message, "[URL скрыт") ||
		!strings.Contains(message, "[путь скрыт]") {
		t.Fatalf("expected URL paths, query values, and local paths to be redacted while retaining the host, got %q", message)
	}
}

func TestPsiphonDefaultBootstrapIsComplete(t *testing.T) {
	raw, err := psiphonConfigForRoute("", "DE", t.TempDir(), 0)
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
	if config.FetchRemoteServerListRetryPeriodMilliseconds == nil ||
		*config.FetchRemoteServerListRetryPeriodMilliseconds != psiphonRemoteServerListRetryPeriodMilliseconds {
		t.Fatal("expected Psiphon server-list retries to use the configured short interval")
	}
	for _, sources := range [][]string{psiphonRemoteServerListURLs, psiphonObfuscatedServerListURLs} {
		for _, source := range sources {
			if strings.Contains(source, "herbxdiiincorporated.com") {
				t.Fatalf("known unavailable Psiphon source is configured: %s", source)
			}
		}
	}
}

func TestPsiphonConfigForRoutePinsRegionAndDisablesFallback(t *testing.T) {
	raw := `{
		"PropagationChannelId":"channel",
		"SponsorId":"sponsor",
		"TargetServerEntry":"server-entry",
		"EnableLightProxy":true,
		"EnableLightProxyFallback":true,
		"EnablePersonalLightProxyTunnels":true,
		"DisableLocalHTTPProxy":false,
		"DisableLocalSocksProxy":true,
		"ListenInterface":"any",
		"FetchRemoteServerListRetryPeriodMilliseconds":30000,
		"TunnelPoolSize":4,
		"PacketTunnelTunFileDescriptor":11,
		"SplitTunnelOwnRegion":true,
		"SplitTunnelRegions":["US"],
		"EnableUpgradeDownload":true
	}`
	got, err := psiphonConfigForRoute(raw, " de ", t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	config, err := psiphon.LoadConfig(got)
	if err != nil {
		t.Fatal(err)
	}
	if config.EgressRegion != "DE" || config.ListenInterface != "" {
		t.Fatalf("unexpected tunnel config: region=%q listen=%q", config.EgressRegion, config.ListenInterface)
	}
	if config.FetchRemoteServerListRetryPeriodMilliseconds == nil ||
		*config.FetchRemoteServerListRetryPeriodMilliseconds != psiphonRemoteServerListRetryPeriodMilliseconds {
		t.Fatal("Psiphon server-list retry period must be capped for WARP registration")
	}
	if config.EnableLightProxy || config.EnableLightProxyFallback || config.EnablePersonalLightProxyTunnels {
		t.Fatal("Psiphon light-proxy fallback must be disabled for country-pinned registration")
	}
	if !config.EmitDiagnosticNotices || config.EmitDiagnosticNetworkParameters {
		t.Fatal("expected filtered diagnostic notices without network parameters")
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

func TestPsiphonRouteConfigUsesStableSOCKSPort(t *testing.T) {
	raw := `{"PropagationChannelId":"channel","SponsorId":"sponsor","TargetServerEntry":"server-entry"}`
	configJSON, err := psiphonConfigForRoute(raw, "jp", t.TempDir(), 30017)
	if err != nil {
		t.Fatal(err)
	}
	config, err := psiphon.LoadConfig(configJSON)
	if err != nil {
		t.Fatal(err)
	}
	if config.EgressRegion != "JP" || config.LocalSocksProxyPort != 30017 {
		t.Fatalf("unexpected route worker config: region=%q port=%d", config.EgressRegion, config.LocalSocksProxyPort)
	}
}

func TestPsiphonConfigRequiresBootstrapAndCountryCode(t *testing.T) {
	raw := `{"PropagationChannelId":"channel","SponsorId":"sponsor"}`
	if _, err := psiphonConfigForRoute(raw, "DE", t.TempDir(), 0); err == nil {
		t.Fatal("expected missing server bootstrap configuration to fail")
	}
	if _, err := psiphonConfigForRoute(raw, "Germany", t.TempDir(), 0); err == nil {
		t.Fatal("expected non-ISO country code to fail")
	}
	if _, err := psiphonConfigForRoute("", "ZZ", t.TempDir(), 0); err == nil {
		t.Fatal("expected unsupported egress region to fail")
	}
}

func TestPsiphonAdditionalRegionsAreAccepted(t *testing.T) {
	raw := `{"PropagationChannelId":"channel","SponsorId":"sponsor","TargetServerEntry":"server-entry"}`
	for _, region := range []string{"AU", "BE", "CA", "DK", "FI", "FR", "ID", "IN", "JP", "RS", "SE", "SG"} {
		t.Run(region, func(t *testing.T) {
			configJSON, err := psiphonConfigForRoute(raw, region, t.TempDir(), 0)
			if err != nil {
				t.Fatal(err)
			}
			config, err := psiphon.LoadConfig(configJSON)
			if err != nil {
				t.Fatal(err)
			}
			if config.EgressRegion != region {
				t.Fatalf("expected egress region %q, got %q", region, config.EgressRegion)
			}
		})
	}
}

func TestPsiphonEgressInfoReturnsCountryAndIP(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ip=203.0.113.8\nloc=JP\n"))
	}))
	defer server.Close()
	originalURL := warpEgressCheckURL
	warpEgressCheckURL = server.URL
	t.Cleanup(func() { warpEgressCheckURL = originalURL })
	country, ip, err := psiphonEgressInfo(context.Background(), server.Client(), "JP")
	if err != nil {
		t.Fatal(err)
	}
	if country != "JP" || ip != "203.0.113.8" {
		t.Fatalf("egress info = country %q, IP %q", country, ip)
	}
}
