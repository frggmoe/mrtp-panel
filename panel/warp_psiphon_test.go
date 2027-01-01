package panel

import (
	"context"
	"encoding/json"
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
		"ListenInterface":"any",
		"FetchRemoteServerListRetryPeriodMilliseconds":30000,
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

func TestPsiphonRouteConfigUsesWarpUpstreamProxy(t *testing.T) {
	raw := `{"PropagationChannelId":"channel","SponsorId":"sponsor","TargetServerEntry":"server-entry","UpstreamProxyURL":"socks5://old-proxy:1080"}`
	configJSON, err := psiphonConfigForRouteWithUpstream(raw, "jp", t.TempDir(), 30017, "socks5://127.0.0.1:32000")
	if err != nil {
		t.Fatal(err)
	}
	config, err := psiphon.LoadConfig(configJSON)
	if err != nil {
		t.Fatal(err)
	}
	if config.UpstreamProxyURL != "socks5://127.0.0.1:32000" {
		t.Fatalf("Psiphon upstream proxy = %q", config.UpstreamProxyURL)
	}
}

func TestPsiphonRouteConfigClearsStaleUpstreamWithoutWarp(t *testing.T) {
	raw := `{"PropagationChannelId":"channel","SponsorId":"sponsor","TargetServerEntry":"server-entry","UpstreamProxyURL":"socks5://127.0.0.1:30003"}`
	configJSON, err := psiphonConfigForRouteWithUpstream(raw, "jp", t.TempDir(), 30017, "")
	if err != nil {
		t.Fatal(err)
	}
	config, err := psiphon.LoadConfig(configJSON)
	if err != nil {
		t.Fatal(err)
	}
	if config.UpstreamProxyURL != "" {
		t.Fatalf("stale upstream proxy remained without Xray WARP: %q", config.UpstreamProxyURL)
	}
}

func TestPsiphonRouteConfigPreservesExternalUpstreamWithoutWarp(t *testing.T) {
	raw := `{"PropagationChannelId":"channel","SponsorId":"sponsor","TargetServerEntry":"server-entry","UpstreamProxyURL":"socks5://external-proxy.test:1080"}`
	configJSON, err := psiphonConfigForRouteWithUpstream(raw, "jp", t.TempDir(), 30017, "")
	if err != nil {
		t.Fatal(err)
	}
	config, err := psiphon.LoadConfig(configJSON)
	if err != nil {
		t.Fatal(err)
	}
	if config.UpstreamProxyURL != "socks5://external-proxy.test:1080" {
		t.Fatalf("external upstream proxy was not preserved: %q", config.UpstreamProxyURL)
	}
}

func TestPsiphonLocalRouteProxyDetection(t *testing.T) {
	for _, rawURL := range []string{
		"socks5://127.0.0.1:30003",
		"socks5h://localhost:30017",
		"http://[::1]:30000",
	} {
		if !isPsiphonLocalRouteProxy(rawURL) {
			t.Fatalf("expected local Psiphon route proxy to be detected: %s", rawURL)
		}
	}
	for _, rawURL := range []string{
		"socks5://external-proxy.test:1080",
		"socks5://127.0.0.1:32000",
		"socks5://127.0.0.1:31017",
	} {
		if isPsiphonLocalRouteProxy(rawURL) {
			t.Fatalf("unexpected local Psiphon route proxy: %s", rawURL)
		}
	}
}

func TestPsiphonUpstreamDiagnosticIdentifiesStaleLocalProxy(t *testing.T) {
	raw := `{"PropagationChannelId":"channel","SponsorId":"sponsor","TargetServerEntry":"server-entry","UpstreamProxyURL":"socks5://127.0.0.1:30003"}`
	source, mode, host, port := psiphonUpstreamDiagnostic(raw, "")
	if source != "custom" || mode != "stale-local-cleared" ||
		host != "127.0.0.1" || port != 30003 {
		t.Fatalf("unexpected stale proxy diagnostic: source=%s mode=%s host=%s port=%d",
			source, mode, host, port)
	}
}

func TestPsiphonUpstreamDiagnosticIdentifiesWarpAndExternal(t *testing.T) {
	raw := `{"PropagationChannelId":"channel","SponsorId":"sponsor","TargetServerEntry":"server-entry","UpstreamProxyURL":"socks5://external-proxy.test:1080"}`
	source, mode, host, port := psiphonUpstreamDiagnostic(raw, "socks5://127.0.0.1:32000")
	if source != "custom" || mode != "warp" || host != "127.0.0.1" || port != 32000 {
		t.Fatalf("unexpected WARP diagnostic: source=%s mode=%s host=%s port=%d",
			source, mode, host, port)
	}
	source, mode, host, port = psiphonUpstreamDiagnostic(raw, "")
	if source != "custom" || mode != "custom" ||
		host != "external-proxy.test" || port != 1080 {
		t.Fatalf("unexpected external diagnostic: source=%s mode=%s host=%s port=%d",
			source, mode, host, port)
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

func TestPsiphonAdditionalRegionsAreAccepted(t *testing.T) {
	raw := `{"PropagationChannelId":"channel","SponsorId":"sponsor","TargetServerEntry":"server-entry"}`
	for _, region := range []string{"AU", "BE", "CA", "DK", "FI", "FR", "ID", "IN", "JP", "RS", "SE", "SG"} {
		t.Run(region, func(t *testing.T) {
			configJSON, err := psiphonConfigForWarp(raw, region, t.TempDir())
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

func TestPsiphonRegionOptionsAreJson(t *testing.T) {
	data, err := psiphonWarpRegionOptions()
	if err != nil {
		t.Fatal(err)
	}
	var regions []psiphonWarpRegion
	if err := json.Unmarshal(data, &regions); err != nil {
		t.Fatal(err)
	}
	expectedAdditionalRegions := map[string]string{
		"AU": "Австралия",
		"BE": "Бельгия",
		"CA": "Канада",
		"DK": "Дания",
		"FI": "Финляндия",
		"FR": "Франция",
		"ID": "Индонезия",
		"IN": "Индия",
		"JP": "Япония",
		"RS": "Сербия",
		"SE": "Швеция",
		"SG": "Сингапур",
	}
	foundGermany, foundUS := false, false
	foundRegions := make(map[string]string, len(regions))
	for _, region := range regions {
		foundGermany = foundGermany || region.Code == "DE"
		foundUS = foundUS || region.Code == "US"
		foundRegions[region.Code] = region.Name
	}
	if !foundGermany || !foundUS {
		t.Fatalf("expected supported region options to include DE and US: %+v", regions)
	}
	for code, name := range expectedAdditionalRegions {
		if foundRegions[code] != name {
			t.Errorf("expected region %s to be named %q, got %q", code, name, foundRegions[code])
		}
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
