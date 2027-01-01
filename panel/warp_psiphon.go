package panel

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/parameters"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/upstreamproxy"
	psiphonclient "wdtt-panel/internal/psiphonclient"
)

const maxPsiphonConfigBytes = 256 << 10

const psiphonRemoteServerListRetryPeriodMilliseconds = 5000
const psiphonWarpTunnelStartTimeoutSeconds = 45

// Keep the Psiphon client IDs, signed-list key, entry key, and exchange key in sync.
const (
	psiphonPropagationChannelID = "92AACC5BABE0944C"
	psiphonSponsorID            = "1BC527D3D09985CF"
	psiphonRemoteServerListKey  = "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM="
	psiphonServerEntryKey       = "sHuUVTWaRyh5pZwy4UguSgkwmBe0EHtJJkoF5WrxmvA="
	psiphonExchangeKey          = "DpXzloJk1Hw6aSzmKKky0xcahsEHubch81Mi6K0XMlU="
)

type psiphonWarpRegion struct {
	Code string `json:"code"`
	Name string `json:"name"`
}

var psiphonWarpRegions = []psiphonWarpRegion{
	{Code: "AT", Name: "Австрия"},
	{Code: "AU", Name: "Австралия"},
	{Code: "BE", Name: "Бельгия"},
	{Code: "BR", Name: "Бразилия"},
	{Code: "CA", Name: "Канада"},
	{Code: "CH", Name: "Швейцария"},
	{Code: "CZ", Name: "Чехия"},
	{Code: "DE", Name: "Германия"},
	{Code: "DK", Name: "Дания"},
	{Code: "ES", Name: "Испания"},
	{Code: "FI", Name: "Финляндия"},
	{Code: "FR", Name: "Франция"},
	{Code: "GB", Name: "Великобритания"},
	{Code: "ID", Name: "Индонезия"},
	{Code: "IE", Name: "Ирландия"},
	{Code: "IN", Name: "Индия"},
	{Code: "IT", Name: "Италия"},
	{Code: "JP", Name: "Япония"},
	{Code: "LT", Name: "Литва"},
	{Code: "NL", Name: "Нидерланды"},
	{Code: "NO", Name: "Норвегия"},
	{Code: "PL", Name: "Польша"},
	{Code: "RO", Name: "Румыния"},
	{Code: "RS", Name: "Сербия"},
	{Code: "SE", Name: "Швеция"},
	{Code: "SG", Name: "Сингапур"},
	{Code: "US", Name: "США"},
}

var (
	psiphonRemoteServerListURLs = []string{
		"https://s3.amazonaws.com/psiphon/web/mjr4-p23r-puwl/server_list_compressed",
		"https://www.blogsfmcancercitizen.com/web/mjr4-p23r-puwl/server_list_compressed",
		"https://www.xydiamonddbexpert.com/web/mjr4-p23r-puwl/server_list_compressed",
	}
	psiphonObfuscatedServerListURLs = []string{
		"https://s3.amazonaws.com/psiphon/web/mjr4-p23r-puwl/osl",
		"https://www.blogsfmcancercitizen.com/web/mjr4-p23r-puwl/osl",
		"https://www.xydiamonddbexpert.com/web/mjr4-p23r-puwl/osl",
	}
)

var (
	psiphonTunnelGate   = make(chan struct{}, 1)
	psiphonRegionRE     = regexp.MustCompile(`^[A-Z]{2}$`)
	psiphonNoticeURLRE  = regexp.MustCompile(`(https?|socks5h?)://[^\s"'<>]+`)
	psiphonNoticePathRE = regexp.MustCompile(`(?:[A-Za-z]:\\|/)[^\s"'<>]+`)
	warpEgressCheckURL  = "https://www.cloudflare.com/cdn-cgi/trace"
)

func validatePsiphonConfig(raw string) error {
	if len(raw) == 0 || len(raw) > maxPsiphonConfigBytes {
		return fmt.Errorf("укажите Psiphon config размером не более 256 КиБ")
	}
	config, err := psiphon.LoadConfig([]byte(raw))
	if err != nil {
		return fmt.Errorf("некорректный Psiphon config: %w", err)
	}
	if config.PropagationChannelId == "" || config.SponsorId == "" {
		return errors.New("в Psiphon config нужны PropagationChannelId и SponsorId")
	}
	hasRemoteServerList := len(config.RemoteServerListURLs) > 0 || config.RemoteServerListUrl != ""
	hasObfuscatedServerList := len(config.ObfuscatedServerListRootURLs) > 0 || config.ObfuscatedServerListRootURL != ""
	if config.TargetServerEntry == "" && !hasRemoteServerList && !hasObfuscatedServerList {
		return errors.New("Psiphon config должен содержать TargetServerEntry или доверенный источник списка серверов")
	}
	if !config.DisableRemoteServerListFetcher &&
		hasRemoteServerList &&
		config.RemoteServerListSignaturePublicKey == "" {
		return errors.New("для удалённого списка серверов Psiphon нужен RemoteServerListSignaturePublicKey")
	}
	if config.TargetServerEntry == "" && hasRemoteServerList &&
		!hasObfuscatedServerList && config.DisableRemoteServerListFetcher {
		return errors.New("удалённый список серверов отключён, а другого источника серверов нет")
	}
	return nil
}

func defaultPsiphonConfig() *psiphon.Config {
	return &psiphon.Config{
		ClientVersion:                      "1",
		PropagationChannelId:               psiphonPropagationChannelID,
		SponsorId:                          psiphonSponsorID,
		RemoteServerListDownloadFilename:   "remote_server_list",
		RemoteServerListURLs:               psiphonTransferURLs(psiphonRemoteServerListURLs),
		RemoteServerListSignaturePublicKey: psiphonRemoteServerListKey,
		ObfuscatedServerListRootURLs:       psiphonTransferURLs(psiphonObfuscatedServerListURLs),
		ServerEntrySignaturePublicKey:      psiphonServerEntryKey,
		ExchangeObfuscationKey:             psiphonExchangeKey,
		TunnelPoolSize:                     1,
	}
}

func psiphonTransferURLs(urls []string) parameters.TransferURLs {
	result := make(parameters.TransferURLs, 0, len(urls))
	for _, rawURL := range urls {
		result = append(result, &parameters.TransferURL{
			URL:               base64.StdEncoding.EncodeToString([]byte(rawURL)),
			OnlyAfterAttempts: 0,
		})
	}
	return result
}

func psiphonWarpRegionOptions() ([]byte, error) {
	return json.Marshal(psiphonWarpRegions)
}

func psiphonConfigForWarp(raw, region, dataRoot string) ([]byte, error) {
	return psiphonConfigForRoute(raw, region, dataRoot, 0)
}

func psiphonConfigForRoute(raw, region, dataRoot string, socksPort int) ([]byte, error) {
	return psiphonConfigForRouteWithUpstream(raw, region, dataRoot, socksPort, "")
}

func psiphonConfigForRouteWithUpstream(raw, region, dataRoot string, socksPort int, upstreamProxyURL string) ([]byte, error) {
	region = strings.ToUpper(strings.TrimSpace(region))
	if !psiphonRegionRE.MatchString(region) {
		return nil, errors.New("укажите двухбуквенный код страны ISO 3166-1, например DE")
	}
	foundRegion := false
	for _, supported := range psiphonWarpRegions {
		if supported.Code == region {
			foundRegion = true
			break
		}
	}
	if !foundRegion {
		return nil, fmt.Errorf("регион Psiphon %s пока не входит в список доступных вариантов", region)
	}

	var config *psiphon.Config
	if strings.TrimSpace(raw) == "" {
		config = defaultPsiphonConfig()
	} else {
		if err := validatePsiphonConfig(raw); err != nil {
			return nil, err
		}
		loaded, err := psiphon.LoadConfig([]byte(raw))
		if err != nil {
			return nil, fmt.Errorf("некорректный Psiphon config: %w", err)
		}
		config = loaded
	}
	config.EgressRegion = region
	config.DataRootDirectory = dataRoot
	config.ListenInterface = ""
	if upstreamProxyURL != "" {
		config.UpstreamProxyURL = upstreamProxyURL
	} else if isPsiphonLocalRouteProxy(config.UpstreamProxyURL) {
		config.UpstreamProxyURL = ""
	}
	config.UseUnixDomainSockets = false
	retryPeriod := psiphonRemoteServerListRetryPeriodMilliseconds
	config.FetchRemoteServerListRetryPeriodMilliseconds = &retryPeriod
	config.LocalSocksProxyPort = socksPort
	config.DisableLocalSocksProxy = false
	config.DisableLocalHTTPProxy = true
	config.EnableLightProxy = false
	config.EnableLightProxyFallback = false
	config.EnablePersonalLightProxyTunnels = false
	// Diagnostic notices are filtered to Error/Warning and written to the service log.
	config.EmitDiagnosticNotices = true
	config.EmitDiagnosticNetworkParameters = false
	config.EnableUpgradeDownload = false
	config.DisableTunnels = false
	config.InproxyEnableProxy = false
	config.TunnelPoolSize = 1
	config.SplitTunnelOwnRegion = false
	config.SplitTunnelRegions = nil
	config.PacketTunnelTunFileDescriptor = 0
	config.PacketTunnelTransparentDNSIPv4Address = ""
	config.PacketTunnelTransparentDNSIPv6Address = ""
	return json.Marshal(config)
}

func withPsiphonWarpClient(ctx context.Context, rawConfig, region string, action func(*http.Client) error) error {
	select {
	case psiphonTunnelGate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-psiphonTunnelGate }()

	dataRoot, err := os.MkdirTemp("", "wdtt-psiphon-warp-")
	if err != nil {
		return fmt.Errorf("создание временной папки Psiphon: %w", err)
	}
	defer os.RemoveAll(dataRoot)

	configJSON, err := psiphonConfigForWarp(rawConfig, region, dataRoot)
	if err != nil {
		return err
	}
	startTimeout := psiphonWarpTunnelStartTimeoutSeconds
	networkID := "UNKNOWN"
	platform := "Linux"
	tunnelCtx, cancel := context.WithTimeout(ctx, time.Duration(startTimeout)*time.Second)
	defer cancel()
	tunnel, err := psiphonclient.StartTunnel(
		tunnelCtx,
		configJSON,
		"",
		psiphonclient.Parameters{
			DataRootDirectory:             &dataRoot,
			ClientPlatform:                &platform,
			NetworkID:                     &networkID,
			EstablishTunnelTimeoutSeconds: &startTimeout,
			DisableLocalHTTPProxy:         boolPointer(true),
			DisableLocalSocksProxy:        boolPointer(false),
		},
		nil,
		func(event psiphonclient.NoticeEvent) {
			logPsiphonNotice(region, event)
		},
	)
	if startErr := psiphonTunnelStartError(tunnel, err, region); startErr != nil {
		if tunnel != nil {
			tunnel.Stop()
		}
		return startErr
	}
	defer tunnel.Stop()
	if tunnel.SOCKSProxyPort < 1 || tunnel.SOCKSProxyPort > 65535 {
		return errors.New("Psiphon не запустил локальный SOCKS-прокси")
	}

	proxyURL, err := url.Parse(fmt.Sprintf("socks5h://127.0.0.1:%d", tunnel.SOCKSProxyPort))
	if err != nil {
		return fmt.Errorf("адрес Psiphon SOCKS-прокси: %w", err)
	}
	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		},
	}
	defer client.CloseIdleConnections()

	if err := verifyWarpEgressRegion(ctx, client, region); err != nil {
		return err
	}
	return action(client)
}

func psiphonTunnelStartError(tunnel *psiphonclient.PsiphonTunnel, err error, region string) error {
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("истекло время ожидания запуска Psiphon в регионе %s (%d секунд)", strings.ToUpper(strings.TrimSpace(region)), psiphonWarpTunnelStartTimeoutSeconds)
		}
		return fmt.Errorf("Psiphon не подключился к стране %s: %w", strings.ToUpper(strings.TrimSpace(region)), err)
	}
	if tunnel == nil {
		return errors.New("Psiphon не вернул туннель")
	}
	return nil
}

func logPsiphonNotice(region string, event psiphonclient.NoticeEvent) {
	if event.Type != "Error" && event.Type != "Warning" {
		return
	}
	message, ok := event.Data["message"].(string)
	if !ok || strings.TrimSpace(message) == "" {
		return
	}
	message = sanitizePsiphonNotice(message)
	log.Printf("[Psiphon %s %s] %q", region, event.Type, message)
}

func sanitizePsiphonNotice(message string) string {
	if len(message) > 1024 {
		message = message[:1024] + "..."
	}
	message = psiphonNoticeURLRE.ReplaceAllStringFunc(message, func(rawURL string) string {
		parsed, err := url.Parse(rawURL)
		if err != nil || parsed.Hostname() == "" {
			return "[URL скрыт]"
		}
		return "[URL скрыт; host=" + parsed.Hostname() + "]"
	})
	message = psiphonNoticePathRE.ReplaceAllString(message, "[путь скрыт]")
	return message
}

func isPsiphonLocalRouteProxy(rawURL string) bool {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Hostname() == "" {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	ip := net.ParseIP(host)
	isLoopback := host == "localhost" || (ip != nil && ip.IsLoopback())
	if !isLoopback {
		return false
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil {
		return false
	}
	return port >= psiphonRoutePortBase && port < psiphonRoutePortBase+len(psiphonWarpRegions)
}

func psiphonUpstreamDiagnostic(rawConfig, upstreamProxyURL string) (source, mode, host string, port int) {
	source = "builtin"
	if strings.TrimSpace(rawConfig) != "" {
		source = "custom"
	}
	if upstreamProxyURL != "" {
		return source, "warp", "127.0.0.1", psiphonWarpProxyPort
	}
	if strings.TrimSpace(rawConfig) == "" {
		return source, "direct", "", 0
	}
	config, err := psiphon.LoadConfig([]byte(rawConfig))
	if err != nil {
		return "invalid", "unknown", "", 0
	}
	rawURL := strings.TrimSpace(config.UpstreamProxyURL)
	if rawURL == "" {
		return source, "direct", "", 0
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return source, "custom-invalid", "", 0
	}
	host = parsed.Hostname()
	port, _ = strconv.Atoi(parsed.Port())
	if isPsiphonLocalRouteProxy(rawURL) {
		return source, "stale-local-cleared", host, port
	}
	return source, "custom", host, port
}

func logPsiphonBootstrapDiagnostics(region string) {
	upstreamProxyURL, err := psiphonWarpProxyURL()
	if err != nil {
		log.Printf("[Psiphon bootstrap preflight] region=%s proxy=unknown error=%s",
			strings.ToUpper(strings.TrimSpace(region)), sanitizePsiphonNotice(err.Error()))
		return
	}
	proxyMode := "direct"
	if upstreamProxyURL != "" {
		proxyMode = "warp"
	}
	type source struct {
		kind string
		url  string
	}
	sources := make([]source, 0, len(psiphonRemoteServerListURLs)+len(psiphonObfuscatedServerListURLs))
	for _, rawURL := range psiphonRemoteServerListURLs {
		sources = append(sources, source{kind: "server-list", url: rawURL})
	}
	for _, rawURL := range psiphonObfuscatedServerListURLs {
		sources = append(sources, source{kind: "obfuscated-list", url: rawURL})
	}
	type result struct {
		source     source
		status     int
		bytesRead  int64
		duration   time.Duration
		errorClass string
	}
	results := make(chan result, len(sources))
	var workers sync.WaitGroup
	for _, item := range sources {
		item := item
		workers.Add(1)
		go func() {
			defer workers.Done()
			started := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, item.url, nil)
			if err != nil {
				results <- result{source: item, duration: time.Since(started), errorClass: "invalid_request"}
				return
			}
			transport := &http.Transport{}
			if upstreamProxyURL != "" {
				transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
					dialer := &net.Dialer{Timeout: 5 * time.Second}
					proxyDial := upstreamproxy.NewProxyDialFunc(&upstreamproxy.UpstreamProxyConfig{
						ForwardDialFunc: func(network, addr string) (net.Conn, error) {
							return dialer.DialContext(ctx, network, addr)
						},
						ProxyURIString: upstreamProxyURL,
					})
					return proxyDial(network, addr)
				}
			}
			client := &http.Client{
				Transport: transport,
				Timeout:   10 * time.Second,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
			defer client.CloseIdleConnections()
			resp, err := client.Do(req)
			if err != nil {
				class := "request_error"
				if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
					class = "timeout"
				} else if errors.Is(err, io.EOF) {
					class = "eof"
				}
				results <- result{source: item, duration: time.Since(started), errorClass: class}
				return
			}
			defer resp.Body.Close()
			read, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			class := "ok"
			if readErr != nil {
				class = "read_error"
				if errors.Is(readErr, io.EOF) {
					class = "eof"
				}
			} else if resp.StatusCode >= 300 && resp.StatusCode < 400 {
				class = "redirect_not_followed"
			} else if resp.StatusCode < 200 || resp.StatusCode >= 400 {
				class = "http_error"
			}
			results <- result{source: item, status: resp.StatusCode, bytesRead: read, duration: time.Since(started), errorClass: class}
		}()
	}
	workers.Wait()
	close(results)
	for item := range results {
		host := ""
		if parsed, err := url.Parse(item.source.url); err == nil {
			host = parsed.Hostname()
		}
		log.Printf("[Psiphon bootstrap preflight] region=%s proxy=%s source=%s host=%s http_status=%d bytes_read=%d duration_ms=%d result=%s",
			strings.ToUpper(strings.TrimSpace(region)), proxyMode, item.source.kind, host, item.status, item.bytesRead,
			item.duration.Milliseconds(), item.errorClass)
	}
}

func boolPointer(value bool) *bool {
	return &value
}

func verifyWarpEgressRegion(ctx context.Context, client *http.Client, region string) error {
	_, _, err := psiphonEgressInfo(ctx, client, region)
	return err
}

func psiphonEgressInfo(ctx context.Context, client *http.Client, region string) (string, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, warpEgressCheckURL, nil)
	if err != nil {
		return "", "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("не удалось проверить страну выхода Psiphon: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("проверка страны выхода вернула HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	if err != nil {
		return "", "", fmt.Errorf("чтение проверки страны выхода: %w", err)
	}
	country, ip := "", ""
	for _, line := range strings.Split(string(body), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch key {
		case "loc":
			country = value
		case "ip":
			ip = value
		}
	}
	if country == "" {
		return "", "", errors.New("Cloudflare не сообщил страну выхода Psiphon")
	}
	if !strings.EqualFold(country, strings.TrimSpace(region)) {
		return country, ip, fmt.Errorf("выход Psiphon определён как %s, ожидалась страна %s", country, strings.ToUpper(strings.TrimSpace(region)))
	}
	return country, ip, nil
}
