package panel

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/parameters"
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
	psiphonTunnelGate  = make(chan struct{}, 1)
	psiphonRegionRE    = regexp.MustCompile(`^[A-Z]{2}$`)
	warpEgressCheckURL = "https://www.cloudflare.com/cdn-cgi/trace"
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

func defaultPsiphonConfig() psiphon.Config {
	return psiphon.Config{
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

	var config psiphon.Config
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
		config = *loaded
	}
	config.EgressRegion = region
	config.DataRootDirectory = dataRoot
	config.ListenInterface = ""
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
	return json.Marshal(&config)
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
	if len(message) > 1024 {
		message = message[:1024] + "..."
	}
	log.Printf("[Psiphon %s %s] %q", region, event.Type, message)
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
