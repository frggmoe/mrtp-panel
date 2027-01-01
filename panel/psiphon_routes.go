package panel

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	psiphonclient "wdtt-panel/internal/psiphonclient"
)

const (
	PsiphonRouteWorkerArg          = "-psiphon-route-worker"
	psiphonRoutePortBase           = 30000
	psiphonDNSPortBase             = 31000
	psiphonRouteMaxWorkers         = 2
	psiphonDoHEndpoint             = "https://cloudflare-dns.com/dns-query"
	psiphonRouteWorkerReadyTimeout = 90 * time.Second
	psiphonRouteHealthInterval     = 30 * time.Second
	psiphonRouteHealthTimeout      = 15 * time.Second
	psiphonRouteHealthFailures     = 4
)

type psiphonUserRoute struct {
	SubID          string `json:"sub_id"`
	Region         string `json:"region"`
	FallbackDirect bool   `json:"fallback_direct"`
	WorkerActive   bool   `json:"-"`
}

type psiphonRouteWorkerInput struct {
	Mode             string `json:"mode"`
	Region           string `json:"region"`
	RawConfig        string `json:"raw_config"`
	DataRoot         string `json:"data_root"`
	Port             int    `json:"port"`
	UpstreamProxyURL string `json:"upstream_proxy_url,omitempty"`
}

type psiphonRouteWorkerOutput struct {
	Success bool   `json:"success"`
	Port    int    `json:"port,omitempty"`
	Country string `json:"country,omitempty"`
	IP      string `json:"ip,omitempty"`
	Error   string `json:"error,omitempty"`
}

type psiphonRouteWorker struct {
	region string
	ctx    context.Context
	cancel context.CancelFunc
	ready  chan struct{}
	err    error
	active bool
}

type psiphonRouteProcess struct {
	cmd  *exec.Cmd
	done <-chan error
}

type psiphonRouteManager struct {
	ctx     context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	workers map[string]*psiphonRouteWorker
}

var (
	psiphonRouteManagerMu sync.Mutex
	psiphonRoutes         *psiphonRouteManager
)

func psiphonRegionPort(region string) (int, error) {
	region = strings.ToUpper(strings.TrimSpace(region))
	for i, supported := range psiphonWarpRegions {
		if supported.Code == region {
			return psiphonRoutePortBase + i, nil
		}
	}
	return 0, fmt.Errorf("регион Psiphon %q не поддерживается", region)
}

func psiphonDNSPort(region string) (int, error) {
	region = strings.ToUpper(strings.TrimSpace(region))
	for i, supported := range psiphonWarpRegions {
		if supported.Code == region {
			return psiphonDNSPortBase + i, nil
		}
	}
	return 0, fmt.Errorf("регион Psiphon %q не поддерживается", region)
}

func psiphonWarpProxyURL() (string, error) {
	raw, err := loadXrayConfigRaw()
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", fmt.Errorf("загрузка Xray config для Psiphon: %w", err)
	}
	hasWarp, err := xrayConfigHasOutboundTag(raw, "warp")
	if err != nil {
		return "", fmt.Errorf("проверка WARP outbound для Psiphon: %w", err)
	}
	if !hasWarp {
		return "", nil
	}
	return fmt.Sprintf("socks5://127.0.0.1:%d", psiphonWarpProxyPort), nil
}

func ensurePsiphonWarpProxyRuntime() (string, error) {
	upstreamProxyURL, err := psiphonWarpProxyURL()
	if err != nil || upstreamProxyURL == "" {
		return upstreamProxyURL, err
	}
	data, err := os.ReadFile(xrayConfigPath)
	if err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("чтение runtime Xray config для Psiphon: %w", err)
	}
	configured := false
	if err == nil {
		var cfg map[string]interface{}
		if err := json.Unmarshal(data, &cfg); err != nil {
			return "", fmt.Errorf("разбор runtime Xray config для Psiphon: %w", err)
		}
		inbounds, _ := cfg["inbounds"].([]interface{})
		routing, _ := cfg["routing"].(map[string]interface{})
		rules, _ := routing["rules"].([]interface{})
		hasInbound, hasRule := false, false
		for _, entry := range inbounds {
			inbound, _ := entry.(map[string]interface{})
			if inbound["tag"] == psiphonWarpProxyInboundTag && isPsiphonWarpProxyInbound(inbound) {
				hasInbound = true
				break
			}
		}
		for _, entry := range rules {
			rule, _ := entry.(map[string]interface{})
			if isPsiphonWarpProxyRule(rule) {
				hasRule = true
				break
			}
		}
		configured = hasInbound && hasRule
	}
	if !configured {
		if err := applyPsiphonRuntimeConfig(); err != nil {
			return "", fmt.Errorf("подготовка локального WARP-прокси для Psiphon: %w", err)
		}
	}
	return upstreamProxyURL, nil
}

func activePsiphonUserRoutes() ([]psiphonUserRoute, error) {
	if panelDB == nil {
		return nil, nil
	}
	rows, err := panelDB.Query(`SELECT DISTINCT r.sub_id,r.region,r.fallback_direct
		FROM psiphon_user_routes r
		JOIN wdtt_users u ON u.sub_id=r.sub_id
		WHERE r.region<>''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	routes := []psiphonUserRoute{}
	for rows.Next() {
		var route psiphonUserRoute
		if err := rows.Scan(&route.SubID, &route.Region, &route.FallbackDirect); err != nil {
			return nil, err
		}
		route.Region = strings.ToUpper(strings.TrimSpace(route.Region))
		if _, err := psiphonRegionPort(route.Region); err != nil {
			return nil, err
		}
		routes = append(routes, route)
	}
	return routes, rows.Err()
}

func psiphonUserExists(subID string) (bool, error) {
	var exists int
	err := panelDB.QueryRow(`SELECT 1 FROM wdtt_users WHERE sub_id=? LIMIT 1`, subID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func psiphonRouteConfigured(region string) bool {
	routes, err := activePsiphonUserRoutes()
	if err != nil {
		log.Printf("Psiphon route state: %v", err)
		return false
	}
	for _, route := range routes {
		if route.Region == region {
			return true
		}
	}
	return false
}

func refreshPsiphonFallbackRoutes(region string) {
	routes, err := activePsiphonUserRoutes()
	if err != nil {
		log.Printf("Psiphon fallback route state: %v", err)
		return
	}
	for _, route := range routes {
		if strings.EqualFold(route.Region, region) && route.FallbackDirect {
			if err := applyPsiphonRuntimeConfig(); err != nil {
				log.Printf("Psiphon fallback route update for %s: %v", region, err)
			}
			return
		}
	}
}

func newPsiphonRouteManager() *psiphonRouteManager {
	ctx, cancel := context.WithCancel(context.Background())
	return &psiphonRouteManager{
		ctx:     ctx,
		cancel:  cancel,
		workers: make(map[string]*psiphonRouteWorker),
	}
}

func startPsiphonRouteManager() (*psiphonRouteManager, error) {
	manager := newPsiphonRouteManager()
	routes, err := activePsiphonUserRoutes()
	if err != nil {
		manager.cancel()
		return nil, err
	}
	psiphonRouteManagerMu.Lock()
	if psiphonRoutes != nil {
		psiphonRoutes.cancel()
	}
	psiphonRoutes = manager
	psiphonRouteManagerMu.Unlock()
	seen := map[string]bool{}
	for _, route := range routes {
		if seen[route.Region] {
			continue
		}
		seen[route.Region] = true
		go func(region string) {
			if err := manager.EnsureRegion(region); err != nil {
				log.Printf("Psiphon worker %s startup: %s", region, sanitizePsiphonNotice(err.Error()))
			}
		}(route.Region)
	}
	return manager, nil
}

func restartPsiphonWorkersForWarpChange() {
	psiphonRouteManagerMu.Lock()
	manager := psiphonRoutes
	psiphonRouteManagerMu.Unlock()
	if manager != nil {
		manager.RestartWorkers()
	}
}

func (m *psiphonRouteManager) Close() {
	m.cancel()
	m.mu.Lock()
	for _, worker := range m.workers {
		worker.cancel()
	}
	m.mu.Unlock()
	psiphonRouteManagerMu.Lock()
	if psiphonRoutes == m {
		psiphonRoutes = nil
	}
	psiphonRouteManagerMu.Unlock()
}

func (m *psiphonRouteManager) EnsureRegion(region string) error {
	region = strings.ToUpper(strings.TrimSpace(region))
	port, err := psiphonRegionPort(region)
	if err != nil {
		return err
	}
	m.mu.Lock()
	if worker := m.workers[region]; worker != nil {
		m.mu.Unlock()
		select {
		case <-worker.ready:
			m.mu.Lock()
			active, workerErr := worker.active, worker.err
			m.mu.Unlock()
			if active {
				return nil
			}
			return workerErr
		case <-m.ctx.Done():
			return m.ctx.Err()
		}
	}
	if len(m.workers) >= psiphonRouteMaxWorkers {
		m.mu.Unlock()
		return fmt.Errorf("достигнут лимит в %d одновременных регионов Psiphon; отключите другой регион", psiphonRouteMaxWorkers)
	}
	ctx, cancel := context.WithCancel(m.ctx)
	worker := &psiphonRouteWorker{
		region: region,
		ctx:    ctx,
		cancel: cancel,
		ready:  make(chan struct{}),
	}
	m.workers[region] = worker
	m.mu.Unlock()
	go m.runWorker(worker, port)
	select {
	case <-worker.ready:
		return worker.err
	case <-m.ctx.Done():
		return m.ctx.Err()
	}
}

func (m *psiphonRouteManager) runWorker(worker *psiphonRouteWorker, port int) {
	firstAttempt := true
	diagnosticsLogged := false
	backoff := 5 * time.Second
	for {
		proc, err := launchPsiphonRouteWorker(worker.ctx, worker.region, port, "persistent")
		if err == nil {
			m.setWorkerActive(worker, true)
		}
		if firstAttempt {
			worker.err = err
			close(worker.ready)
			firstAttempt = false
			if err != nil && !psiphonRouteConfigured(worker.region) {
				m.removeWorker(worker)
				return
			}
		}
		if err != nil {
			if !diagnosticsLogged {
				diagnosticsLogged = true
				go logPsiphonBootstrapDiagnostics(worker.region)
			}
			log.Printf("Psiphon worker %s: %s", worker.region, sanitizePsiphonNotice(err.Error()))
			if !psiphonRouteConfigured(worker.region) {
				m.removeWorker(worker)
				return
			}
			if !waitForPsiphonRetry(worker.ctx, backoff) {
				m.removeWorker(worker)
				return
			}
			if backoff < time.Minute {
				backoff *= 2
			}
			continue
		}
		backoff = 5 * time.Second
		err = m.waitForWorker(worker, proc, port)
		if worker.ctx.Err() != nil {
			stopPsiphonRouteProcess(proc)
			m.removeWorker(worker)
			return
		}
		m.setWorkerActive(worker, false)
		log.Printf("Psiphon worker %s exited: %v", worker.region, err)
		if !psiphonRouteConfigured(worker.region) {
			m.removeWorker(worker)
			return
		}
		if !waitForPsiphonRetry(worker.ctx, backoff) {
			m.removeWorker(worker)
			return
		}
		if backoff < time.Minute {
			backoff *= 2
		}
	}
}

func (m *psiphonRouteManager) setWorkerActive(worker *psiphonRouteWorker, active bool) {
	m.mu.Lock()
	changed := false
	if m.workers[worker.region] == worker && worker.active != active {
		worker.active = active
		changed = true
	}
	m.mu.Unlock()
	if changed {
		refreshPsiphonFallbackRoutes(worker.region)
	}
}

func (m *psiphonRouteManager) waitForWorker(worker *psiphonRouteWorker, proc *psiphonRouteProcess, port int) error {
	ticker := time.NewTicker(psiphonRouteHealthInterval)
	defer ticker.Stop()
	failures := 0
	restartRequested := false
	for {
		select {
		case err := <-proc.done:
			return err
		case <-worker.ctx.Done():
			return worker.ctx.Err()
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(worker.ctx, psiphonRouteHealthTimeout)
			_, _, err := probePsiphonSocks(ctx, port, worker.region)
			cancel()
			if err == nil {
				failures = 0
				m.setWorkerActive(worker, true)
				continue
			}
			failures++
			log.Printf("Psiphon worker %s health check failed (%d/%d): %s",
				worker.region, failures, psiphonRouteHealthFailures, sanitizePsiphonNotice(err.Error()))
			m.setWorkerActive(worker, false)
			if failures < psiphonRouteHealthFailures {
				continue
			}
			if restartRequested {
				continue
			}
			restartRequested = true
			log.Printf("Psiphon worker %s health checks failed repeatedly; restarting tunnel", worker.region)
			if proc.cmd.Process != nil {
				if killErr := proc.cmd.Process.Kill(); killErr != nil && !errors.Is(killErr, os.ErrProcessDone) {
					log.Printf("Psiphon worker %s restart request failed: %v", worker.region, killErr)
				}
			}
		}
	}
}

func (m *psiphonRouteManager) removeWorker(worker *psiphonRouteWorker) {
	m.mu.Lock()
	if m.workers[worker.region] == worker {
		delete(m.workers, worker.region)
	}
	m.mu.Unlock()
	worker.cancel()
}

func (m *psiphonRouteManager) StopUnused() {
	routes, err := activePsiphonUserRoutes()
	if err != nil {
		log.Printf("Psiphon route state: %v", err)
		return
	}
	used := make(map[string]bool, len(routes))
	for _, route := range routes {
		used[route.Region] = true
	}
	m.mu.Lock()
	for region, worker := range m.workers {
		if !used[region] {
			worker.cancel()
			delete(m.workers, region)
		}
	}
	m.mu.Unlock()
}

func (m *psiphonRouteManager) RestartWorkers() {
	routes, err := activePsiphonUserRoutes()
	if err != nil {
		log.Printf("Psiphon worker restart route state: %v", err)
		return
	}
	toRestart := make(map[string]bool, len(routes))
	for _, route := range routes {
		toRestart[route.Region] = true
	}
	affected := make(map[string]bool, len(toRestart))
	m.mu.Lock()
	for region, worker := range m.workers {
		affected[region] = true
		worker.cancel()
		delete(m.workers, region)
	}
	m.mu.Unlock()
	for region := range affected {
		refreshPsiphonFallbackRoutes(region)
	}
	for region := range toRestart {
		region := region
		go func() {
			if err := m.EnsureRegion(region); err != nil {
				log.Printf("Psiphon worker %s restart: %s", region, sanitizePsiphonNotice(err.Error()))
			}
		}()
	}
}

func (m *psiphonRouteManager) ActivePort(region string) (int, bool) {
	port, err := psiphonRegionPort(region)
	if err != nil {
		return 0, false
	}
	m.mu.Lock()
	worker := m.workers[strings.ToUpper(strings.TrimSpace(region))]
	active := worker != nil && worker.active
	m.mu.Unlock()
	if !active {
		return 0, false
	}
	return port, true
}

func stopPsiphonRouteProcess(proc *psiphonRouteProcess) {
	if proc == nil || proc.cmd == nil || proc.cmd.Process == nil {
		return
	}
	_ = proc.cmd.Process.Signal(syscall.SIGTERM)
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-proc.done:
	case <-timer.C:
		_ = proc.cmd.Process.Kill()
		<-proc.done
	}
}

func waitForPsiphonRetry(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func launchPsiphonRouteWorker(ctx context.Context, region string, port int, mode string) (*psiphonRouteProcess, error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	upstreamProxyURL, err := ensurePsiphonWarpProxyRuntime()
	if err != nil {
		return nil, err
	}
	config := psiphonRouteWorkerInput{
		Mode:             mode,
		Region:           region,
		RawConfig:        loadPanelXrayMeta().PsiphonConfig,
		DataRoot:         filepath.Join("/var/lib/wdtt/psiphon-routes", strings.ToLower(region)),
		Port:             port,
		UpstreamProxyURL: upstreamProxyURL,
	}
	input, err := json.Marshal(config)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(executable, PsiphonRouteWorkerArg)
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	line := make(chan struct {
		text string
		err  error
	}, 1)
	go func() {
		text, err := bufio.NewReader(stdout).ReadString('\n')
		line <- struct {
			text string
			err  error
		}{text: text, err: err}
	}()
	timeout := time.NewTimer(psiphonRouteWorkerReadyTimeout)
	defer timeout.Stop()
	var response struct {
		text string
		err  error
	}
	select {
	case response = <-line:
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, ctx.Err()
	case <-timeout.C:
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, fmt.Errorf("тайм-аут запуска Psiphon %s", region)
	}
	var result psiphonRouteWorkerOutput
	if response.err != nil {
		_ = cmd.Wait()
		return nil, fmt.Errorf("Psiphon worker output: %w", response.err)
	}
	if err := json.Unmarshal([]byte(response.text), &result); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, fmt.Errorf("некорректный ответ Psiphon worker: %w", err)
	}
	if !result.Success {
		if strings.TrimSpace(result.Error) == "" {
			return nil, errors.New("Psiphon worker did not report success")
		}
		_ = cmd.Wait()
		return nil, errors.New(result.Error)
	}
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
		close(done)
	}()
	return &psiphonRouteProcess{cmd: cmd, done: done}, nil
}

func probePsiphonRegion(ctx context.Context, region string) (string, string, error) {
	psiphonRouteManagerMu.Lock()
	manager := psiphonRoutes
	psiphonRouteManagerMu.Unlock()
	if manager != nil {
		defer manager.StopUnused()
		if err := manager.EnsureRegion(region); err != nil {
			return "", "", err
		}
		if port, ok := manager.ActivePort(region); ok {
			return probePsiphonSocks(ctx, port, region)
		}
		return "", "", errors.New("Psiphon worker не готов к тестированию")
	}
	executable, err := os.Executable()
	if err != nil {
		return "", "", err
	}
	dataRoot, err := os.MkdirTemp("", "wdtt-psiphon-test-")
	if err != nil {
		return "", "", err
	}
	defer os.RemoveAll(dataRoot)
	upstreamProxyURL, err := ensurePsiphonWarpProxyRuntime()
	if err != nil {
		return "", "", err
	}
	input, err := json.Marshal(psiphonRouteWorkerInput{
		Mode:             "test",
		Region:           region,
		RawConfig:        loadPanelXrayMeta().PsiphonConfig,
		DataRoot:         dataRoot,
		UpstreamProxyURL: upstreamProxyURL,
	})
	if err != nil {
		return "", "", err
	}
	cmd := exec.CommandContext(ctx, executable, PsiphonRouteWorkerArg)
	cmd.Stdin = bytes.NewReader(input)
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var response psiphonRouteWorkerOutput
		if json.Unmarshal(output.Bytes(), &response) == nil && response.Error != "" {
			return response.Country, response.IP, errors.New(response.Error)
		}
		return "", "", fmt.Errorf("не удалось выполнить тест Psiphon: %w", err)
	}
	var response psiphonRouteWorkerOutput
	if err := json.Unmarshal(output.Bytes(), &response); err != nil {
		return "", "", fmt.Errorf("некорректный ответ теста Psiphon: %w", err)
	}
	if !response.Success {
		if strings.TrimSpace(response.Error) == "" {
			return "", "", errors.New("Psiphon test did not report success")
		}
		return response.Country, response.IP, errors.New(response.Error)
	}
	return response.Country, response.IP, nil
}

func probePsiphonSocks(ctx context.Context, port int, region string) (string, string, error) {
	proxyURL, err := url.Parse("socks5h://127.0.0.1:" + strconv.Itoa(port))
	if err != nil {
		return "", "", err
	}
	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		},
	}
	defer client.CloseIdleConnections()
	return psiphonEgressInfo(ctx, client, region)
}

func RunPsiphonRouteWorker() error {
	var input psiphonRouteWorkerInput
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		return err
	}
	region := strings.ToUpper(strings.TrimSpace(input.Region))
	if _, err := psiphonRegionPort(region); err != nil {
		return writePsiphonWorkerResult(psiphonRouteWorkerOutput{Error: err.Error()})
	}
	configSource, upstreamMode, upstreamHost, upstreamPort := psiphonUpstreamDiagnostic(input.RawConfig, input.UpstreamProxyURL)
	log.Printf("[Psiphon %s startup] config=%s upstream=%s host=%s port=%d",
		region, configSource, upstreamMode, upstreamHost, upstreamPort)
	if err := os.MkdirAll(input.DataRoot, 0700); err != nil {
		return writePsiphonWorkerResult(psiphonRouteWorkerOutput{Error: fmt.Sprintf("создание папки Psiphon: %v", err)})
	}
	configJSON, err := psiphonConfigForRouteWithUpstream(input.RawConfig, region, input.DataRoot, input.Port, input.UpstreamProxyURL)
	if err != nil {
		return writePsiphonWorkerResult(psiphonRouteWorkerOutput{Error: err.Error()})
	}
	lifecycleCtx, cancel := context.WithTimeout(context.Background(), time.Duration(psiphonWarpTunnelStartTimeoutSeconds)*time.Second)
	defer cancel()
	startTimeout := psiphonWarpTunnelStartTimeoutSeconds
	networkID, platform := "UNKNOWN", "Linux"
	tunnel, err := psiphonclient.StartTunnel(
		lifecycleCtx,
		configJSON,
		"",
		psiphonclient.Parameters{
			DataRootDirectory:             &input.DataRoot,
			ClientPlatform:                &platform,
			NetworkID:                     &networkID,
			EstablishTunnelTimeoutSeconds: &startTimeout,
			DisableLocalHTTPProxy:         boolPointer(true),
			DisableLocalSocksProxy:        boolPointer(false),
		},
		nil,
		func(event psiphonclient.NoticeEvent) { logPsiphonNotice(region, event) },
	)
	if errors.Is(lifecycleCtx.Err(), context.DeadlineExceeded) {
		err = context.DeadlineExceeded
	}
	if startErr := psiphonTunnelStartError(tunnel, err, region); startErr != nil {
		if tunnel != nil {
			tunnel.Stop()
		}
		_ = writePsiphonWorkerResult(psiphonRouteWorkerOutput{Error: startErr.Error()})
		return startErr
	}
	defer tunnel.Stop()
	if tunnel.SOCKSProxyPort < 1 || tunnel.SOCKSProxyPort > 65535 {
		err := errors.New("Psiphon не запустил локальный SOCKS-прокси")
		_ = writePsiphonWorkerResult(psiphonRouteWorkerOutput{Error: err.Error()})
		return err
	}
	if input.Mode == "test" {
		ctx, done := context.WithTimeout(context.Background(), 35*time.Second)
		defer done()
		country, ip, err := probePsiphonSocks(ctx, tunnel.SOCKSProxyPort, region)
		if err != nil {
			_ = writePsiphonWorkerResult(psiphonRouteWorkerOutput{Country: country, IP: ip, Error: err.Error()})
			return err
		}
		return writePsiphonWorkerResult(psiphonRouteWorkerOutput{Success: true, Country: country, IP: ip})
	}
	if input.Mode != "persistent" {
		return fmt.Errorf("неизвестный режим Psiphon worker: %q", input.Mode)
	}
	if input.Port > 0 && tunnel.SOCKSProxyPort != input.Port {
		err := fmt.Errorf("Psiphon SOCKS слушает порт %d, ожидался %d", tunnel.SOCKSProxyPort, input.Port)
		_ = writePsiphonWorkerResult(psiphonRouteWorkerOutput{Error: err.Error()})
		return err
	}
	ctx, done := context.WithTimeout(context.Background(), 25*time.Second)
	country, ip, probeErr := probePsiphonSocks(ctx, tunnel.SOCKSProxyPort, region)
	done()
	if probeErr != nil {
		_ = writePsiphonWorkerResult(psiphonRouteWorkerOutput{Country: country, IP: ip, Error: probeErr.Error()})
		return probeErr
	}
	dnsPort, err := psiphonDNSPort(region)
	if err != nil {
		return err
	}
	dnsListener, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(dnsPort)))
	if err != nil {
		err = fmt.Errorf("не удалось запустить DNS через Psiphon: %w", err)
		_ = writePsiphonWorkerResult(psiphonRouteWorkerOutput{Error: err.Error()})
		return err
	}
	defer dnsListener.Close()
	go runPsiphonDNSProxy(lifecycleCtx, dnsListener, tunnel.SOCKSProxyPort)
	if err := writePsiphonWorkerResult(psiphonRouteWorkerOutput{
		Success: true,
		Port:    tunnel.SOCKSProxyPort,
		Country: country,
		IP:      ip,
	}); err != nil {
		return err
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stop)
	<-stop
	return nil
}

func writePsiphonWorkerResult(result psiphonRouteWorkerOutput) error {
	if result.Error != "" {
		result.Error = sanitizePsiphonNotice(result.Error)
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

func runPsiphonDNSProxy(ctx context.Context, listener net.PacketConn, socksPort int) {
	defer listener.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
		case <-done:
		}
	}()
	proxyURL, err := url.Parse("socks5h://127.0.0.1:" + strconv.Itoa(socksPort))
	if err != nil {
		log.Printf("Psiphon DNS proxy setup: %v", err)
		return
	}
	client := &http.Client{
		Timeout: 25 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		},
	}
	defer client.CloseIdleConnections()
	concurrent := make(chan struct{}, 64)
	for {
		buffer := make([]byte, 4096)
		n, addr, err := listener.ReadFrom(buffer)
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("Psiphon DNS proxy read: %v", err)
			}
			return
		}
		query := append([]byte(nil), buffer[:n]...)
		select {
		case concurrent <- struct{}{}:
			go func(addr net.Addr, query []byte) {
				defer func() { <-concurrent }()
				response, err := psiphonDoHQuery(ctx, client, psiphonDoHEndpoint, query)
				if err != nil {
					log.Printf("Psiphon DNS query: %v", err)
					response = dnsServFail(query)
				}
				if len(response) > 0 {
					if _, err := listener.WriteTo(response, addr); err != nil && ctx.Err() == nil {
						log.Printf("Psiphon DNS proxy write: %v", err)
					}
				}
			}(addr, query)
		default:
			if response := dnsServFail(query); len(response) > 0 {
				_, _ = listener.WriteTo(response, addr)
			}
		}
	}
}

func psiphonDoHQuery(ctx context.Context, client *http.Client, endpoint string, query []byte) ([]byte, error) {
	if len(query) < 12 {
		return nil, errors.New("DNS request header is incomplete")
	}
	if binary.BigEndian.Uint16(query[2:4])&0x8000 != 0 {
		return nil, errors.New("DNS packet is not a query")
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("Content-Type", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH returned HTTP %d", resp.StatusCode)
	}
	response, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil {
		return nil, err
	}
	if len(response) < 12 || len(response) > 4096 {
		return nil, errors.New("DoH response has an invalid DNS message size")
	}
	if response[0] != query[0] || response[1] != query[1] ||
		binary.BigEndian.Uint16(response[2:4])&0x8000 == 0 {
		return nil, errors.New("DoH response does not match the DNS request")
	}
	return response, nil
}

func dnsServFail(query []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	response := append([]byte(nil), query...)
	flags := binary.BigEndian.Uint16(response[2:4])
	flags = (flags & 0x7900) | 0x8082
	binary.BigEndian.PutUint16(response[2:4], flags)
	for i := 6; i < 12; i++ {
		response[i] = 0
	}
	return response
}

func psiphonRouteOutbound(region string) (map[string]interface{}, error) {
	port, err := psiphonRegionPort(region)
	if err != nil {
		return nil, err
	}
	return map[string]interface{}{
		"tag":      "wdtt-psiphon-" + strings.ToLower(region),
		"protocol": "socks",
		"settings": map[string]interface{}{
			"servers": []interface{}{map[string]interface{}{
				"address": "127.0.0.1",
				"port":    port,
			}},
		},
	}, nil
}

func injectPsiphonUserRoutes(cfg map[string]interface{}, children map[string][]string) error {
	routes, err := activePsiphonUserRoutes()
	if err != nil {
		return err
	}
	psiphonRouteManagerMu.Lock()
	manager := psiphonRoutes
	psiphonRouteManagerMu.Unlock()
	for i := range routes {
		if routes[i].FallbackDirect && manager != nil {
			_, routes[i].WorkerActive = manager.ActivePort(routes[i].Region)
		}
	}
	return injectPsiphonRoutes(cfg, children, routes)
}

func injectPsiphonRoutes(cfg map[string]interface{}, children map[string][]string, routes []psiphonUserRoute) error {
	outbounds, _ := cfg["outbounds"].([]interface{})
	cleanOutbounds := make([]interface{}, 0, len(outbounds)+len(routes)+1)
	for _, item := range outbounds {
		outbound, _ := item.(map[string]interface{})
		tag, _ := outbound["tag"].(string)
		if strings.HasPrefix(tag, "wdtt-psiphon-") {
			continue
		}
		cleanOutbounds = append(cleanOutbounds, item)
	}
	routing, _ := cfg["routing"].(map[string]interface{})
	if routing == nil {
		routing = map[string]interface{}{}
		cfg["routing"] = routing
	}
	rules, _ := routing["rules"].([]interface{})
	cleanRules := make([]interface{}, 0, len(rules))
	for _, item := range rules {
		rule, _ := item.(map[string]interface{})
		outboundTag, _ := rule["outboundTag"].(string)
		if strings.HasPrefix(outboundTag, "wdtt-psiphon-") {
			continue
		}
		cleanRules = append(cleanRules, item)
	}
	routing["rules"] = cleanRules

	activeRoutes := make([]psiphonUserRoute, 0, len(routes))
	for _, route := range routes {
		if route.FallbackDirect && !route.WorkerActive {
			continue
		}
		activeRoutes = append(activeRoutes, route)
	}
	if len(activeRoutes) == 0 {
		cfg["outbounds"] = cleanOutbounds
		return nil
	}

	regions := map[string]bool{}
	psiphonRules := make([]interface{}, 0, len(activeRoutes)*3)
	for _, route := range activeRoutes {
		region := strings.ToUpper(route.Region)
		baseTag := "vpn-user-" + route.SubID
		tags := []interface{}{baseTag}
		seenTags := map[string]bool{baseTag: true}
		for _, child := range children[baseTag] {
			if !seenTags[child] {
				tags = append(tags, child)
				seenTags[child] = true
			}
		}
		outboundTag := "wdtt-psiphon-" + strings.ToLower(region)
		psiphonRules = append(psiphonRules,
			map[string]interface{}{
				"type": "field", "inboundTag": tags, "network": "udp", "port": "53",
				"outboundTag": "wdtt-psiphon-dns-" + strings.ToLower(region),
			},
			map[string]interface{}{
				"type": "field", "inboundTag": tags, "network": "tcp", "outboundTag": outboundTag,
			},
			map[string]interface{}{
				"type": "field", "inboundTag": tags, "network": "udp", "outboundTag": "wdtt-psiphon-udp-block",
			},
		)
		regions[region] = true
	}
	for region := range regions {
		outbound, err := psiphonRouteOutbound(region)
		if err != nil {
			return err
		}
		cleanOutbounds = append(cleanOutbounds, outbound)
		dnsPort, err := psiphonDNSPort(region)
		if err != nil {
			return err
		}
		cleanOutbounds = append(cleanOutbounds, map[string]interface{}{
			"tag":      "wdtt-psiphon-dns-" + strings.ToLower(region),
			"protocol": "freedom",
			"settings": map[string]interface{}{
				"redirect": net.JoinHostPort("127.0.0.1", strconv.Itoa(dnsPort)),
			},
		})
	}
	if len(psiphonRules) > 0 {
		cleanOutbounds = append(cleanOutbounds, map[string]interface{}{
			"tag": "wdtt-psiphon-udp-block", "protocol": "blackhole", "settings": map[string]interface{}{},
		})
	}
	cfg["outbounds"] = cleanOutbounds

	rules = cleanRules
	index := 0
	for index < len(rules) {
		rule, _ := rules[index].(map[string]interface{})
		outboundTag, _ := rule["outboundTag"].(string)
		tags, _ := rule["inboundTag"].([]interface{})
		isAPI := false
		for _, value := range tags {
			if value == "api" {
				isAPI = true
				break
			}
		}
		if !isAPI && outboundTag != "wdtt-local-block" {
			break
		}
		index++
	}
	rules = append(rules, make([]interface{}, len(psiphonRules))...)
	copy(rules[index+len(psiphonRules):], rules[index:len(rules)-len(psiphonRules)])
	copy(rules[index:], psiphonRules)
	routing["rules"] = rules
	return nil
}

func (a *App) handlePsiphonUserRoute(w http.ResponseWriter, r *http.Request) {
	if panelDB == nil {
		jsonError(w, "База данных панели не инициализирована", http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodGet {
		subID := strings.TrimSpace(r.URL.Query().Get("sub_id"))
		if subID == "" {
			jsonError(w, "укажите sub_id", http.StatusBadRequest)
			return
		}
		exists, err := psiphonUserExists(subID)
		if err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !exists {
			jsonError(w, "Пользователь не найден", http.StatusNotFound)
			return
		}
		if installationRole() == "panel" {
			jsonOK(w, map[string]interface{}{
				"available": false,
				"enabled":   false,
				"region":    "",
				"regions":   []psiphonWarpRegion{},
			})
			return
		}
		var region string
		var fallbackDirect bool
		err = panelDB.QueryRow(`SELECT region,fallback_direct FROM psiphon_user_routes WHERE sub_id=?`, subID).Scan(&region, &fallbackDirect)
		enabled := err == nil
		if err != nil && err != sql.ErrNoRows {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		jsonOK(w, map[string]interface{}{
			"enabled":         enabled,
			"region":          region,
			"fallback_direct": fallbackDirect,
			"regions":         psiphonWarpRegions,
			"available":       true,
		})
		return
	}
	if installationRole() == "panel" {
		jsonError(w, "Маршрутизация Psiphon доступна только на сервере с Xray", http.StatusBadRequest)
		return
	}
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req struct {
		Op             string `json:"op"`
		SubID          string `json:"sub_id"`
		Enabled        bool   `json:"enabled"`
		Region         string `json:"region"`
		FallbackDirect bool   `json:"fallback_direct"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "Некорректный запрос", http.StatusBadRequest)
		return
	}
	req.SubID = strings.TrimSpace(req.SubID)
	req.Region = strings.ToUpper(strings.TrimSpace(req.Region))
	if req.SubID == "" {
		jsonError(w, "укажите sub_id", http.StatusBadRequest)
		return
	}
	switch req.Op {
	case "test":
		if _, err := psiphonRegionPort(req.Region); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		exists, err := psiphonUserExists(req.SubID)
		if err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !exists {
			jsonError(w, "Пользователь не найден", http.StatusNotFound)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 100*time.Second)
		defer cancel()
		country, ip, err := probePsiphonRegion(ctx, req.Region)
		if err != nil {
			go logPsiphonBootstrapDiagnostics(req.Region)
			jsonError(w, err.Error(), http.StatusOK)
			return
		}
		jsonOK(w, map[string]string{"country": country, "ip": ip})
	case "save":
		a.savePsiphonUserRoute(w, r, req.SubID, req.Enabled, req.Region, req.FallbackDirect)
	default:
		jsonError(w, "укажите операцию test или save", http.StatusBadRequest)
	}
}

func (a *App) savePsiphonUserRoute(w http.ResponseWriter, r *http.Request, subID string, enabled bool, region string, fallbackDirect bool) {
	if enabled {
		if _, err := psiphonRegionPort(region); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	exists, err := psiphonUserExists(subID)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !exists {
		jsonError(w, "Пользователь не найден", http.StatusNotFound)
		return
	}
	psiphonRouteManagerMu.Lock()
	manager := psiphonRoutes
	psiphonRouteManagerMu.Unlock()
	if enabled {
		if manager == nil {
			jsonError(w, "Менеджер Psiphon не запущен", http.StatusServiceUnavailable)
			return
		}
		if !fallbackDirect {
			ctx, cancel := context.WithTimeout(r.Context(), 100*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- manager.EnsureRegion(region) }()
			select {
			case err := <-done:
				if err != nil {
					jsonError(w, err.Error(), http.StatusBadGateway)
					return
				}
			case <-ctx.Done():
				manager.StopUnused()
				jsonError(w, "Истекло время запуска Psiphon", http.StatusGatewayTimeout)
				return
			}
		}
	}

	var oldRegion string
	var oldFallbackDirect bool
	oldErr := panelDB.QueryRow(`SELECT region,fallback_direct FROM psiphon_user_routes WHERE sub_id=?`, subID).Scan(&oldRegion, &oldFallbackDirect)
	oldExists := oldErr == nil
	if oldErr != nil && oldErr != sql.ErrNoRows {
		if manager != nil {
			manager.StopUnused()
		}
		jsonError(w, oldErr.Error(), http.StatusInternalServerError)
		return
	}
	if enabled {
		_, err := panelDB.Exec(`INSERT INTO psiphon_user_routes(sub_id,region,fallback_direct) VALUES(?,?,?)
			ON CONFLICT(sub_id) DO UPDATE SET region=excluded.region,fallback_direct=excluded.fallback_direct`,
			subID, region, fallbackDirect)
		if err != nil {
			if manager != nil {
				manager.StopUnused()
			}
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
	} else {
		if _, err := panelDB.Exec(`DELETE FROM psiphon_user_routes WHERE sub_id=?`, subID); err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	if err := applyPsiphonRuntimeConfig(); err != nil {
		var rollbackErr error
		if oldExists {
			_, rollbackErr = panelDB.Exec(`INSERT INTO psiphon_user_routes(sub_id,region,fallback_direct) VALUES(?,?,?)
				ON CONFLICT(sub_id) DO UPDATE SET region=excluded.region,fallback_direct=excluded.fallback_direct`,
				subID, oldRegion, oldFallbackDirect)
		} else {
			_, rollbackErr = panelDB.Exec(`DELETE FROM psiphon_user_routes WHERE sub_id=?`, subID)
		}
		if rollbackErr != nil {
			log.Printf("Psiphon route database rollback for %s: %v", subID, rollbackErr)
		}
		if rollbackErr := applyPsiphonRuntimeConfig(); rollbackErr != nil {
			log.Printf("Psiphon route rollback for %s: %v", subID, rollbackErr)
		}
		if manager != nil {
			manager.StopUnused()
		}
		jsonError(w, fmt.Sprintf("Не удалось применить маршрут: %v", err), http.StatusInternalServerError)
		return
	}
	if manager != nil {
		manager.StopUnused()
		if enabled && fallbackDirect {
			if _, active := manager.ActivePort(region); !active {
				go func() {
					if err := manager.EnsureRegion(region); err != nil {
						log.Printf("Psiphon fallback worker %s startup: %v", region, err)
					}
				}()
			}
		}
	}
	jsonOK(w, map[string]interface{}{"enabled": enabled, "region": region, "fallback_direct": enabled && fallbackDirect})
}

func applyPsiphonRuntimeConfig() error {
	protocolXrayMu.Lock()
	defer protocolXrayMu.Unlock()
	raw, err := loadXrayConfigRaw()
	if err != nil {
		return err
	}
	if err := writeXrayConfig(raw); err != nil {
		return err
	}
	return serviceRestart(xrayServiceUnit)
}
