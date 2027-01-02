package panel

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"hash/crc32"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	softEtherRoutePortBase = 33000
	softEtherDNSPortBase   = 34000
)

type softEtherRouteWorker struct {
	country string
	ctx     context.Context
	cancel  context.CancelFunc
	ready   chan struct{}
	err     error
	port    int
	cmd     *exec.Cmd
}

type softEtherRouteManager struct {
	ctx     context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	workers map[string]*softEtherRouteWorker
}

type softEtherUserRoute struct {
	SubID          string `json:"sub_id"`
	Country        string `json:"country"`
	FallbackDirect bool   `json:"fallback_direct"`
	WorkerActive   bool   `json:"-"`
}

var (
	softEtherRouteManagerMu sync.Mutex
	softEtherRoutes         *softEtherRouteManager
)

func softEtherCountryPort(country string) (int, error) {
	country = strings.ToUpper(strings.TrimSpace(country))
	if len(country) != 2 {
		return 0, errors.New("укажите двухбуквенный код страны")
	}
	offset := int(crc32.ChecksumIEEE([]byte(country)) % 1000)
	return softEtherRoutePortBase + offset, nil
}

func softEtherDNSPort(country string) (int, error) {
	port, err := softEtherCountryPort(country)
	if err != nil {
		return 0, err
	}
	return softEtherDNSPortBase + port - softEtherRoutePortBase, nil
}

func newSoftEtherRouteManager() *softEtherRouteManager {
	ctx, cancel := context.WithCancel(context.Background())
	return &softEtherRouteManager{ctx: ctx, cancel: cancel, workers: make(map[string]*softEtherRouteWorker)}
}

func startSoftEtherRouteManager() (*softEtherRouteManager, error) {
	manager := newSoftEtherRouteManager()
	softEtherRouteManagerMu.Lock()
	if softEtherRoutes != nil {
		softEtherRoutes.cancel()
	}
	softEtherRoutes = manager
	softEtherRouteManagerMu.Unlock()
	routes, err := activeSoftEtherUserRoutes()
	if err != nil {
		return manager, err
	}
	seen := map[string]bool{}
	for _, route := range routes {
		if seen[route.Country] {
			continue
		}
		seen[route.Country] = true
		go func(country string) { _ = manager.EnsureCountry(country) }(route.Country)
	}
	return manager, nil
}

func (m *softEtherRouteManager) Close() {
	m.cancel()
	m.mu.Lock()
	for _, worker := range m.workers {
		worker.cancel()
		if worker.cmd != nil && worker.cmd.Process != nil {
			_ = worker.cmd.Process.Kill()
		}
	}
	m.mu.Unlock()
	softEtherRouteManagerMu.Lock()
	if softEtherRoutes == m {
		softEtherRoutes = nil
	}
	softEtherRouteManagerMu.Unlock()
}

func (m *softEtherRouteManager) EnsureCountry(country string) error {
	country = strings.ToUpper(strings.TrimSpace(country))
	port, err := softEtherCountryPort(country)
	if err != nil {
		return err
	}
	dnsPort, err := softEtherDNSPort(country)
	if err != nil {
		return err
	}
	m.mu.Lock()
	if worker := m.workers[country]; worker != nil {
		m.mu.Unlock()
		select {
		case <-worker.ready:
			m.mu.Lock()
			err := worker.err
			m.mu.Unlock()
			return err
		case <-worker.ctx.Done():
			return worker.ctx.Err()
		}
	}
	ctx, cancel := context.WithCancel(m.ctx)
	worker := &softEtherRouteWorker{country: country, ctx: ctx, cancel: cancel, ready: make(chan struct{}), port: port}
	m.workers[country] = worker
	m.mu.Unlock()
	go m.runWorker(worker, dnsPort)
	select {
	case <-worker.ready:
		m.mu.Lock()
		err := worker.err
		m.mu.Unlock()
		return err
	case <-worker.ctx.Done():
		return worker.ctx.Err()
	case <-time.After(90 * time.Second):
		return errors.New("SoftEther worker startup timeout")
	}
}

func (m *softEtherRouteManager) runWorker(worker *softEtherRouteWorker, dnsPort int) {
	executable, err := os.Executable()
	if err != nil {
		m.finishWorker(worker, err)
		return
	}
	input, _ := json.Marshal(softEtherPocInput{
		Mode: "persistent", Country: worker.country, Port: worker.port, DNSPort: dnsPort,
	})
	cmd := exec.Command(executable, SoftEtherRouteWorkerArg)
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		m.finishWorker(worker, err)
		return
	}
	if err := cmd.Start(); err != nil {
		m.finishWorker(worker, err)
		return
	}
	m.mu.Lock()
	worker.cmd = cmd
	m.mu.Unlock()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		m.finishWorker(worker, err)
		return
	}
	var output softEtherPocOutput
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &output); err != nil {
		m.finishWorker(worker, err)
		return
	}
	if !output.Success {
		m.finishWorker(worker, errors.New(output.Error))
		return
	}
	m.finishWorker(worker, nil)
	go func() {
		_ = cmd.Wait()
		m.mu.Lock()
		if worker.err == nil {
			worker.err = errors.New("SoftEther worker stopped")
		}
		m.mu.Unlock()
	}()
}

func (m *softEtherRouteManager) finishWorker(worker *softEtherRouteWorker, err error) {
	m.mu.Lock()
	worker.err = err
	close(worker.ready)
	m.mu.Unlock()
}

func (m *softEtherRouteManager) ActivePort(country string) (int, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	worker := m.workers[strings.ToUpper(strings.TrimSpace(country))]
	if worker == nil || worker.err != nil {
		return 0, false
	}
	select {
	case <-worker.ready:
		return worker.port, true
	default:
		return 0, false
	}
}

func activeSoftEtherUserRoutes() ([]softEtherUserRoute, error) {
	if panelDB == nil {
		return nil, nil
	}

	rows, err := panelDB.Query(`SELECT DISTINCT r.sub_id,r.country,r.fallback_direct
			FROM softether_user_routes r JOIN wdtt_users u ON u.sub_id=r.sub_id
			WHERE r.country<>''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var routes []softEtherUserRoute
	for rows.Next() {
		var route softEtherUserRoute
		if err := rows.Scan(&route.SubID, &route.Country, &route.FallbackDirect); err != nil {
			return nil, err
		}
		route.Country = strings.ToUpper(strings.TrimSpace(route.Country))
		if _, err := softEtherCountryPort(route.Country); err != nil {
			return nil, err
		}
		routes = append(routes, route)
	}
	return routes, rows.Err()
}

func applySoftEtherRuntimeConfig() error {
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

func injectSoftEtherUserRoutes(cfg map[string]interface{}, children map[string][]string) error {
	routes, err := activeSoftEtherUserRoutes()
	if err != nil {
		return err
	}
	psiphonRoutes, err := activePsiphonUserRoutes()
	if err != nil {
		return err
	}
	psiphonSubs := map[string]bool{}
	for _, route := range psiphonRoutes {
		psiphonSubs[route.SubID] = true
	}
	filtered := routes[:0]
	for _, route := range routes {
		if !psiphonSubs[route.SubID] {
			filtered = append(filtered, route)
		}
	}
	routes = filtered
	softEtherRouteManagerMu.Lock()
	manager := softEtherRoutes
	softEtherRouteManagerMu.Unlock()
	for i := range routes {
		if routes[i].FallbackDirect && manager != nil {
			_, routes[i].WorkerActive = manager.ActivePort(routes[i].Country)
		}
	}
	return injectSoftEtherRoutes(cfg, children, routes)
}

func injectSoftEtherRoutes(cfg map[string]interface{}, children map[string][]string, routes []softEtherUserRoute) error {
	outbounds, _ := cfg["outbounds"].([]interface{})
	cleanOutbounds := make([]interface{}, 0, len(outbounds)+len(routes)+1)
	for _, item := range outbounds {
		outbound, _ := item.(map[string]interface{})
		tag, _ := outbound["tag"].(string)
		if !strings.HasPrefix(tag, "wdtt-softether-") {
			cleanOutbounds = append(cleanOutbounds, item)
		}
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
		tag, _ := rule["outboundTag"].(string)
		if !strings.HasPrefix(tag, "wdtt-softether-") {
			cleanRules = append(cleanRules, item)
		}
	}
	active := make([]softEtherUserRoute, 0, len(routes))
	for _, route := range routes {
		if route.FallbackDirect && !route.WorkerActive {
			continue
		}
		active = append(active, route)
	}
	if len(active) == 0 {
		cfg["outbounds"] = cleanOutbounds
		routing["rules"] = cleanRules
		return nil
	}
	countries := map[string]bool{}
	var softRules []interface{}
	for _, route := range active {
		country := strings.ToUpper(route.Country)
		base := "vpn-user-" + route.SubID
		tags := []interface{}{base}
		for _, child := range children[base] {
			tags = append(tags, child)
		}
		prefix := "wdtt-softether-" + strings.ToLower(country)
		softRules = append(softRules,
			map[string]interface{}{"type": "field", "inboundTag": tags, "network": "udp", "port": "53", "outboundTag": prefix + "-dns"},
			map[string]interface{}{"type": "field", "inboundTag": tags, "network": "tcp", "outboundTag": prefix},
			map[string]interface{}{"type": "field", "inboundTag": tags, "network": "udp", "outboundTag": "wdtt-softether-udp-block"},
		)
		countries[country] = true
	}
	for country := range countries {
		port, _ := softEtherCountryPort(country)
		dnsPort, _ := softEtherDNSPort(country)
		prefix := "wdtt-softether-" + strings.ToLower(country)
		cleanOutbounds = append(cleanOutbounds,
			map[string]interface{}{"tag": prefix, "protocol": "socks", "settings": map[string]interface{}{"servers": []interface{}{map[string]interface{}{"address": "127.0.0.1", "port": port}}}},
			map[string]interface{}{"tag": prefix + "-dns", "protocol": "freedom", "settings": map[string]interface{}{"redirect": net.JoinHostPort("127.0.0.1", strconv.Itoa(dnsPort))}},
		)
	}
	cleanOutbounds = append(cleanOutbounds, map[string]interface{}{"tag": "wdtt-softether-udp-block", "protocol": "blackhole", "settings": map[string]interface{}{}})
	cfg["outbounds"] = cleanOutbounds
	index := 0
	for index < len(cleanRules) {
		rule, _ := cleanRules[index].(map[string]interface{})
		tag, _ := rule["outboundTag"].(string)
		if tag != "wdtt-local-block" && tag != "api" {
			break
		}
		index++
	}
	rules = append(cleanRules, make([]interface{}, len(softRules))...)
	copy(rules[index+len(softRules):], rules[index:len(rules)-len(softRules)])
	copy(rules[index:], softRules)
	routing["rules"] = rules
	return nil
}

func (a *App) handleSoftEtherUserRoute(w http.ResponseWriter, r *http.Request) {
	if panelDB == nil {
		jsonError(w, "База данных панели не инициализирована", http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodGet {
		if installationRole() == "panel" {
			jsonOK(w, map[string]interface{}{"available": false, "enabled": false, "country": "", "countries": []vpnGateCountry{}})
			return
		}
		subID := strings.TrimSpace(r.URL.Query().Get("sub_id"))
		var country string
		var fallback bool
		err := panelDB.QueryRow(`SELECT country,fallback_direct FROM softether_user_routes WHERE sub_id=?`, subID).Scan(&country, &fallback)
		enabled := err == nil
		if err != nil && err != sql.ErrNoRows {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if enabled {
			var psiphonRegion string
			var psiphonFallback bool
			psiphonErr := panelDB.QueryRow(`SELECT region,fallback_direct FROM psiphon_user_routes WHERE sub_id=?`, subID).Scan(&psiphonRegion, &psiphonFallback)
			if psiphonErr == nil {
				enabled = false
				country = ""
				fallback = false
			} else if psiphonErr != sql.ErrNoRows {
				jsonError(w, psiphonErr.Error(), http.StatusInternalServerError)
				return
			}
		}
		servers, err := fetchVPNGatePublicList(r.Context())
		if err != nil {
			jsonError(w, err.Error(), http.StatusOK)
			return
		}
		jsonOK(w, map[string]interface{}{"enabled": enabled, "country": country, "fallback_direct": fallback, "countries": vpnGateCountries(servers), "available": true})
		return
	}
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if installationRole() == "panel" {
		jsonError(w, "SoftEther доступен только на сервере с Xray", http.StatusBadRequest)
		return
	}
	var req struct {
		Op             string `json:"op"`
		SubID          string `json:"sub_id"`
		Enabled        bool   `json:"enabled"`
		Country        string `json:"country"`
		FallbackDirect bool   `json:"fallback_direct"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "Некорректный запрос", http.StatusBadRequest)
		return
	}
	req.SubID = strings.TrimSpace(req.SubID)
	req.Country = strings.ToUpper(strings.TrimSpace(req.Country))
	exists, err := psiphonUserExists(req.SubID)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !exists {
		jsonError(w, "Пользователь не найден", http.StatusNotFound)
		return
	}
	if req.Op == "test" {
		softEtherRouteManagerMu.Lock()
		manager := softEtherRoutes
		softEtherRouteManagerMu.Unlock()
		if manager == nil {
			jsonError(w, "Менеджер SoftEther не запущен", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 100*time.Second)
		defer cancel()
		if err := manager.EnsureCountry(req.Country); err != nil {
			jsonError(w, err.Error(), http.StatusBadGateway)
			return
		}
		port, ok := manager.ActivePort(req.Country)
		if !ok {
			jsonError(w, "SoftEther worker не готов", http.StatusServiceUnavailable)
			return
		}
		country, ip, err := probePsiphonSocks(ctx, port, req.Country)
		if err != nil {
			jsonError(w, err.Error(), http.StatusOK)
			return
		}
		jsonOK(w, map[string]string{"country": country, "ip": ip})
		return
	}
	if req.Op != "save" {
		jsonError(w, "укажите операцию test или save", http.StatusBadRequest)
		return
	}
	if req.Enabled {
		if _, err := softEtherCountryPort(req.Country); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		softEtherRouteManagerMu.Lock()
		manager := softEtherRoutes
		softEtherRouteManagerMu.Unlock()
		if manager == nil {
			jsonError(w, "Менеджер SoftEther не запущен", http.StatusServiceUnavailable)
			return
		}
		if !req.FallbackDirect {
			if err := manager.EnsureCountry(req.Country); err != nil {
				jsonError(w, err.Error(), http.StatusBadGateway)
				return
			}
		}
	}
	var oldSECountry string
	var oldSEFallback bool
	oldSEErr := panelDB.QueryRow(`SELECT country,fallback_direct FROM softether_user_routes WHERE sub_id=?`, req.SubID).Scan(&oldSECountry, &oldSEFallback)
	oldSEExists := oldSEErr == nil
	if oldSEErr != nil && oldSEErr != sql.ErrNoRows {
		jsonError(w, oldSEErr.Error(), http.StatusInternalServerError)
		return
	}
	var oldPsiphonRegion string
	var oldPsiphonFallback bool
	oldPsiphonExists := false
	oldPsiphonErr := panelDB.QueryRow(`SELECT region,fallback_direct FROM psiphon_user_routes WHERE sub_id=?`, req.SubID).Scan(&oldPsiphonRegion, &oldPsiphonFallback)
	oldPsiphonExists = oldPsiphonErr == nil
	if oldPsiphonErr != nil && oldPsiphonErr != sql.ErrNoRows {
		jsonError(w, oldPsiphonErr.Error(), http.StatusInternalServerError)
		return
	}
	var oldWarpData, oldWarpConfig string
	var oldWarpFallback bool
	oldWarpErr := panelDB.QueryRow(`SELECT warp_data,warp_config,fallback_direct FROM warp_user_routes WHERE sub_id=?`, req.SubID).Scan(&oldWarpData, &oldWarpConfig, &oldWarpFallback)
	oldWarpExists := oldWarpErr == nil
	if oldWarpErr != nil && oldWarpErr != sql.ErrNoRows {
		jsonError(w, oldWarpErr.Error(), http.StatusInternalServerError)
		return
	}
	restore := func(restorePsiphon bool) error {
		if oldSEExists {
			if _, err := panelDB.Exec(`INSERT INTO softether_user_routes(sub_id,country,fallback_direct) VALUES(?,?,?)
				ON CONFLICT(sub_id) DO UPDATE SET country=excluded.country,fallback_direct=excluded.fallback_direct`,
				req.SubID, oldSECountry, oldSEFallback); err != nil {
				return err
			}
		} else if _, err := panelDB.Exec(`DELETE FROM softether_user_routes WHERE sub_id=?`, req.SubID); err != nil {
			return err
		}
		if !restorePsiphon {
			if oldWarpExists {
				if _, err := panelDB.Exec(`INSERT INTO warp_user_routes(sub_id,warp_data,warp_config,fallback_direct) VALUES(?,?,?,?)
					ON CONFLICT(sub_id) DO UPDATE SET warp_data=excluded.warp_data,warp_config=excluded.warp_config,fallback_direct=excluded.fallback_direct`,
					req.SubID, oldWarpData, oldWarpConfig, oldWarpFallback); err != nil {
					return err
				}
			} else if _, err := panelDB.Exec(`DELETE FROM warp_user_routes WHERE sub_id=?`, req.SubID); err != nil {
				return err
			}
			return nil
		}
		if oldPsiphonExists {
			if _, err := panelDB.Exec(`INSERT INTO psiphon_user_routes(sub_id,region,fallback_direct) VALUES(?,?,?)
				ON CONFLICT(sub_id) DO UPDATE SET region=excluded.region,fallback_direct=excluded.fallback_direct`,
				req.SubID, oldPsiphonRegion, oldPsiphonFallback); err != nil {
				return err
			}
		} else if _, err := panelDB.Exec(`DELETE FROM psiphon_user_routes WHERE sub_id=?`, req.SubID); err != nil {
			return err
		}
		if oldWarpExists {
			if _, err := panelDB.Exec(`INSERT INTO warp_user_routes(sub_id,warp_data,warp_config,fallback_direct) VALUES(?,?,?,?)
				ON CONFLICT(sub_id) DO UPDATE SET warp_data=excluded.warp_data,warp_config=excluded.warp_config,fallback_direct=excluded.fallback_direct`,
				req.SubID, oldWarpData, oldWarpConfig, oldWarpFallback); err != nil {
				return err
			}
		} else if _, err := panelDB.Exec(`DELETE FROM warp_user_routes WHERE sub_id=?`, req.SubID); err != nil {
			return err
		}
		return nil
	}
	if req.Enabled {
		if _, err := panelDB.Exec(`DELETE FROM psiphon_user_routes WHERE sub_id=?`, req.SubID); err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if _, err := panelDB.Exec(`DELETE FROM warp_user_routes WHERE sub_id=?`, req.SubID); err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, err := panelDB.Exec(`INSERT INTO softether_user_routes(sub_id,country,fallback_direct) VALUES(?,?,?)
			ON CONFLICT(sub_id) DO UPDATE SET country=excluded.country,fallback_direct=excluded.fallback_direct`,
			req.SubID, req.Country, req.FallbackDirect)
		if err != nil {
			_ = restore(true)
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
	} else {
		if _, err := panelDB.Exec(`DELETE FROM softether_user_routes WHERE sub_id=?`, req.SubID); err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if _, err := panelDB.Exec(`DELETE FROM psiphon_user_routes WHERE sub_id=?`, req.SubID); err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if _, err := panelDB.Exec(`DELETE FROM warp_user_routes WHERE sub_id=?`, req.SubID); err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	raw, err := loadXrayConfigRaw()
	if err == nil {
		err = saveXrayConfig(raw)
	}
	if err != nil {
		_ = restore(true)
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if req.Enabled && req.FallbackDirect {
		softEtherRouteManagerMu.Lock()
		manager := softEtherRoutes
		softEtherRouteManagerMu.Unlock()
		if manager != nil {
			go func(country string) {
				if err := manager.EnsureCountry(country); err == nil {
					if err := applySoftEtherRuntimeConfig(); err != nil {
						log.Printf("SoftEther fallback worker runtime %s: %v", country, err)
					}
				}
			}(req.Country)
		}
	}
	jsonOK(w, map[string]interface{}{"enabled": req.Enabled, "country": req.Country, "fallback_direct": req.FallbackDirect})
}
