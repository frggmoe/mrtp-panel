package panel

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type warpUserRoute struct {
	SubID          string `json:"sub_id"`
	WarpData       string `json:"warp_data"`
	WarpConfig     string `json:"warp_config"`
	FallbackDirect bool   `json:"fallback_direct"`
}

func activeWarpUserRoutes() ([]warpUserRoute, error) {
	if panelDB == nil {
		return nil, nil
	}
	rows, err := panelDB.Query(`SELECT DISTINCT r.sub_id,r.warp_data,r.warp_config,r.fallback_direct
		FROM warp_user_routes r JOIN wdtt_users u ON u.sub_id=r.sub_id
		WHERE r.warp_data<>'' AND r.warp_config<>''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var routes []warpUserRoute
	for rows.Next() {
		var route warpUserRoute
		if err := rows.Scan(&route.SubID, &route.WarpData, &route.WarpConfig, &route.FallbackDirect); err != nil {
			return nil, err
		}
		routes = append(routes, route)
	}
	return routes, rows.Err()
}

func globalWarpEnabled() (bool, error) {
	raw, err := loadXrayConfigRaw()
	if err != nil {
		return false, err
	}
	var cfg map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return false, err
	}
	outbounds, _ := cfg["outbounds"].([]interface{})
	warpIndex := -1
	for i, item := range outbounds {
		outbound, _ := item.(map[string]interface{})
		if outbound["tag"] == "warp" {
			warpIndex = i
			break
		}
	}
	if warpIndex == 0 {
		return true, nil
	}
	routing, _ := cfg["routing"].(map[string]interface{})
	rules, _ := routing["rules"].([]interface{})
	for _, item := range rules {
		rule, _ := item.(map[string]interface{})
		if rule["outboundTag"] == "warp" {
			return true, nil
		}
	}
	return false, nil
}

func warpUserOutbound(route warpUserRoute) (map[string]interface{}, error) {
	var data map[string]string
	if err := json.Unmarshal([]byte(route.WarpData), &data); err != nil {
		return nil, err
	}
	var config map[string]interface{}
	if err := json.Unmarshal([]byte(route.WarpConfig), &config); err != nil {
		return nil, err
	}
	iface, _ := config["interface"].(map[string]interface{})
	addresses, _ := iface["addresses"].(map[string]interface{})
	v4, _ := addresses["v4"].(string)
	v6, _ := addresses["v6"].(string)
	clientID, _ := config["client_id"].(string)
	reservedRaw, err := base64.StdEncoding.DecodeString(clientID)
	if err != nil {
		return nil, fmt.Errorf("WARP client_id: %w", err)
	}
	reserved := make([]interface{}, 0, len(reservedRaw))
	for _, value := range reservedRaw {
		reserved = append(reserved, int(value))
	}
	peers, _ := config["peers"].([]interface{})
	if len(peers) == 0 {
		return nil, errors.New("WARP peer отсутствует")
	}
	peer, _ := peers[0].(map[string]interface{})
	publicKey, _ := peer["public_key"].(string)
	endpoint, _ := peer["endpoint"].(map[string]interface{})
	host, _ := endpoint["host"].(string)
	address := []interface{}{}
	if v4 != "" {
		address = append(address, v4+"/32")
	}
	if v6 != "" {
		address = append(address, v6+"/128")
	}
	if len(address) == 0 || publicKey == "" || host == "" || data["private_key"] == "" {
		return nil, errors.New("WARP config incomplete")
	}
	return map[string]interface{}{
		"tag":      "wdtt-warp-user-" + route.SubID,
		"protocol": "wireguard",
		"settings": map[string]interface{}{
			"mtu":            1420,
			"secretKey":      data["private_key"],
			"address":        address,
			"reserved":       reserved,
			"domainStrategy": "ForceIP",
			"peers": []interface{}{map[string]interface{}{
				"publicKey": publicKey,
				"endpoint":  host,
			}},
			"noKernelTun": true,
		},
	}, nil
}

func injectWarpUserRoutes(cfg map[string]interface{}, children map[string][]string) error {
	global, err := globalWarpEnabled()
	if err != nil {
		return err
	}
	if global {
		return nil
	}
	routes, err := activeWarpUserRoutes()
	if err != nil {
		return err
	}
	psiphonRoutes, err := activePsiphonUserRoutes()
	if err != nil {
		return err
	}
	softEtherRoutes, err := activeSoftEtherUserRoutes()
	if err != nil {
		return err
	}
	blocked := map[string]bool{}
	for _, route := range psiphonRoutes {
		blocked[route.SubID] = true
	}
	for _, route := range softEtherRoutes {
		blocked[route.SubID] = true
	}
	filtered := routes[:0]
	for _, route := range routes {
		if !blocked[route.SubID] {
			filtered = append(filtered, route)
		}
	}
	return injectWarpRoutes(cfg, children, filtered)
}

func injectWarpRoutes(cfg map[string]interface{}, children map[string][]string, routes []warpUserRoute) error {
	outbounds, _ := cfg["outbounds"].([]interface{})
	cleanOutbounds := make([]interface{}, 0, len(outbounds)+len(routes))
	for _, item := range outbounds {
		outbound, _ := item.(map[string]interface{})
		tag, _ := outbound["tag"].(string)
		if !strings.HasPrefix(tag, "wdtt-warp-user-") {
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
		if !strings.HasPrefix(tag, "wdtt-warp-user-") {
			cleanRules = append(cleanRules, item)
		}
	}
	if len(routes) == 0 {
		cfg["outbounds"] = cleanOutbounds
		routing["rules"] = cleanRules
		return nil
	}
	var warpRules []interface{}
	for _, route := range routes {
		base := "vpn-user-" + route.SubID
		tags := []interface{}{base}
		for _, child := range children[base] {
			tags = append(tags, child)
		}
		outboundTag := "wdtt-warp-user-" + route.SubID
		warpRules = append(warpRules,
			map[string]interface{}{"type": "field", "inboundTag": tags, "network": "tcp", "outboundTag": outboundTag},
			map[string]interface{}{"type": "field", "inboundTag": tags, "network": "udp", "outboundTag": outboundTag},
		)
		outbound, err := warpUserOutbound(route)
		if err != nil {
			return err
		}
		cleanOutbounds = append(cleanOutbounds, outbound)
	}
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
	rules = append(cleanRules, make([]interface{}, len(warpRules))...)
	copy(rules[index+len(warpRules):], rules[index:len(rules)-len(warpRules)])
	copy(rules[index:], warpRules)
	routing["rules"] = rules
	return nil
}

func (a *App) handleWarpUserRoute(w http.ResponseWriter, r *http.Request) {
	if panelDB == nil {
		jsonError(w, "База данных панели не инициализирована", http.StatusServiceUnavailable)
		return
	}
	if installationRole() == "panel" {
		if r.Method == http.MethodGet {
			jsonOK(w, map[string]interface{}{"available": false, "enabled": false, "global_warp_enabled": false})
			return
		}
		jsonError(w, "WARP route доступен только на сервере с Xray", http.StatusBadRequest)
		return
	}
	if r.Method == http.MethodGet {
		subID := strings.TrimSpace(r.URL.Query().Get("sub_id"))
		var data, config string
		var fallback bool
		err := panelDB.QueryRow(`SELECT warp_data,warp_config,fallback_direct FROM warp_user_routes WHERE sub_id=?`, subID).Scan(&data, &config, &fallback)
		enabled := err == nil
		if err != nil && err != sql.ErrNoRows {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		global, err := globalWarpEnabled()
		if err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if enabled {
			var region string
			var f bool
			if panelDB.QueryRow(`SELECT region,fallback_direct FROM psiphon_user_routes WHERE sub_id=?`, subID).Scan(&region, &f) == nil ||
				panelDB.QueryRow(`SELECT country,fallback_direct FROM softether_user_routes WHERE sub_id=?`, subID).Scan(&region, &f) == nil {
				enabled = false
			}
		}
		jsonOK(w, map[string]interface{}{
			"available": true, "enabled": enabled, "global_warp_enabled": global,
		})
		return
	}
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Op         string `json:"op"`
		SubID      string `json:"sub_id"`
		Enabled    bool   `json:"enabled"`
		PrivateKey string `json:"private_key"`
		PublicKey  string `json:"public_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "Некорректный запрос", http.StatusBadRequest)
		return
	}
	req.SubID = strings.TrimSpace(req.SubID)
	exists, err := psiphonUserExists(req.SubID)
	if err != nil || !exists {
		if err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
		} else {
			jsonError(w, "Пользователь не найден", http.StatusNotFound)
		}
		return
	}
	if req.Op != "save" {
		jsonError(w, "укажите операцию save", http.StatusBadRequest)
		return
	}
	global, err := globalWarpEnabled()
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if req.Enabled && global {
		jsonError(w, "Глобальный WARP включён; per-user WARP нельзя включить", http.StatusConflict)
		return
	}
	var oldData, oldConfig string
	var oldFallback bool
	oldErr := panelDB.QueryRow(`SELECT warp_data,warp_config,fallback_direct FROM warp_user_routes WHERE sub_id=?`, req.SubID).Scan(&oldData, &oldConfig, &oldFallback)
	oldExists := oldErr == nil
	if oldErr != nil && oldErr != sql.ErrNoRows {
		jsonError(w, oldErr.Error(), http.StatusInternalServerError)
		return
	}
	if req.Enabled && !oldExists {
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		defer cancel()
		name := "wdtt-panel-user-" + req.SubID
		if len(name) > 64 {
			name = name[:64]
		}
		data, config, err := registerWarpData(ctx, req.PrivateKey, req.PublicKey, warpHTTPClient, name)
		if err != nil {
			jsonError(w, err.Error(), http.StatusBadGateway)
			return
		}
		oldData, oldConfig = data, config
	}
	if req.Enabled {
		if _, err := panelDB.Exec(`DELETE FROM psiphon_user_routes WHERE sub_id=?`, req.SubID); err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if _, err := panelDB.Exec(`DELETE FROM softether_user_routes WHERE sub_id=?`, req.SubID); err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, err := panelDB.Exec(`INSERT INTO warp_user_routes(sub_id,warp_data,warp_config,fallback_direct)
			VALUES(?,?,?,0) ON CONFLICT(sub_id) DO UPDATE SET warp_data=excluded.warp_data,warp_config=excluded.warp_config`,
			req.SubID, oldData, oldConfig)
		if err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
	} else {
		if oldExists {
			if err := deleteWarpRegistration(r.Context(), oldData); err != nil {
				jsonError(w, err.Error(), http.StatusBadGateway)
				return
			}
		}
		if _, err := panelDB.Exec(`DELETE FROM warp_user_routes WHERE sub_id=?`, req.SubID); err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if _, err := panelDB.Exec(`DELETE FROM psiphon_user_routes WHERE sub_id=?`, req.SubID); err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if _, err := panelDB.Exec(`DELETE FROM softether_user_routes WHERE sub_id=?`, req.SubID); err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	raw, err := loadXrayConfigRaw()
	if err == nil {
		err = saveXrayConfig(raw)
	}
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	jsonOK(w, map[string]interface{}{"enabled": req.Enabled, "global_warp_enabled": global})
}

func warpUserRouteTag(subID string) string {
	return "wdtt-warp-user-" + subID
}

func warpUserPortLabel(port int) string {
	return strconv.Itoa(port)
}

var _ = log.Printf
