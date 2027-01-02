package panel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	SoftEtherRouteWorkerArg = "-softether-route-worker"
	vpnGatePublicListURL    = "http://www.vpngate.net/api/iphone/"
	softEtherPocSocksPort   = 33000
	softEtherPocMark        = 413697
	softEtherPocTable       = 65001
	softEtherPocUser        = "wdtt-se-poc"
)

var (
	softEtherAccountNameRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,48}$`)
	softEtherPocPorts      = []int{443, 992, 1194, 5555}
)

type softEtherPocInput struct {
	Country string `json:"country"`
	Mode    string `json:"mode"`
	Port    int    `json:"port"`
	DNSPort int    `json:"dns_port"`
}

type softEtherPocOutput struct {
	Success bool   `json:"success"`
	Server  string `json:"server,omitempty"`
	Country string `json:"country,omitempty"`
	IP      string `json:"ip,omitempty"`
	Status  string `json:"status,omitempty"`
	Error   string `json:"error,omitempty"`
}

type vpnGateServer struct {
	HostName    string
	IP          string
	CountryLong string
	Country     string
	Score       int64
	Ping        int64
	Speed       int64
}

type vpnGateCountry struct {
	Code  string `json:"code"`
	Name  string `json:"name"`
	Count int    `json:"count"`
}

func findVpnCmd() (string, error) {
	if path, err := exec.LookPath("vpncmd"); err == nil {
		return path, nil
	}
	for _, path := range []string{
		"/usr/local/vpnclient/vpncmd",
		"/usr/local/vpnserver/vpncmd",
		"/opt/softether/vpnclient/vpncmd",
	} {
		if _, err := os.Stat(path); err == nil {
			return path, nil
		}
	}
	return "", errors.New("vpncmd не найден; установите SoftEther VPN Client")
}

func findVpnClient() (string, error) {
	if path, err := exec.LookPath("vpnclient"); err == nil {
		return path, nil
	}
	for _, path := range []string{
		"/usr/local/vpnclient/vpnclient",
		"/opt/softether/vpnclient/vpnclient",
	} {
		if _, err := os.Stat(path); err == nil {
			return path, nil
		}
	}
	return "", errors.New("vpnclient не найден; установите SoftEther VPN Client")
}

func ensureVpnClientRunning(ctx context.Context) error {
	if err := exec.CommandContext(ctx, "systemctl", "start", "softether-vpnclient.service").Run(); err == nil {
		return nil
	}
	vpnClient, err := findVpnClient()
	if err != nil {
		return err
	}
	if output, err := exec.CommandContext(ctx, vpnClient, "start").CombinedOutput(); err != nil {
		return fmt.Errorf("vpnclient start: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func waitVpnCmdReady(ctx context.Context, vpnCmd string) error {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var lastErr error
	for {
		if _, err := runVpnCmd(ctx, vpnCmd, "NicList"); err == nil {
			return nil
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			if lastErr != nil {
				return fmt.Errorf("vpncmd not ready: %w", lastErr)
			}
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func runVpnCmd(ctx context.Context, vpnCmd, command string) (string, error) {
	args := []string{"/CLIENT", "127.0.0.1:5555", "/CMD", command}
	cmd := exec.CommandContext(ctx, vpnCmd, args...)
	output, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(output))
	if err != nil {
		if text == "" {
			return "", err
		}
		return text, fmt.Errorf("vpncmd: %w: %s", err, text)
	}
	lower := strings.ToLower(text)
	if strings.Contains(lower, "error occurred") || strings.Contains(lower, "command error") {
		return text, errors.New(text)
	}
	return text, nil
}

func softEtherPocNames(subID string) (string, string) {
	base := strings.ToLower(strings.TrimSpace(subID))
	if base == "" {
		base = "poc"
	}
	digest := sha256.Sum256([]byte(base))
	sum := fmt.Sprintf("%x", digest[:8])
	return "wdtt_se_" + sum, "vpn_se_" + sum
}

func softEtherPocAccountCommands(server string, port int, account, nic string) []string {
	return []string{
		"NicCreate " + nic,
		"AccountCreate " + account + " /SERVER:" + server + ":" + strconv.Itoa(port) + " /HUB:VPN /USERNAME:vpn /NICNAME:" + nic,
		"AccountPasswordSet " + account + " /PASSWORD:vpn",
		"AccountConnect " + account,
	}
}

func fetchVPNGatePublicList(ctx context.Context) ([]vpnGateServer, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, vpnGatePublicListURL, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 35 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("VPN Gate public list: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("VPN Gate public list returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	return parseVPNGatePublicList(data)
}

func parseVPNGatePublicList(data []byte) ([]vpnGateServer, error) {
	reader := csv.NewReader(bytes.NewReader(data))
	reader.FieldsPerRecord = -1
	var header []string
	servers := []vpnGateServer{}
	for {
		record, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("VPN Gate CSV: %w", err)
		}
		if len(record) == 0 {
			continue
		}
		if len(record) > 0 && strings.HasPrefix(record[0], "#HostName") {
			header = record
			continue
		}
		if header == nil || len(record) == 0 || record[0] == "*" || strings.HasPrefix(record[0], "*") {
			continue
		}
		index := func(name string) int {
			for i, value := range header {
				if value == name {
					return i
				}
			}
			return -1
		}
		hostIndex, ipIndex := index("HostName"), index("IP")
		countryIndex, countryLongIndex := index("CountryShort"), index("CountryLong")
		scoreIndex, pingIndex, speedIndex := index("Score"), index("Ping"), index("Speed")
		if hostIndex < 0 || ipIndex < 0 || countryIndex < 0 || scoreIndex < 0 {
			return nil, errors.New("VPN Gate CSV header is missing required fields")
		}
		if len(record) <= hostIndex || len(record) <= ipIndex || len(record) <= countryIndex || len(record) <= scoreIndex {
			continue
		}
		host := strings.TrimSpace(record[hostIndex])
		ip := strings.TrimSpace(record[ipIndex])
		country := strings.ToUpper(strings.TrimSpace(record[countryIndex]))
		if host == "" || country == "" {
			continue
		}
		score, _ := strconv.ParseInt(strings.TrimSpace(record[scoreIndex]), 10, 64)
		ping, _ := strconv.ParseInt(valueAt(record, pingIndex), 10, 64)
		speed, _ := strconv.ParseInt(valueAt(record, speedIndex), 10, 64)
		countryLong := ""
		if countryLongIndex >= 0 && len(record) > countryLongIndex {
			countryLong = strings.TrimSpace(record[countryLongIndex])
		}
		servers = append(servers, vpnGateServer{
			HostName: host, IP: ip, CountryLong: countryLong, Country: country,
			Score: score, Ping: ping, Speed: speed,
		})
	}
	if header == nil {
		return nil, errors.New("VPN Gate CSV header not found")
	}
	if len(servers) == 0 {
		return nil, errors.New("VPN Gate public list has no servers")
	}
	return servers, nil
}

func valueAt(record []string, index int) string {
	if index < 0 || index >= len(record) {
		return ""
	}
	return strings.TrimSpace(record[index])
}

func vpnGateCountries(servers []vpnGateServer) []vpnGateCountry {
	counts := map[string]int{}
	names := map[string]string{}
	for _, server := range servers {
		counts[server.Country]++
		if names[server.Country] == "" {
			names[server.Country] = server.CountryLong
		}
	}
	result := make([]vpnGateCountry, 0, len(counts))
	for code, count := range counts {
		result = append(result, vpnGateCountry{Code: code, Name: names[code], Count: count})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Name == result[j].Name {
			return result[i].Code < result[j].Code
		}
		return result[i].Name < result[j].Name
	})
	return result
}

func selectVPNGateServer(servers []vpnGateServer, country string) (vpnGateServer, error) {
	country = strings.ToUpper(strings.TrimSpace(country))
	var selected vpnGateServer
	for _, server := range servers {
		if country != "" && server.Country != country {
			continue
		}
		if selected.HostName == "" || server.Score > selected.Score {
			selected = server
		}
	}
	if selected.HostName == "" {
		if country != "" {
			return vpnGateServer{}, fmt.Errorf("VPN Gate public list has no servers for %s", country)
		}
		return vpnGateServer{}, errors.New("VPN Gate public list has no servers")
	}
	return selected, nil
}

func waitForSoftEtherConnected(ctx context.Context, vpnCmd, account string) (string, error) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		status, err := runVpnCmd(ctx, vpnCmd, "AccountStatusGet "+account)
		if err == nil {
			lower := strings.ToLower(status)
			if strings.Contains(lower, "connection established") || strings.Contains(lower, "connected") {
				return status, nil
			}
		}
		select {
		case <-ctx.Done():
			return status, ctx.Err()
		case <-ticker.C:
		}
	}
}

func ensureSoftEtherPocUser(user string) (int, error) {
	if _, err := exec.Command("id", "-u", user).Output(); err != nil {
		if output, err := exec.Command("useradd", "-r", "-s", "/usr/sbin/nologin", user).CombinedOutput(); err != nil {
			return 0, fmt.Errorf("useradd: %w: %s", err, strings.TrimSpace(string(output)))
		}
	}
	output, err := exec.Command("id", "-u", user).Output()
	if err != nil {
		return 0, err
	}
	uid, err := strconv.Atoi(strings.TrimSpace(string(output)))
	if err != nil {
		return 0, err
	}
	return uid, nil
}

func waitForInterfaceIP(ctx context.Context, name string) error {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		if iface, err := net.InterfaceByName(name); err == nil {
			if addrs, err := iface.Addrs(); err == nil {
				for _, addr := range addrs {
					if ip, _, err := net.ParseCIDR(addr.String()); err == nil && ip.To4() != nil {
						return nil
					}
				}
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func runSoftEtherPocSocks(ctx context.Context, nic, user, leasePath string, port, mark, table int) (*exec.Cmd, string, error) {
	uid, err := ensureSoftEtherPocUser(user)
	if err != nil {
		return nil, "", err
	}
	dhclient, err := exec.LookPath("dhclient")
	if err != nil {
		return nil, "", errors.New("dhclient не найден; установите isc-dhcp-client")
	}
	pidPath := strings.ReplaceAll(leasePath, "/var/lib/wdtt/", "/run/") + ".pid"
	dhclientCmd := exec.CommandContext(ctx, dhclient, "-1", "-v", "-pf", pidPath, "-lf", leasePath, nic)
	dhclientCmd.Stdout = os.Stderr
	dhclientCmd.Stderr = os.Stderr
	if err := dhclientCmd.Run(); err != nil {
		return nil, "", fmt.Errorf("dhclient: %w", err)
	}
	if err := waitForInterfaceIP(ctx, nic); err != nil {
		return nil, "", fmt.Errorf("virtual NIC IP: %w", err)
	}
	runuser, err := exec.LookPath("runuser")
	if err != nil {
		return nil, "", errors.New("runuser не найден")
	}
	proxy, err := exec.LookPath("3proxy")
	if err != nil {
		return nil, "", errors.New("3proxy не найден; установите 3proxy")
	}
	config, err := os.CreateTemp("", "wdtt-se-poc-*.cfg")
	if err != nil {
		return nil, "", err
	}
	configPath := config.Name()
	if _, err := config.WriteString(fmt.Sprintf("auth none\nallow *\nsocks -i127.0.0.1 -p%d\n", port)); err != nil {
		config.Close()
		os.Remove(configPath)
		return nil, "", err
	}
	config.Close()
	if err := os.Chmod(configPath, 0600); err != nil {
		os.Remove(configPath)
		return nil, "", err
	}
	commands := [][]string{
		{"iptables", "-t", "mangle", "-A", "OUTPUT", "-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", "MARK", "--set-mark", strconv.Itoa(mark)},
		{"ip", "rule", "add", "fwmark", strconv.Itoa(mark), "lookup", strconv.Itoa(table)},
		{"ip", "route", "replace", "default", "dev", nic, "table", strconv.Itoa(table)},
	}
	for _, args := range commands {
		if output, err := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput(); err != nil {
			return nil, configPath, fmt.Errorf("%s: %w: %s", args[0], err, strings.TrimSpace(string(output)))
		}
	}
	cmd := exec.Command(runuser, "-u", user, "--", proxy, configPath)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, configPath, err
	}
	return cmd, configPath, nil
}

func cleanupSoftEtherPocSocks(cmd *exec.Cmd, configPath, user, leasePath string, mark, table int) {
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}
	if configPath != "" {
		_ = os.Remove(configPath)
	}
	_ = exec.Command("ip", "route", "del", "default", "table", strconv.Itoa(table)).Run()
	_ = exec.Command("ip", "rule", "del", "fwmark", strconv.Itoa(mark), "lookup", strconv.Itoa(table)).Run()
	if uid, err := ensureSoftEtherPocUser(user); err == nil {
		_ = exec.Command("iptables", "-t", "mangle", "-D", "OUTPUT", "-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", "MARK", "--set-mark", strconv.Itoa(mark)).Run()
	}
	pidPath := strings.ReplaceAll(leasePath, "/var/lib/wdtt/", "/run/") + ".pid"
	if data, err := os.ReadFile(pidPath); err == nil {
		_ = exec.Command("kill", "-TERM", strings.TrimSpace(string(data))).Run()
	}
	_ = os.Remove(pidPath)
	_ = os.Remove(leasePath)
}

func softEtherPocTest(ctx context.Context, country string) (vpnGateServer, string, string, string, error) {
	servers, err := fetchVPNGatePublicList(ctx)
	if err != nil {
		return vpnGateServer{}, "", "", "", err
	}
	server, err := selectVPNGateServer(servers, country)
	if err != nil {
		return vpnGateServer{}, "", "", "", err
	}
	vpnCmd, err := findVpnCmd()
	if err != nil {
		return server, "", "", "", err
	}
	if err := ensureVpnClientRunning(ctx); err != nil {
		return server, "", "", "", err
	}
	if err := waitVpnCmdReady(ctx, vpnCmd); err != nil {
		return server, "", "", "", err
	}
	account, nic := softEtherPocNames(fmt.Sprintf("poc-%d", time.Now().UnixNano()))
	if !softEtherAccountNameRE.MatchString(account) || !softEtherAccountNameRE.MatchString(nic) {
		return server, "", "", "", errors.New("некорректное имя SoftEther account/NIC")
	}
	cleanup := func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = runVpnCmd(cleanupCtx, vpnCmd, "AccountDisconnect "+account)
		_, _ = runVpnCmd(cleanupCtx, vpnCmd, "AccountDelete "+account)
		_, _ = runVpnCmd(cleanupCtx, vpnCmd, "NicDelete "+nic)
	}
	defer cleanup()
	var lastErr error
	for _, port := range softEtherPocPorts {
		lastErr = nil
		for _, command := range softEtherPocAccountCommands(server.HostName, port, account, nic) {
			if _, err := runVpnCmd(ctx, vpnCmd, command); err != nil {
				lastErr = fmt.Errorf("%s: %w", command, err)
				break
			}
		}
		if lastErr != nil {
			_, _ = runVpnCmd(ctx, vpnCmd, "AccountDelete "+account)
			_, _ = runVpnCmd(ctx, vpnCmd, "NicDelete "+nic)
			continue
		}
		connectCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		status, err := waitForSoftEtherConnected(connectCtx, vpnCmd, account)
		cancel()
		if err == nil {
			socksCmd, configPath, err := runSoftEtherPocSocks(ctx, nic, softEtherPocUser, "/var/lib/wdtt/softether-poc.leases", softEtherPocSocksPort, softEtherPocMark, softEtherPocTable)
			if err != nil {
				return server, status, "", "", err
			}
			defer cleanupSoftEtherPocSocks(socksCmd, configPath, softEtherPocUser, "/var/lib/wdtt/softether-poc.leases", softEtherPocMark, softEtherPocTable)
			country, ip, err := probePsiphonSocks(ctx, softEtherPocSocksPort, server.Country)
			if err != nil {
				return server, status, country, ip, err
			}
			return server, status, country, ip, nil
		}
		lastErr = err
		_, _ = runVpnCmd(ctx, vpnCmd, "AccountDisconnect "+account)
		_, _ = runVpnCmd(ctx, vpnCmd, "AccountDelete "+account)
		_, _ = runVpnCmd(ctx, vpnCmd, "NicDelete "+nic)
	}
	if lastErr == nil {
		lastErr = errors.New("SoftEther public server unavailable")
	}
	return server, "", "", "", lastErr
}

func writeSoftEtherPocOutput(output softEtherPocOutput) error {
	return json.NewEncoder(os.Stdout).Encode(output)
}

func RunSoftEtherRouteWorker() error {
	var input softEtherPocInput
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		return writeSoftEtherPocOutput(softEtherPocOutput{Error: err.Error()})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	defer cancel()
	if input.Mode == "persistent" {
		return runPersistentSoftEtherWorker(context.Background(), input)
	}
	server, status, country, ip, err := softEtherPocTest(ctx, input.Country)
	if err != nil {
		_ = writeSoftEtherPocOutput(softEtherPocOutput{Server: server.HostName, Country: server.Country, IP: server.IP, Error: err.Error()})
		return err
	}

	return writeSoftEtherPocOutput(softEtherPocOutput{
		Success: true, Server: server.HostName, Country: country, IP: ip, Status: status,
	})
}

func runPersistentSoftEtherWorker(ctx context.Context, input softEtherPocInput) error {
	servers, err := fetchVPNGatePublicList(ctx)
	if err != nil {
		return writeSoftEtherPocOutput(softEtherPocOutput{Error: err.Error()})
	}
	server, err := selectVPNGateServer(servers, input.Country)
	if err != nil {
		return writeSoftEtherPocOutput(softEtherPocOutput{Error: err.Error()})
	}
	vpnCmd, err := findVpnCmd()
	if err != nil {
		return writeSoftEtherPocOutput(softEtherPocOutput{Error: err.Error()})
	}
	if err := ensureVpnClientRunning(ctx); err != nil {
		return writeSoftEtherPocOutput(softEtherPocOutput{Error: err.Error()})
	}
	if err := waitVpnCmdReady(ctx, vpnCmd); err != nil {
		return writeSoftEtherPocOutput(softEtherPocOutput{Error: err.Error()})
	}
	account, nic := softEtherPocNames(fmt.Sprintf("route-%d", time.Now().UnixNano()))
	cleanup := func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = runVpnCmd(cleanupCtx, vpnCmd, "AccountDisconnect "+account)
		_, _ = runVpnCmd(cleanupCtx, vpnCmd, "AccountDelete "+account)
		_, _ = runVpnCmd(cleanupCtx, vpnCmd, "NicDelete "+nic)
	}
	defer cleanup()
	var lastErr error
	for _, port := range softEtherPocPorts {
		lastErr = nil
		for _, command := range softEtherPocAccountCommands(server.HostName, port, account, nic) {
			if _, err := runVpnCmd(ctx, vpnCmd, command); err != nil {
				lastErr = fmt.Errorf("%s: %w", command, err)
				break
			}
		}
		if lastErr != nil {
			_, _ = runVpnCmd(ctx, vpnCmd, "AccountDelete "+account)
			_, _ = runVpnCmd(ctx, vpnCmd, "NicDelete "+nic)
			continue
		}
		connectCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		status, err := waitForSoftEtherConnected(connectCtx, vpnCmd, account)
		cancel()
		if err == nil {
			index := input.Port - softEtherRoutePortBase
			user := "wdtt-se-" + strings.ToLower(input.Country)
			mark := softEtherPocMark + index
			table := softEtherPocTable + index
			leasePath := "/var/lib/wdtt/softether-" + strings.ToLower(input.Country) + ".leases"
			socksCmd, configPath, err := runSoftEtherPocSocks(ctx, nic, user, leasePath, input.Port, mark, table)
			if err != nil {
				return writeSoftEtherPocOutput(softEtherPocOutput{Error: err.Error()})
			}
			defer cleanupSoftEtherPocSocks(socksCmd, configPath, user, leasePath, mark, table)
			dnsListener, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(input.DNSPort)))
			if err != nil {
				return writeSoftEtherPocOutput(softEtherPocOutput{Error: err.Error()})
			}
			defer dnsListener.Close()
			go runPsiphonDNSProxy(ctx, dnsListener, input.Port)
			if err := writeSoftEtherPocOutput(softEtherPocOutput{
				Success: true, Server: server.HostName, Country: server.Country, IP: server.IP, Status: status,
			}); err != nil {
				return err
			}
			stop := make(chan os.Signal, 1)
			signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
			defer signal.Stop(stop)
			<-stop
			return nil
		}
		lastErr = err
		_, _ = runVpnCmd(ctx, vpnCmd, "AccountDisconnect "+account)
		_, _ = runVpnCmd(ctx, vpnCmd, "AccountDelete "+account)
		_, _ = runVpnCmd(ctx, vpnCmd, "NicDelete "+nic)
	}
	return writeSoftEtherPocOutput(softEtherPocOutput{Error: lastErr.Error()})
}

func (a *App) handleSoftEtherPoc(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if installationRole() == "panel" {
			jsonOK(w, map[string]interface{}{"available": false, "countries": []vpnGateCountry{}})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
		defer cancel()
		servers, err := fetchVPNGatePublicList(ctx)
		if err != nil {
			jsonError(w, err.Error(), http.StatusOK)
			return
		}
		jsonOK(w, map[string]interface{}{"available": true, "countries": vpnGateCountries(servers)})
		return
	}
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if installationRole() == "panel" {
		jsonError(w, "SoftEther POC доступен только на сервере с Xray", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var input softEtherPocInput
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		jsonError(w, "Некорректный запрос", http.StatusBadRequest)
		return
	}
	input.Country = strings.ToUpper(strings.TrimSpace(input.Country))
	executable, err := os.Executable()
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	payload, err := json.Marshal(input)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 65*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, SoftEtherRouteWorkerArg)
	cmd.Stdin = bytes.NewReader(payload)
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var response softEtherPocOutput
		if json.Unmarshal(output.Bytes(), &response) == nil && response.Error != "" {
			jsonError(w, response.Error, http.StatusOK)
			return
		}
		jsonError(w, "SoftEther POC не выполнен: "+err.Error(), http.StatusOK)
		return
	}
	var response softEtherPocOutput
	if err := json.Unmarshal(output.Bytes(), &response); err != nil {
		jsonError(w, "Некорректный ответ SoftEther POC", http.StatusInternalServerError)
		return
	}
	if !response.Success {
		jsonError(w, response.Error, http.StatusOK)
		return
	}
	jsonOK(w, map[string]string{
		"server": response.Server, "country": response.Country, "ip": response.IP, "status": response.Status,
	})
}
