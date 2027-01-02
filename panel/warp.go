package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

var warpHTTPClient = &http.Client{Timeout: 30 * time.Second}

func getWarpData() (string, error) {
	meta := loadPanelXrayMeta()
	return meta.Warp, nil
}

func setWarpData(data string) error {
	meta := loadPanelXrayMeta()
	meta.Warp = data
	return savePanelXrayMeta(meta)
}

func setPsiphonConfig(raw string) error {
	if strings.TrimSpace(raw) != "" {
		if err := validatePsiphonConfig(raw); err != nil {
			return err
		}
	}
	meta := loadPanelXrayMeta()
	meta.PsiphonConfig = raw
	return savePanelXrayMeta(meta)
}

func delWarpData() error {
	return setWarpData("")
}

func getWarpConfig() (string, error) {
	warp, err := getWarpData()
	if err != nil || warp == "" {
		return "", fmt.Errorf("WARP не настроен")
	}
	var warpData map[string]string
	if err := json.Unmarshal([]byte(warp), &warpData); err != nil {
		return "", err
	}
	url := fmt.Sprintf("https://api.cloudflareclient.com/v0a2158/reg/%s", warpData["device_id"])
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+warpData["access_token"])
	resp, err := warpHTTPClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("Cloudflare API: %s", string(body))
	}
	return string(body), nil
}

func regWarpWithContext(ctx context.Context, secretKey, publicKey string, client *http.Client) (string, error) {
	warpData, config, err := registerWarpData(ctx, secretKey, publicKey, client, "")
	if err != nil {
		return "", err
	}
	if err := setWarpData(warpData); err != nil {
		return "", err
	}
	return fmt.Sprintf("{\n  \"data\": %s,\n  \"config\": %s\n}", warpData, config), nil
}

func registerWarpData(ctx context.Context, secretKey, publicKey string, client *http.Client, name string) (string, string, error) {
	if secretKey == "" || publicKey == "" {
		return "", "", fmt.Errorf("privateKey и publicKey обязательны")
	}
	tos := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	hostName, _ := os.Hostname()
	if strings.TrimSpace(name) == "" {
		name = hostName
	}
	payload := fmt.Sprintf(`{"key":"%s","tos":"%s","type":"PC","model":"wdtt-panel","name":"%s"}`, publicKey, tos, name)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.cloudflareclient.com/v0a2158/reg", bytes.NewBufferString(payload))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("CF-Client-Version", "a-7.21-0721")
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("Cloudflare API: %s", string(body))
	}

	var rspData map[string]interface{}
	if err := json.Unmarshal(body, &rspData); err != nil {
		return "", "", err
	}
	deviceID, _ := rspData["id"].(string)
	token, _ := rspData["token"].(string)
	license := ""
	if account, ok := rspData["account"].(map[string]interface{}); ok {
		license, _ = account["license"].(string)
	}
	if deviceID == "" || token == "" {
		return "", "", fmt.Errorf("некорректный ответ Cloudflare WARP")
	}

	warpData := fmt.Sprintf("{\n  \"access_token\": \"%s\",\n  \"device_id\": \"%s\",\n  \"license_key\": \"%s\",\n  \"private_key\": \"%s\"\n}",
		token, deviceID, license, secretKey)
	config, ok := rspData["config"].(map[string]interface{})
	if !ok {
		return "", "", fmt.Errorf("WARP config отсутствует")
	}
	configJSON, err := json.Marshal(config)
	if err != nil {
		return "", "", err
	}
	return warpData, string(configJSON), nil
}

func deleteWarpRegistration(ctx context.Context, warpData string) error {
	var data map[string]string
	if err := json.Unmarshal([]byte(warpData), &data); err != nil {
		return err
	}
	deviceID := strings.TrimSpace(data["device_id"])
	token := strings.TrimSpace(data["access_token"])
	if deviceID == "" || token == "" {
		return errors.New("WARP registration incomplete")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete,
		fmt.Sprintf("https://api.cloudflareclient.com/v0a2158/reg/%s", deviceID), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := warpHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("Cloudflare API delete: %s", string(body))
	}
	return nil
}

func setWarpLicense(license string) (string, error) {
	warp, err := getWarpData()
	if err != nil || warp == "" {
		return "", fmt.Errorf("WARP не настроен")
	}
	var warpData map[string]string
	if err := json.Unmarshal([]byte(warp), &warpData); err != nil {
		return "", err
	}
	url := fmt.Sprintf("https://api.cloudflareclient.com/v0a2158/reg/%s/account", warpData["device_id"])
	payload := fmt.Sprintf(`{"license": "%s"}`, license)
	req, err := http.NewRequest(http.MethodPut, url, bytes.NewBufferString(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+warpData["access_token"])
	req.Header.Set("Content-Type", "application/json")

	resp, err := warpHTTPClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}

	var response map[string]interface{}
	if err := json.Unmarshal(body, &response); err != nil {
		return "", err
	}
	if success, _ := response["success"].(bool); success == false {
		if errs, ok := response["errors"].([]interface{}); ok && len(errs) > 0 {
			if errObj, ok := errs[0].(map[string]interface{}); ok {
				code, _ := errObj["code"].(float64)
				msg, _ := errObj["message"].(string)
				return "", fmt.Errorf("%v: %s", code, msg)
			}
		}
		return "", fmt.Errorf("ошибка обновления лицензии WARP")
	}

	warpData["license_key"] = license
	newWarpData, err := json.MarshalIndent(warpData, "", "  ")
	if err != nil {
		return "", err
	}
	if err := setWarpData(string(newWarpData)); err != nil {
		return "", err
	}
	return string(newWarpData), nil
}

func handleWarpAPI(w http.ResponseWriter, r *http.Request, action string) {
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	form, err := parsePostForm(r)
	if err != nil {
		jsonError(w, err.Error(), http.StatusOK)
		return
	}
	var resp string
	switch action {
	case "data":
		resp, err = getWarpData()
	case "del":
		err = delWarpData()
	case "config":
		resp, err = getWarpConfig()
	case "reg":
		resp, err = regWarpWithContext(r.Context(), form.Get("privateKey"), form.Get("publicKey"), warpHTTPClient)
	case "license":
		resp, err = setWarpLicense(form.Get("license"))
	case "psiphon-config":
		switch form.Get("op") {
		case "get":
			resp = loadPanelXrayMeta().PsiphonConfig
		case "set":
			err = setPsiphonConfig(form.Get("config"))
		default:
			err = fmt.Errorf("укажите операцию get или set")
		}
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		jsonError(w, err.Error(), http.StatusOK)
		return
	}
	jsonOK(w, resp)
}
