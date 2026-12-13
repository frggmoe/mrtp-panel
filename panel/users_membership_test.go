package panel

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ildarmaga/wdtt/pkg/paneldb"
)

func TestRejectExplicitlyEmptyInbounds(t *testing.T) {
	r := httptest.NewRequest("POST", "/panel/api/users/add", strings.NewReader(`{"inbounds":[]}`))
	w := httptest.NewRecorder()
	(&App{}).handleUserAdd(w, r)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "инбаунд") {
		t.Fatal(w.Code, w.Body.String())
	}
}

func initMembershipDB(t *testing.T) {
	t.Helper()
	oldDB, oldPath, oldDir := panelDB, panelDBPath, wdttConfigDir
	wdttConfigDir = t.TempDir()
	panelDBPath = filepath.Join(wdttConfigDir, "panel.db")
	t.Cleanup(func() {
		if panelDB != nil {
			panelDB.Close()
		}
		panelDB, panelDBPath, wdttConfigDir = oldDB, oldPath, oldDir
	})
	if err := initPanelDB(); err != nil {
		t.Fatal(err)
	}
	ensureDefaultWdttData()
}

func TestFailedMembershipRollsBackNewUser(t *testing.T) {
	initMembershipDB(t)
	invalid := []string{"mrtt", "mrtt"}
	if paneldb.UpsertUserWithProtocols(panelDB, "main", "rollback-user", &paneldb.User{SubID: "rollback-test"}, &invalid) == nil {
		t.Fatal("duplicate accepted")
	}
	var count int
	if err := panelDB.QueryRow("SELECT COUNT(*) FROM wdtt_users WHERE sub_id='rollback-test'").Scan(&count); err != nil || count != 0 {
		t.Fatal("partial user persisted", err)
	}
}

func TestBrowserSubscriptionProvisioning(t *testing.T) {
	initMembershipDB(t)
	if err := initI18n(); err != nil {
		t.Fatal(err)
	}
	if err := initTemplates(); err != nil {
		t.Fatal(err)
	}
	user := &paneldb.User{SubID: "browser-test", Comment: "Test"}
	selection := []string{"mrtt"}
	if err := paneldb.UpsertUserWithProtocols(panelDB, "main", "browser-user", user, &selection); err != nil {
		t.Fatal(err)
	}
	app := &App{cfg: &PanelConfig{SubURI: "https://example.test/sub"}}
	check := func(method, path, accept string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, "/sub/browser-test"+path, nil)
		r.Header.Set("Accept", accept)
		app.handleSubscription(w, r)
		if w.Code != 200 || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
			t.Fatal(w.Code)
		}
		return w
	}
	if !strings.Contains(check("GET", "", "text/html").Body.String(), `data-pending="1"`) {
		t.Fatal("missing pending indicator")
	}
	snapshot := `{"browser-test":{"connections":[{"protocol":"mrtt","link":"mrtt://test"},{"protocol":"qwdtt","link":"qwdtt://other"}]}}`
	if err := os.WriteFile(filepath.Join(wdttConfigDir, "protocol-subscriptions.json"), []byte(snapshot), 0600); err != nil {
		t.Fatal(err)
	}
	head := check("HEAD", "", "text/html")
	if head.Header().Get("X-Subscription-Ready") != "1" || head.Body.Len() != 0 {
		t.Fatal("readiness check failed")
	}
	body := check("GET", "", "text/html").Body.String()
	if !strings.Contains(body, "mrtt://test") || strings.Contains(body, "qwdtt://other") {
		t.Fatal("incorrect browser links")
	}
	if check("GET", "?format=raw", "text/plain").Body.String() != "mrtt://test" {
		t.Fatal("incorrect client links")
	}
	if err := paneldb.SetUserProtocols(panelDB, user.SubID, []string{}); err != nil {
		t.Fatal(err)
	}
	body = check("GET", "", "text/html").Body.String()
	if !strings.Contains(body, "Инбаунд не выбран") || strings.Contains(body, "mrtt://test") {
		t.Fatal("unassigned subscription")
	}
}

func TestMembershipUpdatePreservesUserSettings(t *testing.T) {
	initMembershipDB(t)
	if _, err := panelDB.Exec(`INSERT INTO wdtt_users(password,sub_id,comment,total_bytes,is_deactivated,expires_at,max_devices) VALUES('member','membership-test','Keep',123456,1,1999999999,4)`); err != nil {
		t.Fatal(err)
	}
	a := &App{}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/", strings.NewReader(`{"old_password":"member","inbounds":["qwdtt","freeturn"]}`))
	a.handleUserUpdate(w, r)
	var result struct {
		Success bool   `json:"success"`
		Message string `json:"msg"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || !result.Success {
		t.Fatalf("update: %s %v", w.Body.String(), err)
	}
	s, err := paneldb.LoadStore(panelDB)
	if err != nil {
		t.Fatal(err)
	}
	u := s.Users["member"]
	if u.Comment != "Keep" || u.TotalBytes != 123456 || !u.IsDeactivated || u.ExpiresAt != 1999999999 || u.MaxDevices != 4 {
		t.Fatalf("membership reset user settings: %+v", u)
	}
	selected, err := paneldb.UserProtocols(panelDB, "membership-test")
	if err != nil || len(selected) != 2 {
		t.Fatalf("inbounds: %v %v", selected, err)
	}
}
