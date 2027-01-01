package panel

import "testing"

func TestMigratePanelDBV17CreatesPsiphonUserRoutes(t *testing.T) {
	db := openBlobMigrateTestDB(t)
	defer db.Close()
	previous := panelDB
	panelDB = db
	t.Cleanup(func() { panelDB = previous })

	if err := migratePanelDBV17(); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='psiphon_user_routes'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatal("expected the Psiphon user-route table to exist")
	}
}

func TestMigratePanelDBV18AddsDisabledFallbackByDefault(t *testing.T) {
	db := openBlobMigrateTestDB(t)
	defer db.Close()
	previous := panelDB
	panelDB = db
	t.Cleanup(func() { panelDB = previous })

	if err := migratePanelDBV17(); err != nil {
		t.Fatal(err)
	}
	if err := migratePanelDBV18(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO psiphon_user_routes(sub_id,region) VALUES('sub','JP')`); err != nil {
		t.Fatal(err)
	}
	var fallback int
	if err := db.QueryRow(`SELECT fallback_direct FROM psiphon_user_routes WHERE sub_id='sub'`).Scan(&fallback); err != nil {
		t.Fatal(err)
	}
	if fallback != 0 {
		t.Fatalf("fallback should default to disabled, got %d", fallback)
	}
}
