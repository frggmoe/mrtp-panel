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
