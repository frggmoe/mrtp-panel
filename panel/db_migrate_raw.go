package panel

import "strings"

func migratePanelDBV15() error {
	_, err := panelDB.Exec(`ALTER TABLE wdtt_inbound ADD COLUMN raw_enable INTEGER NOT NULL DEFAULT 1`)
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
		return err
	}
	_, err = panelDB.Exec(`ALTER TABLE wdtt_inbound ADD COLUMN raw_direct_port INTEGER NOT NULL DEFAULT 0`)
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
		return err
	}
	return nil
}

func migratePanelDBV16() error {
	_, err := panelDB.Exec(`ALTER TABLE xray_panel_meta ADD COLUMN psiphon_config TEXT NOT NULL DEFAULT ''`)
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
		return err
	}
	return nil
}

func migratePanelDBV17() error {
	_, err := panelDB.Exec(`CREATE TABLE IF NOT EXISTS psiphon_user_routes (
		sub_id TEXT PRIMARY KEY NOT NULL,
		region TEXT NOT NULL
	)`)
	return err
}

func migratePanelDBV18() error {
	_, err := panelDB.Exec(`ALTER TABLE psiphon_user_routes ADD COLUMN fallback_direct INTEGER NOT NULL DEFAULT 0`)
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
		return err
	}
	return nil
}
