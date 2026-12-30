package panel

import "testing"

func TestFormatPanelVersionUsesCurrentInstallerDefault(t *testing.T) {
	if got := FormatPanelVersion(); got != "1.9.9" {
		t.Fatalf("FormatPanelVersion() = %q, want 1.9.9", got)
	}
}
