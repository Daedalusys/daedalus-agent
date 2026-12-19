package rollback

import "testing"

// Plan parsing of `apt history-info` also requires English keys ("Start time"); host
// locale would translate them, so the command seam fixes the C locale.
func TestNewCmdForcesCLocale(t *testing.T) {
	t.Setenv("LC_ALL", "zh_CN.UTF-8")

	out, err := newCmd("sh", "-c", `printf %s "$LC_ALL"`).Output()
	if err != nil {
		t.Fatalf("newCmd: %v", err)
	}
	if string(out) != "C" {
		t.Fatalf("LC_ALL = %q, want C", string(out))
	}
}
