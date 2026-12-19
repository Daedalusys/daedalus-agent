package snapshot

import "os"

// snapperConfigPath is snapper's default config (managed subvolume) path.
//
// Same name and value ("root") as internal/rollback's snapperConfig, copied
// here rather than exported across packages: snapshot is the probe layer and
// rollback is the execution layer; making the probe layer depend on the
// execution layer would blur the boundary between them. A variable so tests
// can replace it.
var snapperConfigPath = "/etc/snapper/configs/root"

// probeSnapper requires **both binary and config**.
//
// Checking only LookPath falsely reports on hosts where snapper is installed
// but config is not initialized: the backend fails only when actually taking a
// snapshot, after an intent was already accepted. Rejecting here keeps the
// reported capability aligned with backend usability.
//
// A package-level variable for the same reason as probeBtrfs.
var probeSnapper = func() (bool, error) {
	if _, err := execLookPath("snapper"); err != nil {
		return false, nil
	}
	if _, err := os.Stat(snapperConfigPath); err != nil {
		return false, nil
	}
	return true, nil
}
