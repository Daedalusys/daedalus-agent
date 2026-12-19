package rollback

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// snapperConfig is snapper's config name (one managed subvolume). Default "root" — most
// hosts name their main subvolume this. A package-level variable so it can be adjusted to the host's actual config.
var snapperConfig = "root"

// snapperBackend creates / restores snapshots with the host's existing snapper.
//
// Shape difference: snapper organizes snapshots by "config" (managed subvolume) and addresses them by **number**, while
// the Backend interface only supplies paths. This backend uses <snapshotPath> as a sidecar file:
// CreateSnapshot writes the snapshot number returned by snapper into it, and Restore reads that number to run
// undochange — keeping the interface unchanged while passing the number reliably across steps (more robust than
// guessing a number from a path).
type snapperBackend struct{}

// CreateSnapshot creates a snapper pre snapshot and writes the snapshot number to <snapshotPath>.
func (s *snapperBackend) CreateSnapshot(sourcePath, snapshotPath string) error {
	out, err := runCommandOutput("snapper", "-c", snapperConfig, "create", "--type", "pre",
		"--description", "daedalus pre-apply: "+sourcePath)
	if err != nil {
		return fmt.Errorf("rollback: snapper -c %s create (%s): %w", snapperConfig, sourcePath, err)
	}
	num := parseSnapperNumber(string(out))
	if num == "" {
		// Without a number, never guess: writing the wrong number into the sidecar would restore the wrong target.
		return fmt.Errorf("rollback: snapper create returned no snapshot number (output %q)", strings.TrimSpace(string(out)))
	}
	if dir := filepath.Dir(snapshotPath); dir != "" {
		// The sidecar's target directory (tx passes <dataDir>/snapshots/) may not exist;
		// create it first, or writing the sidecar would fail halfway.
		if mkErr := os.MkdirAll(dir, 0o755); mkErr != nil {
			return fmt.Errorf("rollback: mkdir snapper sidecar dir %q: %w", dir, mkErr)
		}
	}
	if werr := os.WriteFile(snapshotPath, []byte(num+"\n"), 0o600); werr != nil {
		return fmt.Errorf("rollback: write snapper sidecar %q: %w", snapshotPath, werr)
	}
	return nil
}

// Restore reads the snapshot number from the sidecar and rolls the config back to the state when the snapshot
// was created using `undochange <num>..0`.
func (s *snapperBackend) Restore(snapshotPath, targetPath string) error {
	raw, err := os.ReadFile(snapshotPath)
	if err != nil {
		return fmt.Errorf("rollback: read snapper sidecar %q: %w", snapshotPath, err)
	}
	num := strings.TrimSpace(string(raw))
	if _, perr := strconv.Atoi(num); perr != nil {
		return fmt.Errorf("rollback: snapper sidecar %q does not hold a snapshot number (%q)", snapshotPath, num)
	}
	rangeArg := num + "..0"
	if rerr := runCommand("snapper", "-c", snapperConfig, "undochange", rangeArg); rerr != nil {
		return fmt.Errorf("rollback: snapper -c %s undochange %s (target %s): %w", snapperConfig, rangeArg, targetPath, rerr)
	}
	return nil
}

// parseSnapperNumber extracts the snapshot number from snapper create output. Normally it prints one
// decimal number; if noise lines appear, take the last pure-number line.
func parseSnapperNumber(out string) string {
	num := ""
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if _, err := strconv.Atoi(t); err == nil {
			num = t
		}
	}
	return num
}
