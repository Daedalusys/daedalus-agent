package rollback

import (
	"fmt"
	"strings"
)

// lvmSnapshotSize is the size of the snapshot LV. LVM snapshots reserve space for copy-on-write;
// 1G is enough for config-file-level rollback; operators can adjust for actual host volume size.
var lvmSnapshotSize = "1G"

// lvmSnapBackend uses LVM snapshots as rollback points.
//
// Shape difference: LVM snapshots address **logical volumes**, not filesystem directories. So
// <sourcePath> / <targetPath> are device paths of the source LV (e.g. /dev/vg0/root),
// and <snapshotPath> is only the naming source for the snapshot LV (basename sanitized into a valid LV name).
//
// Rollback timing caveat: `lvconvert --merge` takes effect only once the snapshot LV is no longer in use
// (usually requiring unmount or reboot). That matches the agent's "best-effort rollback, not bootc"
// story — it offers a best-effort recovery point, not an atomic rollback.
type lvmSnapBackend struct{}

// CreateSnapshot creates an LVM snapshot of the source LV.
//
// Shape guard: <sourcePath> must be an LV device path (e.g. /dev/vg0/root). This backend
// differs from btrfs/rsync path semantics; if it is mistakenly wired to a regular file path (e.g. someone later
// wires it into the detector while still passing tx's modified-file path), reject here immediately rather than sending
// a regular directory as an LV name to lvcreate and failing halfway.
func (l *lvmSnapBackend) CreateSnapshot(sourcePath, snapshotPath string) error {
	if !strings.HasPrefix(sourcePath, "/dev/") {
		return fmt.Errorf("rollback: lvm-snap needs a logical-volume device path (e.g. /dev/vg0/root), got %q", sourcePath)
	}
	name := lvmSnapshotName(snapshotPath)
	if err := runCommand("lvcreate", "--snapshot", "--name", name, "--size", lvmSnapshotSize, sourcePath); err != nil {
		return fmt.Errorf("rollback: lvcreate --snapshot %s -> %s: %w", sourcePath, name, err)
	}
	return nil
}

// Restore merges the snapshot LV back into the source LV.
func (l *lvmSnapBackend) Restore(snapshotPath, targetPath string) error {
	name := lvmSnapshotName(snapshotPath)
	if err := runCommand("lvconvert", "--merge", name); err != nil {
		return fmt.Errorf("rollback: lvconvert --merge %s (target %s): %w", name, targetPath, err)
	}
	return nil
}

// lvmSnapshotName derives a valid LV name from <snapshotPath>: take the basename,
// replace characters LVM rejects with '-', and add a prefix to avoid colliding with existing host LVs.
func lvmSnapshotName(snapshotPath string) string {
	base := snapshotPath
	if i := strings.LastIndexByte(base, '/'); i >= 0 {
		base = base[i+1:]
	}
	base = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			return r
		}
		return '-'
	}, base)
	if base == "" {
		return "daedalus-snap"
	}
	return "daedalus-" + base
}
