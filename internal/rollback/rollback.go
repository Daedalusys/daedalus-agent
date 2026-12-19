// Package rollback owns the on-host primitives the daedalus-agent
// uses to take a pre-ApplyIntent snapshot and to restore from it
// on failure.
//
// Backends have two layers of semantics:
//
//   - The copy backend (CopyBackend) is the production path: a pure-Go single-file copy with no
//     host binaries; the rollback point comes from the kind (currently only file).
//   - btrfs / rsync / lvm / snapper are host-native mechanisms, mapped to BtrfsBackend /
//     RsyncBackend / lvmSnapBackend / snapperBackend. The snapshot package probes and
//     reports them, but only PointVolume selects them into the rollback path; PointVolume has no
//     producer (volume restore belongs to the atomic side, see daedalus-agent#8). rsync copies files only and is not selected even for PointVolume.
//
// The package follows the hook-substitution convention: most tests only replace package-level `runCommand`;
// `runCommandOutput` covers commands whose answer is on stdout (snapper prints the newly created
// snapshot number). Production code always calls exec.Command through those two variables; tests replace them with recording fakes.
package rollback

import (
	"fmt"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"
)

// runCommand is the package-level command-execution seam.
//
// Production: `exec.Command(name, args...).Run()` — i.e. wait
// for completion and return the exit-code error.
//
// Tests substitute runCommand with a recording fake so assertions
// cover both the command (name + argv) the backends generate AND
// the exit-code paths (success, failure, partial failure). The
// same pattern is used by internal/snapshot/capability.go — we
// keep the convention consistent across packages.
var runCommand = func(name string, args ...string) error {
	// Use exec.Command directly (not its package-level alias)
	// here — the indirection via exec.Command ensures we stay
	// on the standard library.
	c := newCmd(name, args...)
	return c.Run()
}

// runCommandOutput is the injection seam for commands whose answer is on stdout (snapper prints
// the newly created snapshot number). It mirrors the seam of the same name in internal/snapshot/capability.go
// so the convention does not fork.
var runCommandOutput = func(name string, args ...string) ([]byte, error) {
	c := newCmd(name, args...)
	return c.Output()
}

// Backend is the on-host snapshot / restore primitive the tx
// state machine consumes.
//
// Path semantics vary by backend; callers must know the difference:
//
//   - BtrfsBackend / RsyncBackend treat <sourcePath> / <snapshotPath> /
//     <targetPath> as **filesystem paths**.
//   - lvmSnapBackend addresses **logical volumes**: <sourcePath> / <targetPath> are
//     LV device paths (e.g. /dev/vg0/root), and <snapshotPath> is only the name source
//     of the snapshot LV, not a path.
//   - snapperBackend addresses **config + snapshot number**: <snapshotPath> is the
//     sidecar file carrying the snapshot number, and <sourcePath> only goes into the description text.
//
// In short, sourcePath and targetPath for the copy backend are **file paths** (the modified file
// itself and the restore target), and btrfs / rsync also take paths; lvm / snapper do not. Before wiring
// lvm / snapper into the production path, the snapshot-source selection must be resolved (see
// SelectBackend's callers).
type Backend interface {
	// CreateSnapshot captures <sourcePath> into <snapshotPath>.
	// The semantics depend on the backend:
	//   - btrfs: <snapshotPath> becomes a copy-on-write subvolume
	//     of <sourcePath>. The snapshot is durable; the rollback
	//     machinery survives a process crash.
	//   - rsync: <snapshotPath> becomes a file-copy of
	//     <sourcePath>. NOT atomic (a concurrent write to
	//     <sourcePath> between the rsync invocations could be
	//     partially captured); the WARN text in internal/tx
	//     surfaces this trade-off.
	CreateSnapshot(sourcePath, snapshotPath string) error

	// Restore replaces the contents of <targetPath> with
	// <snapshotPath>. The semantics depend on the backend:
	//   - btrfs: <targetPath> is deleted (if it is a subvolume)
	//     and re-snapshotted from <snapshotPath>. There is a
	//     brief window where <targetPath> is absent.
	//   - rsync: <targetPath>'s contents are overwritten with
	//     <snapshotPath>'s contents via `rsync -a --delete`,
	//     which removes files at <targetPath> not present in
	//     <snapshotPath>.
	Restore(snapshotPath, targetPath string) error
}

// PathSetBackend can capture copies of a set of paths in one call. It is an optional capability beyond Backend:
// single-path backends (CopyBackend) do not implement it, so tx can pick a branch by type assertion instead of
// forcing an unused method into the existing interface.
type PathSetBackend interface {
	Backend
	CreateSnapshotSet(paths []string, snapshotPath string) error
	RestoreSet(snapshotPath string, paths []string) error
}

var _ PathSetBackend = (*TreeBackend)(nil)

// SelectBackend maps a rollback-point shape + host capability to a concrete rollback backend.
//
// Division of labor between the two inputs:
//
//   - Point decides whether the change has a restore mechanism. PointFile / PointTree always use a built-in
//     backend regardless of host capability — feeding a file path to lvcreate would be rejected by lvm.go's
//     /dev/ guard, breaking every file intent on LVM hosts.
//   - capability only has a say for PointVolume: it answers which host mechanism to use for restore.
//
// PointNone is always rejected; unknown capabilities for PointVolume are also rejected rather than guessed, because
// a wrong guess would use the wrong backend on the host. rsync copies files only and cannot cover volume-level state, so it is rejected too.
//
// The tree backend needs a data directory to locate snapshot sets; there is no dataDir to pass here, so production must
// use SelectBackendFor. For PointTree this function still returns a TreeBackend with an empty dataDir,
// which fails closed when actually creating a snapshot instead of silently writing to a relative path.
func SelectBackend(point Point, capability agentv1.SnapshotCapability) (Backend, error) {
	return SelectBackendFor(point, capability, "")
}

// SelectBackendFor is SelectBackend with a data directory: production uses this so
// the tree backend knows where GC should scan.
func SelectBackendFor(point Point, capability agentv1.SnapshotCapability, dataDir string) (Backend, error) {
	switch point {
	case PointFile:
		return &CopyBackend{}, nil
	case PointTree:
		return NewTreeBackend(dataDir), nil
	case PointVolume:
		switch capability {
		case agentv1.SnapshotCapability_SNAPSHOT_CAPABILITY_LVM_SNAP:
			return &lvmSnapBackend{}, nil
		case agentv1.SnapshotCapability_SNAPSHOT_CAPABILITY_SNAPSHOT_SNAPPER:
			return &snapperBackend{}, nil
		case agentv1.SnapshotCapability_SNAPSHOT_CAPABILITY_BTRFS_SUBVOLUME:
			return &BtrfsBackend{}, nil
		default:
			return nil, fmt.Errorf("rollback: volume rollback point needs a volume-capable host snapshot mechanism, got %v; refuse", capability)
		}
	case PointNone:
		return nil, fmt.Errorf("rollback: this kind has no rollback point; refuse")
	default:
		return nil, fmt.Errorf("rollback: unknown rollback point %v; refuse", point)
	}
}
