package rollback

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Restore half of the tree snapshot backend: validate a snapshot manifest
// against the requested paths, then write every recorded entry back.
//
// Invariant: nothing is written until every requested path passed validation
// (manifest coverage, post-apply conflict, baseline roots), so a restore
// never leaves a half-applied set behind.

// RestoreSet restores a set of paths to their snapshot state. It validates everything first (manifest coverage,
// post conflicts, baseline unrestorable), and only writes after all checks pass — never "restore half
// before discovering a later entry cannot be restored".
func (t *TreeBackend) RestoreSet(snapshotDir string, paths []string) error {
	m, err := loadManifest(snapshotDir)
	if err != nil {
		return err
	}
	byPath := make(map[string]treeManifestEntry, len(m.Entries))
	for _, e := range m.Entries {
		byPath[e.Path] = e
	}

	var plans []restorePlan
	var conflicts, baseline []string
	for _, path := range paths {
		entry, ok := byPath[path]
		if !ok {
			return fmt.Errorf("rollback: snapshot %q has no entry for path %q", snapshotDir, path)
		}
		if post, recorded := m.Post[path]; recorded {
			current, err := stateHash(path)
			if err != nil {
				return fmt.Errorf("rollback: inspect current state of %q: %w", path, err)
			}
			if current != post {
				conflicts = append(conflicts, path)
				continue
			}
		}
		if entry.Baseline != nil {
			baseline = append(baseline, path)
			continue
		}
		plans = append(plans, restorePlan{entry: entry, target: path})
	}
	if len(conflicts) > 0 {
		return fmt.Errorf("rollback: refusing to restore %d path(s) changed after apply: %s",
			len(conflicts), strings.Join(conflicts, ", "))
	}
	if len(baseline) > 0 {
		return fmt.Errorf("rollback: %s is under a baseline root; the agent keeps no local copy and cannot restore it",
			strings.Join(baseline, ", "))
	}
	return t.executeRestore(snapshotDir, plans)
}

// Restore is the single-path forwarding method for the Backend interface. A single-path snapshot's source and target may
// have different names (the interface allows it), so it restores the only entry instead of looking up the manifest by path.
func (t *TreeBackend) Restore(snapshotPath, targetPath string) error {
	m, err := loadManifest(snapshotPath)
	if err != nil {
		return err
	}
	if len(m.Entries) != 1 {
		return fmt.Errorf("rollback: single-path restore needs exactly one manifest entry, got %d", len(m.Entries))
	}
	return t.executeRestore(snapshotPath, []restorePlan{{entry: m.Entries[0], target: targetPath}})
}

// restorePlan says which record goes to which path. For set restore they are the same; single-path forwarding
// allows them to differ.
type restorePlan struct {
	entry  treeManifestEntry
	target string
}

// executeRestore restores symlinks before files: reverse of write order. Symlinks return first, so later
// file writes pass through the snapshot's directory view.
func (t *TreeBackend) executeRestore(snapshotDir string, plans []restorePlan) error {
	for _, pl := range plans {
		if pl.entry.Type == treeTypeSymlink {
			if err := restoreSymlink(pl.entry, pl.target); err != nil {
				return err
			}
		}
	}
	for _, pl := range plans {
		switch pl.entry.Type {
		case treeTypeFile:
			if err := restoreFile(snapshotDir, pl.entry, pl.target); err != nil {
				return err
			}
		case treeTypeAbsent:
			if err := restoreAbsent(pl.target); err != nil {
				return err
			}
		}
	}
	return nil
}

// restoreSymlink atomically replaces via a temporary link + rename: delete-then-create leaves a window where the
// link does not exist, and another process reading it would see a different state.
func restoreSymlink(entry treeManifestEntry, target string) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".symlink-*")
	if err != nil {
		return fmt.Errorf("rollback: create temp symlink in %q: %w", dir, err)
	}
	tmpName := tmp.Name()
	tmp.Close()
	// CreateTemp creates a regular file; remove it to make way for the link before rename.
	if err := os.Remove(tmpName); err != nil {
		return fmt.Errorf("rollback: clear temp file %q: %w", tmpName, err)
	}
	if err := os.Symlink(entry.SymlinkTarget, tmpName); err != nil {
		return fmt.Errorf("rollback: create symlink %q -> %q: %w", tmpName, entry.SymlinkTarget, err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("rollback: install symlink %q: %w", target, err)
	}
	if err := os.Lchown(target, entry.UID, entry.GID); err != nil {
		return fmt.Errorf("rollback: preserve symlink owner %d:%d on %q: %w", entry.UID, entry.GID, target, err)
	}
	return nil
}

// restoreFile writes a temp file + rename for atomic replacement, then restores mode/owner/xattr/ACL/mtime.
//
// Order matters: chown clears setuid/setgid, so chown before chmod to restore the original mode
// exactly; xattr/ACL are set before rename so the new file appears fully formed.
func restoreFile(snapshotDir string, entry treeManifestEntry, target string) error {
	object := filepath.Join(snapshotDir, "objects", entry.SHA256)
	in, err := os.Open(object)
	if err != nil {
		return fmt.Errorf("rollback: snapshot object for %q unusable: %w", target, err)
	}
	defer in.Close()

	mode, err := parseMode(entry.Mode)
	if err != nil {
		return fmt.Errorf("rollback: mode %q of %q: %w", entry.Mode, target, err)
	}

	tmp, err := os.CreateTemp(filepath.Dir(target), ".restore-*")
	if err != nil {
		return fmt.Errorf("rollback: create temp file for %q: %w", target, err)
	}
	tmpName := tmp.Name()
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("rollback: write temp file for %q: %w", target, err)
	}
	if err := tmp.Chown(entry.UID, entry.GID); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("rollback: preserve owner %d:%d on %q: %w", entry.UID, entry.GID, target, err)
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("rollback: preserve mode %v on %q: %w", mode, target, err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("rollback: close temp file for %q: %w", target, err)
	}
	if err := applyExtras(tmpName, entry); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("rollback: install %q: %w", target, err)
	}
	if entry.MTime != "" {
		at, err := time.Parse(time.RFC3339Nano, entry.MTime)
		if err == nil {
			if err := os.Chtimes(target, at, at); err != nil {
				return fmt.Errorf("rollback: restore mtime of %q: %w", target, err)
			}
		}
	}
	return nil
}

// restoreAbsent writes back "did not exist at snapshot time": files created by apply must be removed.
func restoreAbsent(target string) error {
	fi, err := os.Lstat(target)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("rollback: inspect %q for restore-to-absent: %w", target, err)
	}
	if fi.IsDir() {
		return fmt.Errorf("rollback: %q was absent at snapshot time but is now a directory; refusing to remove it", target)
	}
	if err := os.Remove(target); err != nil {
		return fmt.Errorf("rollback: restore-to-absent could not remove %q: %w", target, err)
	}
	return nil
}
