package rollback

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// absentSuffix is the sidecar filename proving "the source did not exist at snapshot time". A single .snap cannot
// express that fact: restore would have to leave an empty file, but an empty file and "the file did not exist"
// are two different host states.
const absentSuffix = ".absent"

// CopyBackend is a pure-Go single-file snapshot backend. A snapshot is a copy of the modified file;
// it does not depend on whether the host has btrfs / rsync / lvm — those answer "what mechanism restores it",
// not "does this change have a rollback point".
//
// Regular files only: directories would drag unrelated files in the same directory into the restore scope, and symlinks
// would redirect reads and writes elsewhere. Both are rejected explicitly, with no partial support.
type CopyBackend struct{}

var _ Backend = CopyBackend{}

// CreateSnapshot copies sourcePath to snapshotPath and preserves mode / owner /
// mtime. If the source is absent, write a <snapshotPath>.absent marker and return nil — "the file did not exist"
// is also a restorable state.
func (CopyBackend) CreateSnapshot(sourcePath, snapshotPath string) error {
	fi, err := os.Lstat(sourcePath)
	if errors.Is(err, os.ErrNotExist) {
		return markAbsent(sourcePath, snapshotPath)
	}
	if err != nil {
		return fmt.Errorf("rollback: inspect snapshot source %q: %w", sourcePath, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("rollback: snapshot source %q is not a regular file; refusing", sourcePath)
	}

	if err := os.MkdirAll(filepath.Dir(snapshotPath), 0o700); err != nil {
		return fmt.Errorf("rollback: create snapshot dir for %q: %w", snapshotPath, err)
	}
	if err := copyFile(sourcePath, snapshotPath); err != nil {
		return fmt.Errorf("rollback: snapshot %q -> %q: %w", sourcePath, snapshotPath, err)
	}
	if err := applyMeta(snapshotPath, fi); err != nil {
		return fmt.Errorf("rollback: snapshot metadata for %q: %w", snapshotPath, err)
	}
	// On a redelivered intent the source may exist again, so the previous absent marker must be cleared:
	// two contradictory pieces of evidence would make restore unable to decide which to trust.
	if err := os.Remove(snapshotPath + absentSuffix); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("rollback: clear stale absent marker %q: %w", snapshotPath+absentSuffix, err)
	}
	return nil
}

// Restore restores the snapshot to targetPath. If an absent marker exists, delete targetPath
// (only if present); otherwise copy the snapshot contents back and restore mode / owner / mtime.
func (CopyBackend) Restore(snapshotPath, targetPath string) error {
	marker := snapshotPath + absentSuffix
	if _, err := os.Lstat(marker); err == nil {
		if rerr := os.Remove(targetPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return fmt.Errorf("rollback: restore-to-absent could not remove %q: %w", targetPath, rerr)
		}
		if rerr := os.Remove(marker); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return fmt.Errorf("rollback: clear absent marker %q: %w", marker, rerr)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("rollback: inspect absent marker %q: %w", marker, err)
	}

	fi, err := os.Lstat(snapshotPath)
	if err != nil {
		return fmt.Errorf("rollback: snapshot %q unusable: %w", snapshotPath, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("rollback: snapshot %q is not a regular file; refusing", snapshotPath)
	}

	// The window between snapshot and restore is long enough to swap the target for a symlink; O_TRUNC would follow
	// the link and write elsewhere, so check type with lstat and leave no chance to traverse.
	if tfi, terr := os.Lstat(targetPath); terr == nil {
		if !tfi.Mode().IsRegular() {
			return fmt.Errorf("rollback: restore target %q is not a regular file; refusing", targetPath)
		}
	} else if !errors.Is(terr, os.ErrNotExist) {
		return fmt.Errorf("rollback: inspect restore target %q: %w", targetPath, terr)
	}

	if err := copyFile(snapshotPath, targetPath); err != nil {
		return fmt.Errorf("rollback: restore %q -> %q: %w", snapshotPath, targetPath, err)
	}
	if err := applyMeta(targetPath, fi); err != nil {
		return fmt.Errorf("rollback: restore metadata for %q: %w", targetPath, err)
	}
	return nil
}

// markAbsent records that "the source did not exist". Also delete any old .snap with the same name: keeping it would
// make a later Restore see two mutually exclusive pieces of evidence.
func markAbsent(sourcePath, snapshotPath string) error {
	if err := os.MkdirAll(filepath.Dir(snapshotPath), 0o700); err != nil {
		return fmt.Errorf("rollback: create snapshot dir for %q: %w", snapshotPath, err)
	}
	if err := os.Remove(snapshotPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("rollback: drop stale snapshot %q: %w", snapshotPath, err)
	}
	// Write the source path into the marker so operators seeing an orphan marker immediately know which file it refers to.
	if err := os.WriteFile(snapshotPath+absentSuffix, []byte(sourcePath+"\n"), 0o600); err != nil {
		return fmt.Errorf("rollback: write absent marker %q: %w", snapshotPath+absentSuffix, err)
	}
	return nil
}

// copyFile copies contents with one open + io.Copy, without shelling out to cp / rsync.
// The destination is created 0600 first, then applyMeta restores the real mode — so there is no intermediate window
// with overly broad permissions.
//
// O_NOFOLLOW: if the destination path is swapped for a symlink after the check, O_TRUNC would follow the link
// elsewhere. Let open itself enforce "not a link", leaving no time-of-check window.
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// applyMeta restores owner / mode / mtime from fi onto dst.
//
// Order matters: chown clears setuid / setgid bits, so chown before chmod to restore
// the original mode exactly. chown failure must propagate — when non-root cannot change owner,
// silently skipping would restore a file with the right content but wrong identity, and nobody would know.
func applyMeta(dst string, fi os.FileInfo) error {
	uid, gid, ok := ownerOf(fi)
	if !ok {
		return fmt.Errorf("cannot determine owner for %q; refusing to drop it silently", dst)
	}
	if err := os.Chown(dst, uid, gid); err != nil {
		return fmt.Errorf("preserve owner %d:%d: %w", uid, gid, err)
	}
	if err := os.Chmod(dst, fi.Mode()); err != nil {
		return fmt.Errorf("preserve mode %v: %w", fi.Mode(), err)
	}
	if err := os.Chtimes(dst, fi.ModTime(), fi.ModTime()); err != nil {
		return fmt.Errorf("preserve mtime: %w", err)
	}
	return nil
}

// ownerOf extracts uid/gid from stat. Failure means "ownership cannot be guaranteed", and callers
// must treat it as an error, not as "no need to preserve".
func ownerOf(fi os.FileInfo) (int, int, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}
