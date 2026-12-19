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

// RestoreSet 把一组路径还原成快照时的状态。先做完整校验(manifest 覆盖、
// post 冲突、基线不可还原),全部通过后才开始写 —— 不允许"还原了一半
// 才发现后一条还原不了"。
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

// Restore 是 Backend 接口的单路径转发。单路径快照的 source 与 target 可能
// 不同名(接口允许),因此不按路径查 manifest,而是还原唯一那条 entry。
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

// restorePlan 是"把哪条记录写到哪个路径"。集合还原时两者相同;单路径转发
// 允许不同。
type restorePlan struct {
	entry  treeManifestEntry
	target string
}

// executeRestore 先软链后文件:还原顺序与写入顺序相反。软链先回来,后续
// 文件写入经过它时才是快照当时的目录视角。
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

// restoreSymlink 用临时链接 + rename 原子替换:先删后建中间会有一段
// "链接不存在"的窗口,别的进程正好读它就是另一个状态。
func restoreSymlink(entry treeManifestEntry, target string) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".symlink-*")
	if err != nil {
		return fmt.Errorf("rollback: create temp symlink in %q: %w", dir, err)
	}
	tmpName := tmp.Name()
	tmp.Close()
	// CreateTemp 建的是普通文件,rename 之前必须让位给链接。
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

// restoreFile 写临时文件 + rename 原子替换,再补 mode/属主/xattr/ACL/mtime。
//
// 顺序不能换:chown 会清掉 setuid/setgid,先 chown 再 chmod 才能把原 mode
// 原样还回去;xattr/ACL 在 rename 之前设好,新文件一露面就是完整状态。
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

// restoreAbsent 把"快照时不存在"落回去:apply 新建的文件要删掉。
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
