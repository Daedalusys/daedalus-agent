package rollback

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Retention GC of the tree snapshot backend: drop snapshot sets past the
// count and byte limits, then remove objects no surviving manifest needs.
//
// Invariant: the object sweep runs last, after the sets that no longer need
// their objects are gone, so an object a kept manifest still references is
// never removed.

// GC 按保留策略清理快照集合:
//
//  1. 先按 created_at 删到只剩 maxSets 个;
//  2. 再按总字节上限删最旧的;
//  3. 最后清掉保留集合里没被 manifest 引用的孤儿 object。
//
// 第 3 步放在最后:前两步删掉的集合已经带走了它们的对象,剩下的集合里
// 仍被引用的 sha256 一个都不能动,否则那份快照就还原不了。
func (t *TreeBackend) GC(maxSets int, maxBytes int64) error {
	if t.dataDir == "" {
		return errors.New("rollback: tree backend has no data dir; cannot run GC")
	}
	if maxSets <= 0 {
		return fmt.Errorf("rollback: GC maxSets must be positive, got %d", maxSets)
	}
	root := filepath.Join(t.dataDir, "snapshots")
	dirEntries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("rollback: scan snapshot root %q: %w", root, err)
	}

	var sets []treeSnapshotSet
	for _, de := range dirEntries {
		// 只认有 manifest 的目录:旧单文件快照(.snap)不归这里管。
		if !de.IsDir() {
			continue
		}
		dir := filepath.Join(root, de.Name())
		m, err := loadManifest(dir)
		if err != nil {
			log.Printf("agent: rollback GC skipping %q: %v", dir, err)
			continue
		}
		created, err := time.Parse(time.RFC3339Nano, m.CreatedAt)
		if err != nil {
			// 时间解析不了就按最旧处理:宁可多删,也别让一个坏 manifest
			// 永久占住保留名额。
			created = time.Time{}
		}
		sets = append(sets, treeSnapshotSet{dir: dir, created: created, size: dirSize(dir)})
	}
	sort.Slice(sets, func(i, j int) bool {
		if sets[i].created.Equal(sets[j].created) {
			return sets[i].dir < sets[j].dir
		}
		return sets[i].created.Before(sets[j].created)
	})

	var total int64
	for _, s := range sets {
		total += s.size
	}
	remaining := sets
	for len(remaining) > maxSets {
		if err := removeSet(remaining[0]); err != nil {
			return err
		}
		total -= remaining[0].size
		remaining = remaining[1:]
	}
	// 字节上限是软上限:至少留最新那份。它可能就是正在执行的这条 intent
	// 的还原点,删掉等于让它没有退路。
	for total > maxBytes && len(remaining) > 1 {
		if err := removeSet(remaining[0]); err != nil {
			return err
		}
		total -= remaining[0].size
		remaining = remaining[1:]
	}

	for _, s := range remaining {
		if err := sweepObjects(s.dir); err != nil {
			return err
		}
	}
	return nil
}

// treeSnapshotSet 是 GC 的候选单位。
type treeSnapshotSet struct {
	dir     string
	created time.Time
	size    int64
}

func removeSet(s treeSnapshotSet) error {
	if err := os.RemoveAll(s.dir); err != nil {
		return fmt.Errorf("rollback: GC remove %q: %w", s.dir, err)
	}
	return nil
}

// sweepObjects 删掉集合里没被 manifest 引用的 object。
func sweepObjects(snapshotDir string) error {
	m, err := loadManifest(snapshotDir)
	if err != nil {
		return err
	}
	referenced := make(map[string]struct{}, len(m.Entries))
	for _, e := range m.Entries {
		if e.SHA256 != "" {
			referenced[e.SHA256] = struct{}{}
		}
	}
	objects := filepath.Join(snapshotDir, "objects")
	dirEntries, err := os.ReadDir(objects)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("rollback: GC scan objects %q: %w", objects, err)
	}
	for _, de := range dirEntries {
		if de.IsDir() {
			continue
		}
		if _, ok := referenced[de.Name()]; ok {
			continue
		}
		if err := os.Remove(filepath.Join(objects, de.Name())); err != nil {
			return fmt.Errorf("rollback: GC remove orphan object %q: %w", de.Name(), err)
		}
	}
	return nil
}

// dirSize 统计一个快照集合占用的字节数(含 manifest,口径简单可预期)。
func dirSize(dir string) int64 {
	var total int64
	filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if fi, err := d.Info(); err == nil {
			total += fi.Size()
		}
		return nil
	})
	return total
}
