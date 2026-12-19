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

// GC prunes snapshot sets according to retention policy:
//
//  1. First delete by created_at until only maxSets remain;
//  2. Then delete the oldest by total byte limit;
//  3. Finally remove orphan objects in retained sets not referenced by any manifest.
//
// Step 3 comes last: sets deleted in the first two steps already took their objects with them; every sha256 still
// referenced by a remaining set must stay untouched, or that snapshot could not be restored.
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
		// Only directories with a manifest count: old single-file snapshots (.snap) are not handled here.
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
			// If the timestamp cannot be parsed, treat it as oldest: delete more rather than let a broken manifest
			// occupy a retention slot forever.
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
	// The byte limit is soft: keep at least the newest set. It may be the restore point of the intent currently executing,
	// and deleting it would leave the intent with no way back.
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

// treeSnapshotSet is the GC candidate unit.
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

// sweepObjects removes objects in the set not referenced by any manifest.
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

// dirSize counts bytes used by a snapshot set (including the manifest; simple and predictable accounting).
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
