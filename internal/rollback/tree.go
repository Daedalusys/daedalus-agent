package rollback

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// On-disk format version of the snapshot manifest. It distinguishes whether old snapshots are readable when fields are added or removed.
const treeManifestVersion = 1

// Entry types. absent is also a restorable state: "no file existed here at snapshot time".
const (
	treeTypeFile    = "file"
	treeTypeSymlink = "symlink"
	treeTypeAbsent  = "absent"
)

// Prefixes for post-state hashes. They distinguish a file-content hash from a symlink-target hash; otherwise a symlink
// pointing to a string equal to some file's content would be misjudged as the same state.
const (
	postFilePrefix    = "file:"
	postSymlinkPrefix = "symlink:"
	postAbsent        = "absent"
)

// defaultBaselineRoots are path prefixes that have an image baseline. Their content comes from the immutable
// image; storing a second full copy on the agent side is both wasteful and less trustworthy, so snapshots keep only a reference.
var defaultBaselineRoots = []string{"/usr"}

// Default retention policy: snapshots of the latest 20 intents, total no more than 512 MiB.
// Order matters: delete by count first, then by bytes, otherwise a large snapshot would squeeze out retention slots.
const (
	defaultKeepSnapshotSets = 20
	defaultSnapshotMaxBytes = 512 << 20
)

// TreeBackend is the directory-level snapshot backend: content-addressed objects, a manifest recording the
// type and metadata of each named path, and restore writes them back entry by entry.
//
// Division of labor with CopyBackend: single-file intents still use copy; only when one intent names a
// set of subpaths does it use this backend, because only set semantics can tell whether "this batch all restored successfully".
type TreeBackend struct {
	dataDir string

	// baselineRoots is replaceable in tests; production prefixes are in defaultBaselineRoots.
	baselineRoots []string

	// keepSets / maxBytes configure automatic GC after creating a snapshot. They are fields rather than
	// hardcoded constants so tests can construct a "keep 1" scenario.
	keepSets int
	maxBytes int64
}

var _ Backend = (*TreeBackend)(nil)

// NewTreeBackend constructs the directory-level snapshot backend. dataDir is the agent's data directory, which GC uses
// to find snapshot sets; the snapshot directory itself is named per intent by the caller and passed in.
func NewTreeBackend(dataDir string) *TreeBackend {
	return &TreeBackend{
		dataDir:       dataDir,
		baselineRoots: append([]string(nil), defaultBaselineRoots...),
		keepSets:      defaultKeepSnapshotSets,
		maxBytes:      defaultSnapshotMaxBytes,
	}
}

// baselineRef records that "this path's content is provided by the image baseline". An empty commit means
// the host has no identifiable deployment number: the reference still holds (we do not store full content), but local restore cannot retrieve it.
type baselineRef struct {
	Commit string `json:"commit"`
	Path   string `json:"path"`
}

// treeManifestEntry is the snapshot record for one named path. Paths are absolute: a snapshot must
// be restorable by path without knowing the target, avoiding one layer of "relative to what" reasoning.
type treeManifestEntry struct {
	Path          string            `json:"path"`
	Type          string            `json:"type"`
	Mode          string            `json:"mode,omitempty"`
	UID           int               `json:"uid"`
	GID           int               `json:"gid"`
	SHA256        string            `json:"sha256,omitempty"`
	Size          int64             `json:"size"`
	Baseline      *baselineRef      `json:"baseline"`
	SymlinkTarget string            `json:"symlink_target,omitempty"`
	MTime         string            `json:"mtime,omitempty"`
	Xattrs        map[string]string `json:"xattrs,omitempty"`
	ACL           string            `json:"acl,omitempty"`
	// Uncaptured records metadata that could not be captured (missing xattr/ACL tools). Restore warns
	// from it instead of pretending it was restored.
	Uncaptured []string `json:"uncaptured,omitempty"`
}

// treeManifest is the shape of <snapshotDir>/manifest.json. post holds the new state hash of each
// path after a successful apply, used for conflict detection before restore.
type treeManifest struct {
	Version   int                 `json:"version"`
	IntentID  string              `json:"intent_id"`
	CreatedAt string              `json:"created_at"`
	Target    string              `json:"target"`
	Entries   []treeManifestEntry `json:"entries"`
	Post      map[string]string   `json:"post"`
}

// CreateSnapshotSet stores the current state of paths as a snapshot set before writing any files.
//
// Capture every entry first and write the manifest only if all succeed: a partial snapshot is more dangerous than none — restore
// would think the uncaptured entries "did not exist originally".
func (t *TreeBackend) CreateSnapshotSet(paths []string, snapshotDir string) error {
	if t.dataDir == "" {
		return errors.New("rollback: tree backend has no data dir; refusing to write snapshots")
	}
	if len(paths) == 0 {
		return errors.New("rollback: tree snapshot set needs at least one path")
	}
	if err := os.MkdirAll(snapshotDir, 0o700); err != nil {
		return fmt.Errorf("rollback: create snapshot dir %q: %w", snapshotDir, err)
	}
	objectDir := filepath.Join(snapshotDir, "objects")
	if err := os.MkdirAll(objectDir, 0o700); err != nil {
		return fmt.Errorf("rollback: create object dir %q: %w", objectDir, err)
	}

	m := treeManifest{
		Version:   treeManifestVersion,
		IntentID:  filepath.Base(snapshotDir),
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Target:    commonAncestor(paths),
		Entries:   make([]treeManifestEntry, 0, len(paths)),
		Post:      map[string]string{},
	}
	for _, path := range paths {
		entry, err := t.captureEntry(path, objectDir)
		if err != nil {
			return err
		}
		m.Entries = append(m.Entries, entry)
	}
	if err := saveManifest(snapshotDir, m); err != nil {
		return err
	}
	// Run GC after the new snapshot is in place. Log failures only: this intent's snapshot is already usable,
	// and failing to clean old snapshots must not fail the intent.
	if err := t.GC(t.keepSets, t.maxBytes); err != nil {
		log.Printf("agent: rollback GC after snapshot %q failed: %v", snapshotDir, err)
	}
	return nil
}

// captureEntry captures the pre-write state of one path. Symlinks store only the target string (no follow); regular
// files under baseline roots store only a reference, otherwise a content object.
func (t *TreeBackend) captureEntry(path, objectDir string) (treeManifestEntry, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return treeManifestEntry{Path: path, Type: treeTypeAbsent}, nil
	}
	if err != nil {
		return treeManifestEntry{}, fmt.Errorf("rollback: inspect snapshot source %q: %w", path, err)
	}

	uid, gid, ok := ownerOf(fi)
	if !ok {
		return treeManifestEntry{}, fmt.Errorf("rollback: cannot determine owner of %q; refusing to drop it silently", path)
	}

	if fi.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(path)
		if err != nil {
			return treeManifestEntry{}, fmt.Errorf("rollback: read symlink %q: %w", path, err)
		}
		return treeManifestEntry{
			Path:          path,
			Type:          treeTypeSymlink,
			UID:           uid,
			GID:           gid,
			SymlinkTarget: target,
		}, nil
	}

	if !fi.Mode().IsRegular() {
		return treeManifestEntry{}, fmt.Errorf("rollback: snapshot source %q is not a regular file or symlink; refusing", path)
	}

	entry := treeManifestEntry{
		Path:  path,
		Type:  treeTypeFile,
		Mode:  fmt.Sprintf("%04o", fi.Mode().Perm()),
		UID:   uid,
		GID:   gid,
		MTime: fi.ModTime().UTC().Format(time.RFC3339Nano),
	}
	if t.hasBaseline(path) {
		entry.Baseline = &baselineRef{Path: path}
		return entry, nil
	}

	sum, size, err := storeObject(path, objectDir)
	if err != nil {
		return treeManifestEntry{}, fmt.Errorf("rollback: store object for %q: %w", path, err)
	}
	entry.SHA256 = sum
	entry.Size = size
	entry.Xattrs, entry.ACL, entry.Uncaptured = captureExtras(path)
	return entry, nil
}

func (t *TreeBackend) hasBaseline(path string) bool {
	clean := filepath.Clean(path)
	for _, root := range t.baselineRoots {
		root = filepath.Clean(root)
		if clean == root || strings.HasPrefix(clean, root+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}

// storeObject stores one content by sha256, deduplicating identical content. Write a temp file then rename:
// a partial object would make a later restore read a file whose content does not match its hash.
func storeObject(path, objectDir string) (string, int64, error) {
	in, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer in.Close()

	tmp, err := os.CreateTemp(objectDir, ".object-*")
	if err != nil {
		return "", 0, err
	}
	tmpName := tmp.Name()
	hasher := sha256.New()
	size, err := io.Copy(io.MultiWriter(tmp, hasher), in)
	if err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return "", 0, err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return "", 0, err
	}
	sum := hex.EncodeToString(hasher.Sum(nil))
	final := filepath.Join(objectDir, sum)
	if _, err := os.Stat(final); err == nil {
		// Identical content object already exists: the temp file was just an extra read; discard it.
		os.Remove(tmpName)
		return sum, size, nil
	}
	if err := os.Rename(tmpName, final); err != nil {
		os.Remove(tmpName)
		return "", 0, err
	}
	return sum, size, nil
}

// RecordPostState writes the post-apply state hash of each path into manifest.post.
//
// This is the sole basis for conflict detection: if current state differs from post at restore time, something else
// touched the path after apply, and automatic restore would wipe out that newer change.
func (t *TreeBackend) RecordPostState(snapshotDir string, paths []string) error {
	m, err := loadManifest(snapshotDir)
	if err != nil {
		return err
	}
	known := make(map[string]struct{}, len(m.Entries))
	for _, e := range m.Entries {
		known[e.Path] = struct{}{}
	}
	if m.Post == nil {
		m.Post = map[string]string{}
	}
	for _, path := range paths {
		if _, ok := known[path]; !ok {
			return fmt.Errorf("rollback: post state for %q has no matching manifest entry", path)
		}
		hash, err := stateHash(path)
		if err != nil {
			return fmt.Errorf("rollback: record post state of %q: %w", path, err)
		}
		m.Post[path] = hash
	}
	return saveManifest(snapshotDir, m)
}

// CreateSnapshot is the single-path forwarding method for the Backend interface: the manifest keeps one entry.
func (t *TreeBackend) CreateSnapshot(sourcePath, snapshotPath string) error {
	return t.CreateSnapshotSet([]string{sourcePath}, snapshotPath)
}

// stateHash compresses a path's current state into a comparable string. Conflict detection only cares whether
// "it matches post-apply", not the exact content.
func stateHash(path string) (string, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return postAbsent, nil
	}
	if err != nil {
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(path)
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256([]byte(target))
		return postSymlinkPrefix + hex.EncodeToString(sum[:]), nil
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%q is not a regular file or symlink", path)
	}
	in, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer in.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, in); err != nil {
		return "", err
	}
	return postFilePrefix + hex.EncodeToString(hasher.Sum(nil)), nil
}

// commonAncestor gives manifest.target a readable "root of this batch of paths". It is only for human
// review; restore always uses each entry's absolute path.
func commonAncestor(paths []string) string {
	if len(paths) == 0 {
		return ""
	}
	split := func(p string) []string {
		return strings.Split(filepath.Dir(filepath.Clean(p)), string(os.PathSeparator))
	}
	common := split(paths[0])
	for _, path := range paths[1:] {
		parts := split(path)
		n := 0
		for n < len(common) && n < len(parts) && common[n] == parts[n] {
			n++
		}
		common = common[:n]
	}
	joined := strings.Join(common, string(os.PathSeparator))
	if joined == "" {
		return string(os.PathSeparator)
	}
	return joined
}

func loadManifest(snapshotDir string) (treeManifest, error) {
	raw, err := os.ReadFile(filepath.Join(snapshotDir, "manifest.json"))
	if err != nil {
		return treeManifest{}, fmt.Errorf("rollback: read manifest in %q: %w", snapshotDir, err)
	}
	var m treeManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return treeManifest{}, fmt.Errorf("rollback: parse manifest in %q: %w", snapshotDir, err)
	}
	if m.Version != treeManifestVersion {
		return treeManifest{}, fmt.Errorf("rollback: manifest in %q has version %d, want %d", snapshotDir, m.Version, treeManifestVersion)
	}
	return m, nil
}

// saveManifest writes atomically: the manifest is the snapshot's only index, and a corrupted write would make the whole snapshot
// unreadable.
func saveManifest(snapshotDir string, m treeManifest) error {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("rollback: marshal manifest: %w", err)
	}
	tmp, err := os.CreateTemp(snapshotDir, ".manifest-*")
	if err != nil {
		return fmt.Errorf("rollback: create temp manifest: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("rollback: write temp manifest: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("rollback: close temp manifest: %w", err)
	}
	if err := os.Rename(tmpName, filepath.Join(snapshotDir, "manifest.json")); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("rollback: install manifest in %q: %w", snapshotDir, err)
	}
	return nil
}

func parseMode(s string) (os.FileMode, error) {
	if s == "" {
		return 0o644, nil
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil {
		return 0, err
	}
	return os.FileMode(v), nil
}

// captureExtras captures xattr and ACL. Missing tools or failed execution are recorded as "uncaptured", and the
// caller warns at restore time — failure to capture does not mean absence, much less restoration.
func captureExtras(path string) (map[string]string, string, []string) {
	var uncaptured []string
	xattrs, ok := captureXattrs(path)
	if !ok {
		uncaptured = append(uncaptured, "xattrs")
	}
	acl, ok := captureACL(path)
	if !ok {
		uncaptured = append(uncaptured, "acl")
	}
	return xattrs, acl, uncaptured
}

// captureXattrs uses -e base64 so binary values round-trip verbatim (setfattr recognizes the 0s prefix).
func captureXattrs(path string) (map[string]string, bool) {
	if _, err := exec.LookPath("getfattr"); err != nil {
		return nil, false
	}
	out, err := runCommandOutput("getfattr", "-d", "-m", "-", "-e", "base64", "--absolute-names", path)
	if err != nil {
		return nil, false
	}
	xattrs := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		xattrs[name] = value
	}
	if len(xattrs) == 0 {
		return nil, true
	}
	return xattrs, true
}

func captureACL(path string) (string, bool) {
	if _, err := exec.LookPath("getfacl"); err != nil {
		return "", false
	}
	out, err := runCommandOutput("getfacl", "-p", "-c", path)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(out)), true
}

func applyExtras(path string, entry treeManifestEntry) error {
	if len(entry.Uncaptured) > 0 {
		log.Printf("agent: rollback restore %q without %s: not captured at snapshot time",
			entry.Path, strings.Join(entry.Uncaptured, "/"))
	}
	for name, value := range entry.Xattrs {
		if err := runCommand("setfattr", "-n", name, "-v", value, path); err != nil {
			return fmt.Errorf("rollback: restore xattr %s on %q: %w", name, entry.Path, err)
		}
	}
	if entry.ACL == "" {
		return nil
	}
	aclFile, err := os.CreateTemp("", "daedalus-acl-*")
	if err != nil {
		return fmt.Errorf("rollback: stash ACL for %q: %w", entry.Path, err)
	}
	name := aclFile.Name()
	defer os.Remove(name)
	if _, err := aclFile.WriteString(entry.ACL); err != nil {
		aclFile.Close()
		return fmt.Errorf("rollback: write ACL temp for %q: %w", entry.Path, err)
	}
	if err := aclFile.Close(); err != nil {
		return fmt.Errorf("rollback: close ACL temp for %q: %w", entry.Path, err)
	}
	if err := runCommand("setfacl", "--set-file="+name, path); err != nil {
		return fmt.Errorf("rollback: restore ACL on %q: %w", entry.Path, err)
	}
	return nil
}
