// Package filespec is the single source of truth for the `file` intent
// spec_json: parsing, path validation, and "which paths to copy before
// writing".
//
// exec follows it to perform writes, and rpc follows it to choose snapshot
// sources; duplicating validation in both places would drift, so shape and
// rules live only here.
package filespec

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Op is an entry's action. It only does "write content" and "repoint symlink" for now.
type Op string

const (
	// OpWrite writes the resolved real file; it does not write through a symlink.
	OpWrite Op = "write"
	// OpRepoint changes the symlink itself; the target is the string the link points to.
	OpRepoint Op = "repoint"
)

// Entry is one subpath change in a directory spec.
type Entry struct {
	Path          string
	Op            Op
	Content       string
	SymlinkTarget string
}

// Spec is the parsed file spec. The two forms are mutually exclusive:
//
//   - legacy form: Content is set and legacy is true; treated as a single file;
//   - directory form: Entries lists named subpaths and target is the directory root.
//
// legacy uses an unexported field rather than "Entries is empty": an explicit
// empty entries is an error and must not be conflated with the legacy form, or
// an intent would silently do nothing.
type Spec struct {
	Content string
	Entries []Entry

	legacy bool
}

// entryJSON maps one-to-one to the wire shape. Content / SymlinkTarget are
// pointers to distinguish "absent" from "empty string": writing an empty file
// is valid, omitting content is not.
type entryJSON struct {
	Path          string  `json:"path"`
	Op            Op      `json:"op"`
	Content       *string `json:"content"`
	SymlinkTarget *string `json:"symlink_target"`
}

// specJSON is the top-level wire shape. Branches are chosen by "which field is
// present", not by whether values are empty.
type specJSON struct {
	Content *string      `json:"content"`
	Entries *[]entryJSON `json:"entries"`
}

// Parse parses spec_json. It is compatible with the old {"content"} shape;
// when the entries field is present it takes precedence (old callers never
// send it).
func Parse(raw string) (Spec, error) {
	var wire specJSON
	dec := json.NewDecoder(strings.NewReader(raw))
	// If misspelled keys were silently ignored, a "write file" could write an empty file while the control plane thinks it succeeded.
	dec.DisallowUnknownFields()
	if err := dec.Decode(&wire); err != nil {
		return Spec{}, fmt.Errorf("filespec: invalid spec_json: %w", err)
	}

	if wire.Entries != nil {
		if len(*wire.Entries) == 0 {
			return Spec{}, errors.New("filespec: entries is empty; nothing to apply")
		}
		entries := make([]Entry, 0, len(*wire.Entries))
		for i, raw := range *wire.Entries {
			entry, err := raw.toEntry()
			if err != nil {
				return Spec{}, fmt.Errorf("filespec: entries[%d]: %w", i, err)
			}
			entries = append(entries, entry)
		}
		return Spec{Entries: entries}, nil
	}

	if wire.Content != nil {
		return Spec{Content: *wire.Content, legacy: true}, nil
	}
	return Spec{}, errors.New("filespec: spec_json has neither content nor entries")
}

// toEntry validates the wire shape into an internal Entry. Each op's payload
// requirement is pinned here: a missing payload is a spec error, never patched
// with a default on the caller's behalf.
func (e entryJSON) toEntry() (Entry, error) {
	if e.Path == "" {
		return Entry{}, errors.New("path is required")
	}
	switch e.Op {
	case OpWrite:
		if e.Content == nil {
			return Entry{}, errors.New("write requires content")
		}
		if e.SymlinkTarget != nil {
			return Entry{}, errors.New("write must not carry symlink_target")
		}
		return Entry{Path: e.Path, Op: OpWrite, Content: *e.Content}, nil
	case OpRepoint:
		if e.SymlinkTarget == nil || *e.SymlinkTarget == "" {
			return Entry{}, errors.New("repoint requires a non-empty symlink_target")
		}
		if e.Content != nil {
			return Entry{}, errors.New("repoint must not carry content")
		}
		return Entry{Path: e.Path, Op: OpRepoint, SymlinkTarget: *e.SymlinkTarget}, nil
	default:
		return Entry{}, fmt.Errorf("unknown op %q", e.Op)
	}
}

// IsLegacy reports whether this is the old single-file spec (only content).
func (s Spec) IsLegacy() bool { return s.legacy }

// Validate performs real path validation against target without writing
// anything. A legacy spec is a single file, so the target type and parent dir
// are judged by the single-file write path; do not assume a directory here.
//
// Validate the whole batch first: any invalid entry rejects the whole intent,
// leaving no partial snapshot.
func (s Spec) Validate(target string) error {
	if s.IsLegacy() {
		return nil
	}
	if len(s.Entries) == 0 {
		return errors.New("filespec: spec has no entries")
	}
	if !filepath.IsAbs(target) {
		return fmt.Errorf("target %q must be an absolute path", target)
	}
	fi, err := os.Stat(target)
	if err != nil {
		return fmt.Errorf("target %q is not usable: %w", target, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("target %q is not a directory; directory spec needs a directory root", target)
	}
	targetClean := filepath.Clean(target)
	// The parent's real path is the boundary baseline: target itself may be a
	// symlink, and prefix-comparing unparsed strings would wrongly flag valid
	// paths inside target as escapes.
	targetReal, err := filepath.EvalSymlinks(targetClean)
	if err != nil {
		return fmt.Errorf("resolve target %q: %w", target, err)
	}

	seen := make(map[string]Op, len(s.Entries))
	checked := make([]checkedEntry, 0, len(s.Entries))
	for i, entry := range s.Entries {
		clean, err := validatePathShape(targetClean, entry.Path)
		if err != nil {
			return err
		}
		if prev, dup := seen[clean]; dup {
			return fmt.Errorf("path %q appears more than once (ops %s and %s); refusing ambiguous spec", entry.Path, prev, entry.Op)
		}
		seen[clean] = entry.Op
		checked = append(checked, checkedEntry{index: i, clean: clean, entry: entry})
	}

	// Ancestor relations must be checked here, before touching the filesystem,
	// using only the relative paths named by entries: if a batch both repoints a
	// directory symlink and writes a file under that directory, whether the file
	// lands in the old directory or the new target depends on entry order --
	// one request, two outcomes. And if A is written as a regular file, writing
	// a subpath under A cannot succeed either. Fail closed; never gamble on order.
	for i := 0; i < len(checked); i++ {
		for j := i + 1; j < len(checked); j++ {
			a, b := checked[i], checked[j]
			if isAncestorDir(a.clean, b.clean) {
				return ancestorError(a, b)
			}
			if isAncestorDir(b.clean, a.clean) {
				return ancestorError(b, a)
			}
		}
	}

	for _, c := range checked {
		full := filepath.Join(targetClean, c.clean)
		if err := validateParent(targetReal, full); err != nil {
			return err
		}
		if err := validateFinal(full, c.entry); err != nil {
			return err
		}
	}
	return nil
}

// checkedEntry remembers an entry's original index in the spec so errors can point at the index the user sees.
type checkedEntry struct {
	index int
	clean string
	entry Entry
}

// isAncestorDir reports whether a is an ancestor directory of b. Pure string
// comparison: the separator must be included, or conf.d would look like an
// ancestor of conf.d.bak.
func isAncestorDir(a, b string) bool {
	return strings.HasPrefix(b, a+string(os.PathSeparator))
}

// ancestorError names the two entries' original paths and indices so users can trace back to their input.
func ancestorError(ancestor, descendant checkedEntry) error {
	return fmt.Errorf("entries[%d] path %q is an ancestor directory of entries[%d] path %q; refusing ambiguous batch",
		ancestor.index, ancestor.entry.Path, descendant.index, descendant.entry.Path)
}

// validatePathShape blocks shape-level escapes: absolute paths, empty paths,
// paths that still clean to . or .., and paths that join outside target.
func validatePathShape(targetClean, path string) (string, error) {
	if path == "" {
		return "", errors.New("filespec: entry path is empty")
	}
	if filepath.IsAbs(path) {
		return "", fmt.Errorf("entry path %q must be relative to target", path)
	}
	clean := filepath.Clean(path)
	if clean == "." || clean == ".." {
		return "", fmt.Errorf("entry path %q does not name a subpath", path)
	}
	full := filepath.Join(targetClean, clean)
	// The prefix must include the separator; otherwise /etc/nginx-evil would count as under /etc/nginx.
	if !strings.HasPrefix(full, targetClean+string(os.PathSeparator)) {
		return "", fmt.Errorf("entry path %q escapes target %q", path, targetClean)
	}
	return clean, nil
}

// validateParent requires the parent directory to exist and, after resolving
// symlinks, to remain inside target's real path.
//
// It never creates parents: creating directories is a separate operation, and
// implicit creation would let a "write file" alter the directory tree. If the
// parent is a symlink pointing outside target, reject the whole batch --
// writing through it would land the file elsewhere and the snapshot would not
// capture the place that should have been written.
func validateParent(targetReal, full string) error {
	parent := filepath.Dir(full)
	pfi, err := os.Stat(parent)
	if err != nil {
		return fmt.Errorf("parent dir of %q is not usable: %w", full, err)
	}
	if !pfi.IsDir() {
		return fmt.Errorf("parent of %q is not a directory", full)
	}
	parentReal, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return fmt.Errorf("resolve parent of %q: %w", full, err)
	}
	if parentReal != targetReal && !strings.HasPrefix(parentReal, targetReal+string(os.PathSeparator)) {
		return fmt.Errorf("parent of %q resolves to %q, outside target %q", full, parentReal, targetReal)
	}
	return nil
}

// validateFinal rejects target types that would write through or mutate the
// wrong object:
//
//   - write's final component must be a regular file; a symlink would write
//     elsewhere through the link, and a directory is not a file.
//   - repoint's final component must be a symlink; replacing a regular file
//     with a link is a different kind of change.
func validateFinal(full string, entry Entry) error {
	fi, err := os.Lstat(full)
	if errors.Is(err, os.ErrNotExist) {
		// Absence is legal: write creates a file and repoint creates a link.
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect %q: %w", full, err)
	}
	switch entry.Op {
	case OpWrite:
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("write target %q is a symlink; refusing to write through it", full)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("write target %q is not a regular file", full)
		}
	case OpRepoint:
		if fi.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("repoint target %q is not a symlink", full)
		}
	}
	return nil
}

// SnapshotPaths returns the absolute paths that need copies before writing. A
// legacy spec's snapshot source is target itself, matching tx's default.
func (s Spec) SnapshotPaths(target string) []string {
	if s.IsLegacy() {
		return []string{target}
	}
	paths := make([]string, 0, len(s.Entries))
	for _, entry := range s.Entries {
		paths = append(paths, filepath.Join(target, entry.Path))
	}
	return paths
}
