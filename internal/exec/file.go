package exec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"

	"github.com/Daedalusys/daedalus-agent/internal/filespec"
)

// kind string for file.set. The shipped value is the **resource kind** (objectmodel.Kind's
// "file"), not the adapter name inside core's risk table.
const kindFile = "file"

// fileExecutor implements the file kind. Stateless and reusable.
type fileExecutor struct{}

// Apply applies a file intent to the host filesystem.
//
// Two spec shapes:
//
//   - Legacy shape {"content"}: target is a single regular file. Regular files only — symlinks
//     redirect reads/writes elsewhere, and directories are not files; the parent directory must already exist, and creating directories should be a separate
//     intent.
//   - Directory shape {"entries"}: target is a directory root, and entries name subpaths one by one. The whole batch
//     is validated first (spec.Validate); any escape or type mismatch rejects the whole batch — validation completes before
//     writing the first entry, which is what makes "failed batch can be rolled back as a whole" possible.
func (fileExecutor) Apply(ctx context.Context, intent *agentv1.ApplyIntentRequest) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("exec: file.set %q cancelled: %w", intent.Target, ctxErr)
	}

	target := intent.Target
	// The target is chosen by the control plane and must be absolute: a relative path resolves against the agent process CWD,
	// which is an uncontrolled directory.
	if !filepath.IsAbs(target) {
		return fmt.Errorf("%w: file.set target %q must be an absolute path", ErrPersistent, target)
	}

	spec, err := filespec.Parse(intent.SpecJson)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPersistent, err)
	}

	if spec.IsLegacy() {
		return writeRegularFile(target, spec.Content)
	}

	if verr := spec.Validate(target); verr != nil {
		return fmt.Errorf("%w: %v", ErrPersistent, verr)
	}
	for _, entry := range spec.Entries {
		full := filepath.Join(target, entry.Path)
		switch entry.Op {
		case filespec.OpWrite:
			if werr := writeRegularFile(full, entry.Content); werr != nil {
				return werr
			}
		case filespec.OpRepoint:
			if rerr := repointSymlink(full, entry.SymlinkTarget); rerr != nil {
				return rerr
			}
		default:
			// filespec.Parse already blocks unknown ops; reaching here means the two rule sets drifted,
			// and fail-closed beats guessing an action.
			return fmt.Errorf("%w: unsupported entry op %q for %q", ErrPersistent, entry.Op, full)
		}
	}
	return nil
}

// writeRegularFile overwrites with one open + write + chmod, preserving the original mode.
func writeRegularFile(target, content string) error {
	mode, err := targetWriteMode(target)
	if err != nil {
		return err
	}

	// O_NOFOLLOW makes "target is not a symlink" and opening one atomic action:
	// lstat then open leaves a window between steps where the link can be swapped.
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return fmt.Errorf("%w: open %q: %v", ErrPersistent, target, err)
	}
	if _, werr := f.Write([]byte(content)); werr != nil {
		f.Close()
		return fmt.Errorf("%w: write %q: %v", ErrPersistent, target, werr)
	}
	// Use chmod on the fd instead of another path-based call: O_CREATE mode is masked by umask on creation,
	// and without this step "default 0644 on create" would be an empty promise.
	if cerr := f.Chmod(mode); cerr != nil {
		f.Close()
		return fmt.Errorf("%w: chmod %q: %v", ErrPersistent, target, cerr)
	}
	if cerr := f.Close(); cerr != nil {
		return fmt.Errorf("%w: close %q: %v", ErrPersistent, target, cerr)
	}
	return nil
}

// repointSymlink swaps a symlink to a new target string. Temporary link + rename: delete-then-create
// leaves a window where the link does not exist, and a reading process sees another state.
func repointSymlink(link, target string) error {
	dir := filepath.Dir(link)
	tmp, err := os.CreateTemp(dir, ".repoint-*")
	if err != nil {
		return fmt.Errorf("%w: prepare repoint of %q: %v", ErrPersistent, link, err)
	}
	tmpName := tmp.Name()
	tmp.Close()
	// CreateTemp creates a regular file; remove it to make way for the link before rename.
	if err := os.Remove(tmpName); err != nil {
		return fmt.Errorf("%w: prepare repoint of %q: %v", ErrPersistent, link, err)
	}
	if err := os.Symlink(target, tmpName); err != nil {
		return fmt.Errorf("%w: create symlink %q -> %q: %v", ErrPersistent, link, target, err)
	}
	if err := os.Rename(tmpName, link); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("%w: install symlink %q: %v", ErrPersistent, link, err)
	}
	return nil
}

// targetWriteMode decides the mode for writing target and rejects disallowed target
// types and missing parent directories here.
func targetWriteMode(target string) (os.FileMode, error) {
	fi, err := os.Lstat(target)
	if errors.Is(err, os.ErrNotExist) {
		parent := filepath.Dir(target)
		pfi, perr := os.Stat(parent)
		if perr != nil {
			return 0, fmt.Errorf("%w: parent dir of %q is not usable: %v", ErrPersistent, target, perr)
		}
		if !pfi.IsDir() {
			return 0, fmt.Errorf("%w: parent of %q is not a directory", ErrPersistent, target)
		}
		return 0o644, nil
	}
	if err != nil {
		return 0, fmt.Errorf("%w: inspect %q: %v", ErrPersistent, target, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return 0, fmt.Errorf("%w: target %q is a symlink; refusing to write through it", ErrPersistent, target)
	}
	if !fi.Mode().IsRegular() {
		return 0, fmt.Errorf("%w: target %q is not a regular file", ErrPersistent, target)
	}
	// Overwrite preserves the original mode: changing content and changing permissions are different things.
	return fi.Mode().Perm(), nil
}
