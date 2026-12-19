package exec

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Landing check: **before** installing a package, inspect where its files will land and reject critical paths.
//
// Why on the agent side: package files live on the target host, which the control plane cannot see. The control plane's existing
// "package-name prefix table" is only a fast path (offline, zero cost) and misses when the distro or package name changes —
// and a miss means a high-risk change is treated as low-risk, and failures are retried automatically. So this is the
// authoritative fallback, layered on top of the prefix table rather than replacing it.
//
// Landing sources come in two forms, differing only in whether network is needed:
//
//   - Installed: local listing (dpkg-query -L / rpm -ql). The upgrade path must not be judged "cannot determine" just because the repository is unreachable.
//   - Not installed: download to a temp dir then list (dpkg-deb -c / rpm -qlp). This requires network,
//     so network failure means "cannot determine", and the caller rejects fail-closed.

// landingResult is the check result for "where this package's files will land".
//
// Neither paths nor skipped means "empty is safe"; callers must distinguish three shapes:
//
//   - paths non-empty: landing list (deduplicated, sorted so assertions and logs are stable).
//   - skipped non-empty: **tool missing**, no check was performed (host environment issue). Caller allows
//     and records it — otherwise an entire distro could not install packages.
//   - Both empty: **cannot determine** (tool present, but no result this time). Caller must reject
//     (fail closed): undecidable != safe.
type landingResult struct {
	paths   []string
	skipped string
}

// landingPaths gets the package landing list.
//
// installed chooses the path: installed uses local listing, not installed downloads. The caller (e.g.
// packageExecutor.Apply) already checked whether it is installed; reuse that instead of querying twice.
func landingPaths(ctx context.Context, mgr hostManager, name string, installed bool) (landingResult, error) {
	switch mgr.name {
	case "apt":
		if installed {
			return aptInstalledPaths(ctx, name)
		}
		return aptDownloadPaths(ctx, mgr, name)
	case "dnf":
		if installed {
			return dnfInstalledPaths(ctx, name)
		}
		return dnfDownloadPaths(ctx, mgr, name)
	}
	return landingResult{}, fmt.Errorf("%w: unsupported host manager %q", ErrPersistent, mgr.name)
}

// aptInstalledPaths lists an installed package's landing paths with dpkg-query -L. No network.
func aptInstalledPaths(ctx context.Context, name string) (landingResult, error) {
	out, err := runCmd(ctx, "dpkg-query", "-L", name)
	if err != nil {
		return landingResult{}, fmt.Errorf("%w: dpkg-query -L %s failed: %s (%v)", ErrPersistent, name, firstLine(out), err)
	}
	return landingResult{paths: normalizePathList(out)}, nil
}

// aptDownloadPaths downloads the .deb to a temp dir, then lists contents with dpkg-deb -c.
func aptDownloadPaths(ctx context.Context, mgr hostManager, name string) (landingResult, error) {
	tmp, err := os.MkdirTemp("", "daedalus-landing-*")
	if err != nil {
		return landingResult{}, fmt.Errorf("%w: cannot create temp dir for landing check: %v", ErrPersistent, err)
	}
	// The temp directory must be cleaned up — downloaded package files left on the host are garbage.
	defer os.RemoveAll(tmp)

	// apt-get download writes files to the **current working directory**, so use runCmdInDir
	// to pin the working directory to the temp dir.
	out, err := runCmdInDir(ctx, tmp, mgr.bin, "download", name)
	if err != nil {
		if isToolMissing(out) {
			return landingResult{skipped: fmt.Sprintf("apt-get download 不可用: %s", firstLine(out))}, nil
		}
		return landingResult{}, fmt.Errorf("%w: apt-get download %s failed: %s (%v)", ErrPersistent, name, firstLine(out), err)
	}

	deb, err := singlePackageFile(tmp, ".deb")
	if err != nil {
		return landingResult{}, err
	}
	listOut, err := runCmd(ctx, "dpkg-deb", "-c", deb)
	if err != nil {
		return landingResult{}, fmt.Errorf("%w: dpkg-deb -c %s failed: %s (%v)", ErrPersistent, deb, firstLine(listOut), err)
	}
	return landingResult{paths: normalizeDebContents(listOut)}, nil
}

// dnfInstalledPaths lists an installed package's landing paths with rpm -ql. No network.
func dnfInstalledPaths(ctx context.Context, name string) (landingResult, error) {
	out, err := runCmd(ctx, "rpm", "-ql", name)
	if err != nil {
		return landingResult{}, fmt.Errorf("%w: rpm -ql %s failed: %s (%v)", ErrPersistent, name, firstLine(out), err)
	}
	return landingResult{paths: normalizePathList(out)}, nil
}

// dnfDownloadPaths downloads the .rpm to a temp dir, then lists contents with rpm -qlp.
//
// Missing tools are most common here: dnf download comes from dnf-plugins-core and is often absent on
// minimal installs — that is a **host environment** issue and must not prevent the machine from installing packages,
// so skip the check and record it instead of rejecting.
func dnfDownloadPaths(ctx context.Context, mgr hostManager, name string) (landingResult, error) {
	tmp, err := os.MkdirTemp("", "daedalus-landing-*")
	if err != nil {
		return landingResult{}, fmt.Errorf("%w: cannot create temp dir for landing check: %v", ErrPersistent, err)
	}
	defer os.RemoveAll(tmp)

	out, err := runCmdInDir(ctx, tmp, mgr.bin, "download", "--destdir", tmp, name)
	if err != nil {
		if isToolMissing(out) {
			return landingResult{skipped: fmt.Sprintf("dnf download 不可用(dnf-plugins-core 未装): %s", firstLine(out))}, nil
		}
		return landingResult{}, fmt.Errorf("%w: dnf download %s failed: %s (%v)", ErrPersistent, name, firstLine(out), err)
	}

	rpmFile, err := singlePackageFile(tmp, ".rpm")
	if err != nil {
		return landingResult{}, err
	}
	listOut, err := runCmd(ctx, "rpm", "-qlp", rpmFile)
	if err != nil {
		return landingResult{}, fmt.Errorf("%w: rpm -qlp %s failed: %s (%v)", ErrPersistent, rpmFile, firstLine(listOut), err)
	}
	return landingResult{paths: normalizePathList(listOut)}, nil
}

// singlePackageFile finds the only package file with extension ext in dir.
//
// Missing, or more than one, both mean "cannot determine": more than one means the download command brought back
// something non-unique, and continuing to guess would treat a guess as fact.
func singlePackageFile(dir, ext string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", fmt.Errorf("%w: cannot read temp dir %s: %v", ErrPersistent, dir, err)
	}
	var found []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ext) {
			continue
		}
		found = append(found, filepath.Join(dir, e.Name()))
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return "", fmt.Errorf("%w: no %s package file found in %s", ErrPersistent, ext, dir)
	default:
		return "", fmt.Errorf("%w: %d %s package files found in %s (expected exactly one)", ErrPersistent, len(found), ext, dir)
	}
}

// normalizePathList normalizes listing text into landing paths: drop blank lines and ".", keep only
// absolute paths starting with /, deduplicate and sort.
func normalizePathList(out string) []string {
	seen := map[string]bool{}
	var paths []string
	for _, line := range strings.Split(out, "\n") {
		p := strings.TrimSpace(line)
		if p == "" || p == "." || !strings.HasPrefix(p, "/") {
			continue
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		paths = append(paths, p)
	}
	sort.Strings(paths)
	return paths
}

// normalizeDebContents parses dpkg-deb -c output.
//
// A normal line looks like "drwxr-xr-x root/root 0 2024-01-01 00:00 ./usr/sbin/" — the path starts at
// **column 6** (join by spaces to the end, since filenames may contain spaces) and has a leading "./".
// Symlink lines add "-> <target>": the target is someone else's location, not this package's landing path, and must be stripped.
func normalizeDebContents(out string) []string {
	var raw []string
	for _, line := range strings.Split(out, "\n") {
		p, ok := debEntryPath(line)
		if !ok {
			continue
		}
		raw = append(raw, p)
	}
	return normalizePathList(strings.Join(raw, "\n"))
}

// debEntryPath extracts the entry's landing path from one dpkg-deb -c line.
//
// Both line kinds must work: regular files/directories (last column is the path) and symlinks (last path-like
// column is the target). If a target is ambiguous, prefer stripping it — treating a link target as a landing path causes false rejections,
// while dropping the link's own location causes missed detections.
func debEntryPath(line string) (string, bool) {
	if i := strings.LastIndex(line, " -> "); i >= 0 {
		line = line[:i]
	}
	fields := strings.Fields(line)
	// The first five columns are permissions, owner, size, date, time.
	if len(fields) < 6 {
		return "", false
	}
	p := strings.Join(fields[5:], " ")
	if !strings.HasPrefix(p, "./") {
		return "", false
	}
	return "/" + strings.TrimPrefix(p, "./"), true
}

// criticalLandingPrefixes / criticalLandingExact are the critical path set (package-level constants,
// not read from policy.toml: the agent side does not read policy.toml, and that section's
// high_risk_path_prefixes are file.set **target paths**, not package landing paths).
//
// Intentionally narrow: one extra entry would kill normal installs (a typical counter-example: /usr/lib/systemd/system
// is full of ordinary unit files; including it would mark packages like nginx high-risk).
var (
	// Prefix entries match by **path component**: /boot matches /boot/vmlinuz, not /bootleg/x.
	criticalLandingPrefixes = []string{
		"/boot",             // kernel and bootloader
		"/lib/modules",      // kernel modules
		"/usr/lib/modules",  // kernel modules (Debian/Ubuntu layout)
		"/usr/lib/firmware", // firmware
	}
	// Exact entries match only the path itself.
	criticalLandingExact = []string{
		"/lib/systemd/systemd",     // init
		"/usr/lib/systemd/systemd", // init (Debian/Ubuntu layout)
	}
)

// criticalLandingHit checks for critical paths in the landing list and returns the **first** matched
// path (for the rejection message and audit) and whether it matched.
//
// Matching is by path component, not strings.HasPrefix: /boot is a directory, not a prefix of /bootleg.
// Ordinary package data files (sysctl snippets, unit files, executables) are all allowed.
func criticalLandingHit(paths []string) (string, bool) {
	for _, p := range paths {
		for _, exact := range criticalLandingExact {
			if p == exact {
				return p, true
			}
		}
		for _, prefix := range criticalLandingPrefixes {
			if p == prefix || strings.HasPrefix(p, prefix+"/") {
				return p, true
			}
		}
	}
	return "", false
}

// isToolMissing reports whether command output means "this machine does not have that subcommand at all".
//
// This failure is a **host environment** issue (dnf download comes from dnf-plugins-core) and must be handled separately from
// "cannot determine landing paths for this change": the former skips the check, the latter rejects.
func isToolMissing(out string) bool {
	low := strings.ToLower(out)
	for _, p := range []string{
		"no such command",
		"unknown command",
		"command not found",
	} {
		if strings.Contains(low, p) {
			return true
		}
	}
	return false
}
