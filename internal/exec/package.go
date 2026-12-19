package exec

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"

	"github.com/Daedalusys/daedalus-sdk/pkgquery"
	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"
)

// kind string for package.set. The shipped value is the **resource kind** (objectmodel.Kind's
// "package"), not the adapter name "package.set" used inside core's risk table:
// core's scheduler sends string(Intent.Kind), and adapter names do not travel on the wire.
const kindPackage = "package"

// desired_state freezes to three values for package.set. Values outside the table are rejected (see
// packageDesiredState), matching core's daedalus-tx packageSetVerbs set.
const (
	statePresent = "present"
	stateAbsent  = "absent"
	stateLatest  = "latest"
)

// hostManager describes the host's package manager.
type hostManager struct {
	name string // "apt" | "dnf"
	bin  string // /usr/bin/apt-get | /usr/bin/dnf
}

// detectHostManager selects by the host's existing package manager: apt-get first, then dnf;
// neither means rejecting non-retryably — no guessing, no emulating dnf on Ubuntu (do not
// bypass the host).
func detectHostManager() (hostManager, error) {
	if fileExists("/usr/bin/apt-get") {
		return hostManager{name: "apt", bin: "/usr/bin/apt-get"}, nil
	}
	if fileExists("/usr/bin/dnf") {
		return hostManager{name: "dnf", bin: "/usr/bin/dnf"}, nil
	}
	return hostManager{}, fmt.Errorf("%w: no host package manager found (need /usr/bin/apt-get or /usr/bin/dnf)", ErrPersistent)
}

// packageSpec is the SpecJson schema for package.set. Version is a key already present in the control-plane spec
// (often carries a version requirement); declare it explicitly so DisallowUnknownFields does not reject it as unknown.
//
// Policy C: Version is not an install directive — it does not switch repos, downgrade, or change apt/dnf install
// arguments; it is only a declaration of "the version I want", checked against the actual version after apply (see
// verifyPackageVersion).
type packageSpec struct {
	DesiredState string `json:"desired_state"`
	Version      string `json:"version"`
}

// parsePackageSpec parses and validates spec_json, returning desired_state and the declared version.
//
// If desired_state is omitted, treat it as present: among v1's frozen three values, present is the natural default for a package
// intent ("install this package"), and the control plane Plan layer's Intent.Target already carries the package name, so
// Spec may only give version. An explicit value outside the table is rejected — that is "undecidable".
//
// Reject unknown keys: if a misspelled desired_stat were ignored, it would silently fall into the present
// default — an intent meant to "uninstall" turned into "install" with no error. This is the only branch
// that defaults in the more dangerous direction and must be closed.
func parsePackageSpec(specJSON string) (packageSpec, error) {
	raw := strings.TrimSpace(specJSON)
	if raw == "" || raw == "null" {
		return packageSpec{DesiredState: statePresent}, nil
	}
	var spec packageSpec
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		return packageSpec{}, fmt.Errorf("%w: invalid package.set spec_json: %v", ErrPersistent, err)
	}
	switch spec.DesiredState {
	case "":
		spec.DesiredState = statePresent
	case statePresent, stateAbsent, stateLatest:
	default:
		return packageSpec{}, fmt.Errorf("%w: unknown desired_state %q (v1 supports present|absent|latest)", ErrPersistent, spec.DesiredState)
	}
	return spec, nil
}

// sanitizePackageName is the only exit for package-name validation. Character set comes from SDK's
// pkgquery.IsValidPackageName (single source of truth; never inline a copy of the whitelist regex),
// plus three post-checks: the character class allows '.', which alone would let "a..b" path traversal and
// ".hidden" hidden-file semantics through; explicitly block '/' and '\' path separators; '*' in set scope
// would become a batch change (dnf/apt glob expansion), violating v1 single-segment exact semantics.
// Error strings match core's daedalus-tx sanitizePackageName verbatim.
func sanitizePackageName(name string) error {
	if !pkgquery.IsValidPackageName(name) {
		return fmt.Errorf("invalid package name: %q", name)
	}
	if strings.Contains(name, "..") || strings.HasPrefix(name, ".") || strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("invalid package name: %q", name)
	}
	if strings.Contains(name, "*") {
		return fmt.Errorf("invalid package name: %q", name)
	}
	return nil
}

// packageExecutor implements package.set. Stateless and reusable.
type packageExecutor struct{}

// Apply applies package.set to the host package manager.
//
// Idempotent: observe whether it is already installed first, and no-op when already in desired state. Thus repeated delivery of the same intent
// (control plane has no retry limit) does not stack side effects.
//
// Version declaration (Policy C) is checked after apply, including the no-op path: repeated delivery of the same intent
// therefore gives a constant result — it will not report mismatch the first time and then flip to
// success because "already installed".
func (packageExecutor) Apply(ctx context.Context, intent *agentv1.ApplyIntentRequest) error {
	name := intent.Target
	if err := sanitizePackageName(name); err != nil {
		return fmt.Errorf("%w: %v", ErrPersistent, err)
	}
	spec, err := parsePackageSpec(intent.SpecJson)
	if err != nil {
		return err
	}
	mgr, err := detectHostManager()
	if err != nil {
		return err
	}

	installed, err := pkgInstalled(ctx, mgr, name)
	if err != nil {
		return err
	}

	var verb string
	switch spec.DesiredState {
	case statePresent:
		if !installed {
			verb = "install"
		}
	case stateLatest:
		// If installed, upgrade; if not, install latest (apt's install itself gets latest;
		// dnf's upgrade errors on an uninstalled package, so branch).
		if installed {
			verb = "upgrade"
		} else {
			verb = "install"
		}
	case stateAbsent:
		if !installed {
			return nil
		}
		verb = "remove"
	default:
		// Defensive fallback: parsePackageSpec already rejected out-of-table values, so this is unreachable.
		return fmt.Errorf("%w: unknown desired_state %q", ErrPersistent, spec.DesiredState)
	}

	// Landing check: if a low-risk package would land on critical paths (/boot, kernel modules, firmware, init),
	// reject before installing — rather than letting it install a kernel/firmware, fail, and then be retried automatically.
	//
	// Conditions (all three must hold):
	//   - This change will actually write files to disk (install / upgrade). Already in desired state (present + installed ->
	//     verb empty) is a no-op: nothing written, and treating it as failure would break "already in desired state is no-op"
	//     idempotency; remove only deletes, so it is not checked either.
	//   - desired_state != absent: same direction as the previous condition, written explicitly so changing verb cannot miss it.
	//   - intent is not classified high: already-high intents go through the control plane's high-risk channel (only allowed with a rollback point);
	//     rejecting again here would conflict with control-plane admission — on an atomic node, a legitimate high-risk change with a rollback point and human
	//     approval must not be rejected twice.
	if verb != "" && spec.DesiredState != stateAbsent && intent.RiskClass != agentv1.RiskClass_RISK_CLASS_HIGH {
		lr, err := landingPaths(ctx, mgr, name, installed)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return fmt.Errorf("exec: package.set %q landing check cancelled: %w", name, ctxErr)
			}
			// Cannot determine landing paths -> reject (fail closed): guessing is far more dangerous than rejecting.
			return fmt.Errorf("%w: refused: cannot determine landing paths for package %s (%v); refusing rather than guessing", ErrPersistent, name, err)
		}
		switch {
		case lr.skipped != "":
			// Tool missing is a **host environment** issue (dnf download comes from dnf-plugins-core):
			// skip the check and record it, neither rejecting nor staying silent — otherwise the whole distro could not install packages.
			log.Printf("agent: exec: package.set %q 落点体检未执行: %s", name, lr.skipped)
		case len(lr.paths) == 0:
			return fmt.Errorf("%w: refused: cannot determine landing paths for package %s (empty file list); refusing rather than guessing", ErrPersistent, name)
		default:
			if hit, ok := criticalLandingHit(lr.paths); ok {
				return fmt.Errorf("%w: refused: package %s lands on critical path %s (high-risk by landing points; control plane classified it low)", ErrPersistent, name, hit)
			}
		}
	}

	if verb != "" {
		if err := runPkgVerb(ctx, mgr, verb, name); err != nil {
			return err
		}
		if col := collectorFrom(ctx); col != nil {
			col.markChanged()
		}
	}

	// apply has landed (or no change was needed): only now can we ask "what is the actual version".
	// A failed check does not roll back or downgrade — a human rolls back following the control plane's prompt.
	return verifyPackageVersion(ctx, mgr, name, spec.DesiredState, spec.Version)
}

// RollbackHandle finds the transaction id this apply left in the package manager.
//
// Only look when **this apply actually changed the host**: a no-op apply has no transaction, and giving a handle would make
// the control plane later roll back a change that never happened (typical consequence: uninstalling a package that was already running).
func (packageExecutor) RollbackHandle(ctx context.Context, intent *agentv1.ApplyIntentRequest) (string, error) {
	col := collectorFrom(ctx)
	if col == nil || !col.wasChanged() {
		return "", nil
	}
	mgr, err := detectHostManager()
	if err != nil {
		return "", err
	}
	switch mgr.name {
	case "dnf":
		return captureDnfHandle(ctx, intent.Target, col.since())
	case "apt":
		return captureAptHandle(ctx, intent.Target, col.since())
	}
	return "", fmt.Errorf("%w: unsupported host manager %q", ErrPersistent, mgr.name)
}

// pkgInstalled observes whether a package is installed. apt uses dpkg-query (exit 1 means not installed),
// dnf uses rpm -q. Observation failure (other than "not installed") is propagated as-is; never lie about the current state.
//
// Known trade-off: under dpkg, "removed but config files left" (deinstall ok config-files) does not count as
// installed — desired_state=absent therefore does not clean residual config. This is intentional: clean
// would delete config an operator may still want to keep, beyond "remove" semantics.
func pkgInstalled(ctx context.Context, mgr hostManager, name string) (bool, error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return false, fmt.Errorf("exec: package.set %q cancelled: %w", name, ctxErr)
	}
	switch mgr.name {
	case "apt":
		out, err := runCmd(ctx, "dpkg-query", "-W", "-f=${Status}", name)
		if err != nil {
			// dpkg-query exits non-zero for a package not installed and prints no packages found.
			if strings.Contains(out, "no packages found") || strings.Contains(out, "is not installed") {
				return false, nil
			}
			return false, classifyManagerError("dpkg-query", out, err)
		}
		return strings.Contains(out, "install ok installed"), nil
	case "dnf":
		out, err := runCmd(ctx, "rpm", "-q", name)
		if err != nil {
			if strings.Contains(out, "is not installed") || strings.Contains(out, "not installed") {
				return false, nil
			}
			return false, classifyManagerError("rpm", out, err)
		}
		return strings.TrimSpace(out) != "", nil
	}
	return false, fmt.Errorf("%w: unsupported host manager %q", ErrPersistent, mgr.name)
}

// pkgInstalledVersion gets the actual version of an installed package.
//
// Command shape intentionally uses each query tool's native form (same runCmd seam as pkgInstalled):
//
//   - apt: dpkg-query -W -f=${Version} <pkg> — only the version field itself,
//     not the whole Status, avoiding another parsing layer;
//   - dnf: rpm -q --qf %{VERSION}-%{RELEASE} <pkg> — aligned with dpkg's
//     "upstream version - revision" shape, so one truncation rule handles both.
//
// Query failure is always ErrPersistent: when the actual version cannot be read, we can say neither match nor
// mismatch — the only honest option is to report "I don't know" as a non-retryable failure for a human.
// A package suddenly "not installed" after apply is in the same class (concurrent uninstall race) and is propagated as-is.
func pkgInstalledVersion(ctx context.Context, mgr hostManager, name string) (string, error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", fmt.Errorf("exec: package.set %q cancelled: %w", name, ctxErr)
	}

	var out string
	var err error
	switch mgr.name {
	case "apt":
		out, err = runCmd(ctx, "dpkg-query", "-W", "-f=${Version}", name)
	case "dnf":
		out, err = runCmd(ctx, "rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", name)
	default:
		return "", fmt.Errorf("%w: unsupported host manager %q", ErrPersistent, mgr.name)
	}
	if err != nil {
		low := strings.ToLower(out)
		if strings.Contains(low, "no packages found") || strings.Contains(low, "is not installed") || strings.Contains(low, "not installed") {
			return "", fmt.Errorf("%w: version check for %q: package is not installed after apply", ErrPersistent, name)
		}
		return "", fmt.Errorf("%w: version check for %q: cannot determine installed version: %s (%v)", ErrPersistent, name, firstLine(out), err)
	}

	version := strings.TrimSpace(out)
	if version == "" {
		return "", fmt.Errorf("%w: version check for %q: cannot determine installed version: empty output", ErrPersistent, name)
	}
	return version, nil
}

// versionTrunk trims the actual version reported by the package manager to a comparable "trunk".
//
// Why trim this way:
//
//   - First strip epoch (the part before the first ':'). Epoch is the package manager's internal ordering weight
//     (typically 1:2.4.0), not part of version semantics; comparing 1:2.4.0 as a "version number"
//     with 2.4.0 would only produce a false mismatch.
//   - Then truncate at the first '-' / '+' / '~'. What follows is distro/build revision
//     information: apt's -2ubuntu7.19, -9+deb12u10; rpm's -1.el9; they are
//     not comparable across distros, and including them would make "same upstream version" get
//     different results on Debian and Ubuntu.
//   - After truncation, exact equality is a match: no >/>= "new enough" check — Policy C only
//     answers "is this the declared version installed"; judging "new enough" for the user would again report
//     a wrong version as success. No cross-distro normalization either: if the normalization rule guesses wrong, the conclusion flips.
func versionTrunk(actual string) string {
	if i := strings.IndexByte(actual, ':'); i >= 0 {
		actual = actual[i+1:]
	}
	if i := strings.IndexAny(actual, "-+~"); i >= 0 {
		actual = actual[:i]
	}
	return strings.TrimSpace(actual)
}

// verifyPackageVersion checks the actual version after apply (Policy C).
//
// Policy C boundaries:
//
//   - version is not an install directive: no repo switch, no downgrade, no change to apt/dnf install arguments.
//   - version empty/missing -> skip check, behavior identical to before.
//   - desired_state=absent -> skip check: the package should not remain on the host, so "which version is
//     installed" does not apply.
//   - present/latest -> check whenever the package is actually installed, including a no-op this time. Thus
//     repeated delivery of the same intent gives a constant result, never fail first and succeed second.
//   - Mismatch does not roll back, downgrade, or retry automatically: report ErrPersistent and let a human follow the control plane's prompt
//     to decide on rollback or repo change.
func verifyPackageVersion(ctx context.Context, mgr hostManager, name, state, declared string) error {
	declared = strings.TrimSpace(declared)
	if declared == "" || state == stateAbsent {
		return nil
	}

	actual, err := pkgInstalledVersion(ctx, mgr, name)
	if err != nil {
		return err
	}
	if versionTrunk(actual) == declared {
		return nil
	}
	return fmt.Errorf("%w: version mismatch: declared=%s actual=%s", ErrPersistent, declared, actual)
}

// runPkgVerb sends one change command. argv uses the host manager's native form:
// apt -> apt-get <install|remove> -y / --only-upgrade; dnf -> dnf <install|remove|upgrade> -y.
func runPkgVerb(ctx context.Context, mgr hostManager, verb, name string) error {
	var argv []string
	switch mgr.name {
	case "apt":
		switch verb {
		case "install":
			argv = []string{"install", "-y", name}
		case "remove":
			argv = []string{"remove", "-y", name}
		case "upgrade":
			argv = []string{"install", "-y", "--only-upgrade", name}
		default:
			return fmt.Errorf("%w: unsupported apt verb %q", ErrPersistent, verb)
		}
	case "dnf":
		argv = []string{verb, "-y", name}
	default:
		return fmt.Errorf("%w: unsupported host manager %q", ErrPersistent, mgr.name)
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		// Cancelled before the command starts: zero partial work, propagate cancellation directly.
		return fmt.Errorf("exec: package.set %s %q cancelled: %w", verb, name, ctxErr)
	}
	out, err := runCmd(ctx, mgr.bin, argv...)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("exec: package.set %s %q cancelled: %w", verb, name, ctxErr)
		}
		return classifyManagerError(mgr.name, out, err)
	}
	return nil
}

// classifyManagerError classifies package manager output into retryability, deciding whether the control plane will
// retry automatically (TRANSIENT) or stop (PERSISTENT).
//
// When the criterion is unclear, treat as PERSISTENT: automatically retrying a high-risk operation costs more than "one more human confirmation",
// so default is non-retryable.
func classifyManagerError(source, output string, err error) error {
	low := strings.ToLower(output)

	// Lock held: another package manager process is running. Waiting helps -> retryable.
	for _, p := range []string{
		"could not get lock",
		"unable to acquire the dpkg frontend lock",
		"is held by process",
		"failed to obtain the transaction lock",
		"another app is currently holding the yum lock",
		"waiting for process with pid",
	} {
		if strings.Contains(low, p) {
			return fmt.Errorf("%w: %s: lock held: %s", ErrTransient, source, firstLine(output))
		}
	}

	// Network blip: DNS / connection-level failure -> retryable.
	for _, p := range []string{
		"temporary failure resolving",
		"could not resolve",
		"connection timed out",
		"connection failed",
		"network is unreachable",
		"temporary failure in name resolution",
	} {
		if strings.Contains(low, p) {
			return fmt.Errorf("%w: %s: network: %s", ErrTransient, source, firstLine(output))
		}
	}

	// Package missing -> retry cannot help.
	for _, p := range []string{
		"unable to locate package",
		"has no installation candidate",
		"no match for argument",
		"unable to find a match",
		"no packages found",
	} {
		if strings.Contains(low, p) {
			return fmt.Errorf("%w: %s: package not found: %s", ErrPersistent, source, firstLine(output))
		}
	}

	// Dependency conflict -> retry cannot help.
	for _, p := range []string{
		"unmet dependencies",
		"nothing provides",
		"conflicts with",
		"cannot install",
		"error: problem",
	} {
		if strings.Contains(low, p) {
			return fmt.Errorf("%w: %s: dependency conflict: %s", ErrPersistent, source, firstLine(output))
		}
	}

	return fmt.Errorf("%w: %s: unclassified failure: %s (%v)", ErrPersistent, source, firstLine(output), err)
}

// firstLine returns the first non-empty line of output so the whole manager log is not stuffed into an error string.
func firstLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			return t
		}
	}
	return ""
}
