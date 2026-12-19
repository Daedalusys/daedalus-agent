// Package exec is the daedalus-agent intent executor: it applies control-plane
// ApplyIntent requests to the host.
//
// Role: internal/tx's transaction state machine needs an apply step between pre-snapshot and rollback;
// this package's Apply is the production implementation of that step, replacing the earlier logging stub
// that reported SUCCESS. Dispatch looks up intent.Kind in a table, hands hits to the matching executor, and rejects misses.
//
// Three hard constraints:
//
//   - fail-closed: never guess an undecidable kind. A missing executor returns
//     ErrUnsupportedKind and never SUCCESS.
//   - Respect ctx.Done(): every external command in executors starts via runCmd(ctx, ...);
//     cancellation aborts, and partial work is never reported as success.
//   - Do not bypass the host: package.set calls the host package manager (apt-get / dnf),
//     file.set uses the host filesystem, service.set uses systemctl.
//
// Error classification drives control-plane behavior: ErrTransient is retried automatically (up to 3 times),
// ErrPersistent is not. So "package not found" must be Persistent, while "lock held / network
// blip" is Transient. When classification is unclear, use Persistent (no retry).
package exec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"
	"sync"

	"github.com/Daedalusys/daedalus-sdk/objectmodel"
	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"
)

// Error sentinels. Executors wrap underlying causes with %w; callers (tx / rpc) use errors.Is to determine
// retryability, and tx chooses TRANSIENT_FAILURE / PERSISTENT_FAILURE accordingly.
var (
	// ErrTransient means the failure may be temporary (package manager lock held, network blip),
	// and the control plane may retry automatically.
	ErrTransient = errors.New("exec: transient failure")
	// ErrPersistent means retrying will not help (package/unit missing, dependency conflict,
	// insufficient permission); the control plane must not retry automatically.
	ErrPersistent = errors.New("exec: persistent failure")
	// ErrUnsupportedKind means no executor is registered for the kind. Fail closed:
	// never guess, never silently succeed.
	ErrUnsupportedKind = errors.New("exec: unsupported intent kind")
)

// Executor handles a single kind. Implementations must respect ctx.Done() and be idempotent:
// repeated delivery of the same intent must not stack side effects.
type Executor interface {
	Apply(ctx context.Context, intent *agentv1.ApplyIntentRequest) error
}

// HandleProvider is optional: an executor implementing it can report a rollback handle after apply.
//
// Optional rather than mandatory: file rollback uses the built-in copy backend and emits no handle; kinds
// that do not implement it return an empty handle, and the control plane rejects high-risk changes on that basis (fail closed).
//
// An implementation may prepare material during Apply (service's prior state can only be
// read before apply); ApplyWithHandle passes that material through the same ctx.
type HandleProvider interface {
	RollbackHandle(ctx context.Context, intent *agentv1.ApplyIntentRequest) (string, error)
}

// ApplyFunc has the same signature as tx.ApplyFunc, so it can be passed directly as tx.New's apply step.
type ApplyFunc func(ctx context.Context, intent *agentv1.ApplyIntentRequest) error

// registry maps kind -> executor. Writes happen only during startup registerAll
// (through registerOnce) and explicit test Register calls; reads happen on every Apply.
// RWMutex is used because the gRPC server handles several ApplyIntent calls concurrently.
var (
	registryMu sync.RWMutex
	registry   = map[string]Executor{}
	// registerOnce ensures registerAll runs once. Apply is the only production entry point,
	// so the first call performs registration; callers need not remember to initialize first.
	registerOnce sync.Once
)

// Register registers an executor. An empty kind or duplicate registration panics — that is a programming error
// (the registry is a static startup-built structure), and failing early beats running into a kind nobody
// recognizes. Tests can use it to inject fakes.
func Register(kind string, e Executor) {
	if kind == "" {
		panic("exec: Register with empty kind")
	}
	if e == nil {
		panic("exec: Register with nil executor for kind " + kind)
	}
	registryMu.Lock()
	defer registryMu.Unlock()
	if _, dup := registry[kind]; dup {
		panic("exec: duplicate executor registration for kind " + kind)
	}
	registry[kind] = e
}

// registerAll registers every production executor. Chose **explicit** over init():
// deterministic registration order, testable, no init-order traps.
//
// The key is **resource kind** (objectmodel.Kind): the control plane sends Intent.Kind verbatim on the
// wire; `package.set` / `service.set` are only adapter names inside core's risk table and
// never appear here. `package` / `service` / `file` each have one executor; unregistered
// kinds are rejected uniformly by Apply with ErrUnsupportedKind (fail closed).
//
// Each executor file appends one registration line here.
func registerAll() {
	Register(kindPackage, packageExecutor{})
	Register(kindService, serviceExecutor{})
	Register(kindFile, fileExecutor{})
}

func lookup(kind string) (Executor, bool) {
	registryMu.RLock()
	defer registryMu.RUnlock()
	e, ok := registry[kind]
	return e, ok
}

// Apply is the intent dispatch entry point (outcome only, no handle). See ApplyWithHandle for the handle
// version — production (tx) uses that; this wrapper is for error-only callers and tests.
func Apply(ctx context.Context, intent *agentv1.ApplyIntentRequest) error {
	_, err := ApplyWithHandle(ctx, intent)
	return err
}

// ApplyWithHandle is Apply plus the persistently referenceable rollback handle.
//
// Handle capture failure **does not change the apply outcome**: the change is already on the host;
// reporting a failure would only make the control plane retry an already-applied change. On failure it returns an empty handle + nil, and upper layers
// treat it as "no rollback anchor" (audit chain + high-risk rejection).
func ApplyWithHandle(ctx context.Context, intent *agentv1.ApplyIntentRequest) (string, error) {
	if intent == nil {
		return "", fmt.Errorf("%w: nil intent", ErrUnsupportedKind)
	}
	registerOnce.Do(registerAll)
	e, ok := lookup(intent.Kind)
	if !ok {
		// No guessing: the control plane sent a kind this agent does not recognize; retrying will not help.
		return "", fmt.Errorf("%w: %q", ErrUnsupportedKind, intent.Kind)
	}

	// The collector must be attached before Apply: service's prior state can only be read then.
	ctx = withCollector(ctx, newHandleCollector())

	if err := e.Apply(ctx, intent); err != nil {
		return "", classifyExecError(err)
	}

	hp, ok := e.(HandleProvider)
	if !ok {
		return "", nil
	}
	handle, err := hp.RollbackHandle(ctx, intent)
	if err != nil {
		log.Printf("agent: exec: rollback handle unavailable: kind=%q target=%q err=%v",
			intent.Kind, intent.Target, err)
		return "", nil
	}
	return handle, nil
}

// classifyExecError provides fallback classification for executor errors. Executor contract: failures must be classifiable; otherwise
// the control plane does not know whether to retry. Implementations that forget to wrap a sentinel are treated as non-retryable — this is
// the **dispatch boundary** fallback, so it does not rely on upper layers (e.g. tx) happening to default in the right direction.
func classifyExecError(err error) error {
	if classifyable(err) {
		return err
	}
	return fmt.Errorf("%w: executor returned an unclassified error: %v", ErrPersistent, err)
}

// HandleCapable reports whether the kind may produce a rollback handle.
//
// The control plane and audit use this to distinguish "an empty handle is an anomaly" from "this kind has no handle anyway".
//
// The only table is SDK's objectmodel.HasRollbackHandle — control-plane admission uses the same one
// (objectmodel.AdmitsHighRisk). Two copies would drift: real-machine acceptance caught the control plane
// checking kind==file, blocking all high-risk package changes that this side can actually handle.
func HandleCapable(kind string) bool {
	return objectmodel.HasRollbackHandle(objectmodel.Kind(kind))
}

// classifyable reports whether err already carries retryability (or is a ctx cancellation, handled by upper layers
// according to cancellation semantics).
func classifyable(err error) bool {
	return errors.Is(err, ErrTransient) ||
		errors.Is(err, ErrPersistent) ||
		errors.Is(err, ErrUnsupportedKind) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded)
}

// cmdRunner is the sole injection seam through which all executors invoke external commands. Returns combined
// stdout+stderr and the exit error: executor classification reads words in manager output, so it must get
// output. Tests replace it to avoid starting real processes or touching a real host.
type cmdRunner func(ctx context.Context, name string, args ...string) (string, error)

// runCmd is the production implementation: exec.CommandContext kills the process on ctx cancellation,
// so commands naturally respect ctx.Done().
var runCmd cmdRunner = runCmdProduction

// runCmdProduction starts a real command and combines output.
//
// The environment fixes LC_ALL=C: executors parse package managers' English keys and English error text
// (dnf's "Begin time", apt's "Start time", error classification vocabulary); host locale
// would translate them — on a Chinese host the key is translated, and literal English
// matching would fail entirely.
func runCmdProduction(ctx context.Context, name string, args ...string) (string, error) {
	c := exec.CommandContext(ctx, name, args...)
	c.Env = forceCLocale(os.Environ())
	var buf bytes.Buffer
	c.Stdout = &buf
	c.Stderr = &buf
	err := c.Run()
	return buf.String(), err
}

// cmdRunnerInDir is the injection seam for running a command in a given working directory. Same shape as cmdRunner,
// with one extra working-directory argument.
type cmdRunnerInDir func(ctx context.Context, dir, name string, args ...string) (string, error)

// runCmdInDir is the production implementation: same shape as runCmd (combined stdout+stderr, fixed
// LC_ALL=C, exec.CommandContext respects ctx cancellation), except the working directory is pinned to dir.
//
// Why a separate seam: apt-get download writes package files to the **current working directory**;
// landing checks must confine it to a temporary directory — otherwise package files land in the agent's working directory.
// Reusing runCmd cannot specify that directory.
var runCmdInDir cmdRunnerInDir = runCmdInDirProduction

func runCmdInDirProduction(ctx context.Context, dir, name string, args ...string) (string, error) {
	c := exec.CommandContext(ctx, name, args...)
	c.Dir = dir
	c.Env = forceCLocale(os.Environ())
	var buf bytes.Buffer
	c.Stdout = &buf
	c.Stderr = &buf
	err := c.Run()
	return buf.String(), err
}

// forceCLocale puts LC_ALL=C into env and removes inherited LC_ALL.
//
// Why remove rather than append: execve allows duplicates, and getenv returns the **first**
// match — if inherited LC_ALL comes first, the appended C never takes effect.
func forceCLocale(env []string) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if strings.HasPrefix(kv, "LC_ALL=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, "LC_ALL=C")
}

// fileExists is the injection seam for host capability probes (os.Stat semantics). Tests replace it to simulate
// "host has apt-get / dnf / systemctl / snapper", etc.
var fileExists = func(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
