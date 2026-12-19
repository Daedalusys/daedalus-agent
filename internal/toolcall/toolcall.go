// toolcall.go implements the node-side read-only tool-call surface.
//
// Admission requires both gates: the policy allowlist governs "what this machine allows remote calls to",
// and the plugin's self-reported ReadOnlyHint governs "whether this tool itself has side effects". Arguments
// pass through verbatim and the plugin's own shellpolicy / pathguard still apply — remote calls bypass no existing
// validation, and no separate policy is invented here.
package toolcall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Daedalusys/daedalus-sdk/plugin"
	sdkpolicy "github.com/Daedalusys/daedalus-sdk/policy"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// ErrDenied means the call was denied by the admission decision. The specific gate is given by DenyReason;
// plugin process startup failures and protocol errors are not admission decisions, so callers can
// distinguish "node refused" from "node cannot reach the plugin".
var ErrDenied = errors.New("toolcall: 工具调用被拒")

// ErrPolicyUnavailable means re-reading the policy at runtime failed. Callers must fail closed:
// neither keep allowing based on an old snapshot nor treat it as "the allowlist is empty".
var ErrPolicyUnavailable = errors.New("toolcall: 远程工具白名单不可用")

// DenyReason states which gate refused the call; written to audit for operator triage.
type DenyReason string

const (
	// DenyNotAllowlisted: the plugin or tool is not in the policy allowlist at all.
	DenyNotAllowlisted DenyReason = "not_allowlisted"
	// DenyNotReadOnly: the tool exists in the plugin but does not self-report read-only (write tools land here).
	DenyNotReadOnly DenyReason = "not_read_only"
	// DenyNotExposed: the tool is in the allowlist, but the plugin currently does not expose it.
	DenyNotExposed DenyReason = "tool_not_exposed"
)

// deniedError makes errors.Is(err, ErrDenied) true while carrying the specific reason.
type deniedError struct{ reason DenyReason }

func (e *deniedError) Error() string {
	return "toolcall: 工具调用被拒: " + string(e.reason)
}

func (e *deniedError) Is(target error) bool { return target == ErrDenied }

func deny(reason DenyReason) error { return &deniedError{reason: reason} }

// DenyReasonOf extracts the denial reason; returns an empty string when err is not an admission denial.
func DenyReasonOf(err error) DenyReason {
	var de *deniedError
	if errors.As(err, &de) {
		return de.reason
	}
	return ""
}

// ToolInfo is one tool's metadata. PluginID is filled in by Caller.ListTools while aggregating;
// Session.ListTools only fills plugin-side fields.
type ToolInfo struct {
	PluginID        string
	Name            string
	Description     string
	InputSchemaJSON string
	ReadOnly        bool
}

// ToolResult is the result of one tool call.
// IsError is a business error self-reported by the plugin, not a transport failure — the latter uses the error return.
type ToolResult struct {
	IsError      bool
	ContentJSON  string
	ErrorMessage string
}

// ListToolsResult is the aggregated result of one tool listing.
type ListToolsResult struct {
	Tools []ToolInfo
	// SkippedPlugins is the number of plugins skipped because dial / listing failed. The control plane uses
	// it to judge whether this list is complete.
	SkippedPlugins int
	// LastErr is the last skip error, only for audit and log triage.
	LastErr error
}

// Session is an established plugin MCP session.
type Session interface {
	ListTools(ctx context.Context) ([]ToolInfo, error)
	CallTool(ctx context.Context, name, argsJSON string) (ToolResult, error)
	Close() error
}

// Dialer establishes a session to a plugin MCP server.
type Dialer interface {
	Dial(ctx context.Context, pluginID string) (Session, error)
}

// Caller is the tool-call entry point with allowlist and read-only checks layered on.
type Caller struct {
	// Policy is a static policy snapshot, effective only when PolicyPath is empty (tests / static injection).
	Policy Policy
	// When PolicyPath is non-empty, re-read this file before each call. The digest Register reports also comes
	// from the current contents of the same file; re-reading guarantees "reported policy = enforced policy", so
	// revocation does not wait for a restart. The read at startup is only a fail-fast check.
	PolicyPath string
	Dialer     Dialer
}

// currentPolicy returns the policy to enforce for this call. When a path is configured, read it fresh:
// an unreadable or unparsable file returns ErrPolicyUnavailable, never falling back to an old snapshot.
func (c *Caller) currentPolicy() (Policy, error) {
	if c.PolicyPath == "" {
		return c.Policy, nil
	}
	pol, err := LoadPolicy(c.PolicyPath)
	if err != nil {
		return Policy{}, fmt.Errorf("%w: %w", ErrPolicyUnavailable, err)
	}
	return pol, nil
}

// ListTools aggregates remotely callable tools across all allowlisted plugins (allowlist ∩ read-only).
//
// When a single plugin fails to dial or list tools, skip it: one broken plugin must not empty the whole
// machine's tool set. But "all allowlisted plugins failed" must return an error — otherwise the control
// plane sees a successful tools=[] result indistinguishable from "there were never any remotely callable tools".
func (c *Caller) ListTools(ctx context.Context) (ListToolsResult, error) {
	pol, err := c.currentPolicy()
	if err != nil {
		return ListToolsResult{}, err
	}
	var result ListToolsResult
	for pluginID := range pol.RemoteTools {
		tools, err := c.listPluginTools(ctx, pluginID, pol)
		if err != nil {
			result.SkippedPlugins++
			result.LastErr = err
			continue
		}
		result.Tools = append(result.Tools, tools...)
	}
	sort.Slice(result.Tools, func(i, j int) bool {
		if result.Tools[i].PluginID != result.Tools[j].PluginID {
			return result.Tools[i].PluginID < result.Tools[j].PluginID
		}
		return result.Tools[i].Name < result.Tools[j].Name
	})
	if len(result.Tools) == 0 && result.SkippedPlugins > 0 {
		return result, fmt.Errorf("toolcall: 白名单插件全部不可用(跳过 %d 个): %w", result.SkippedPlugins, result.LastErr)
	}
	return result, nil
}

// listPluginTools lists tools in one plugin that are both allowlisted and self-report read-only.
func (c *Caller) listPluginTools(ctx context.Context, pluginID string, pol Policy) ([]ToolInfo, error) {
	if c.Dialer == nil {
		return nil, fmt.Errorf("toolcall: 未装配 Dialer")
	}
	sess, err := c.Dialer.Dial(ctx, pluginID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := sess.Close(); cerr != nil {
			log.Printf("toolcall: 关闭插件 %s 会话失败: %v", pluginID, cerr)
		}
	}()

	infos, err := sess.ListTools(ctx)
	if err != nil {
		return nil, err
	}
	allowed := pol.RemoteTools[pluginID]
	out := make([]ToolInfo, 0, len(infos))
	for _, info := range infos {
		if !info.ReadOnly {
			continue
		}
		if _, ok := allowed[info.Name]; !ok {
			continue
		}
		info.PluginID = pluginID
		out = append(out, info)
	}
	return out, nil
}

// CallTool performs three checks in fixed order: allowlist → plugin exposes it and self-reports read-only → execute.
//
// The second step must re-query the plugin's tool list rather than trust the allowlist: a write tool that
// slips into the allowlist (manual maintenance mistake, plugin upgrade adding a write tool) is refused here
// too, so write tools need no extra blacklist.
func (c *Caller) CallTool(ctx context.Context, pluginID, toolName, argsJSON string) (ToolResult, error) {
	pol, err := c.currentPolicy()
	if err != nil {
		return ToolResult{}, err
	}
	if !pol.Allows(pluginID, toolName) {
		return ToolResult{}, deny(DenyNotAllowlisted)
	}
	if c.Dialer == nil {
		return ToolResult{}, fmt.Errorf("toolcall: 未装配 Dialer")
	}
	sess, err := c.Dialer.Dial(ctx, pluginID)
	if err != nil {
		return ToolResult{}, fmt.Errorf("toolcall: 连接插件 %s: %w", pluginID, err)
	}
	defer func() {
		if cerr := sess.Close(); cerr != nil {
			log.Printf("toolcall: 关闭插件 %s 会话失败: %v", pluginID, cerr)
		}
	}()

	infos, err := sess.ListTools(ctx)
	if err != nil {
		return ToolResult{}, fmt.Errorf("toolcall: 列出插件 %s 的工具: %w", pluginID, err)
	}
	var found, readOnly bool
	for _, info := range infos {
		if info.Name == toolName {
			found, readOnly = true, info.ReadOnly
			break
		}
	}
	if !found {
		return ToolResult{}, deny(DenyNotExposed)
	}
	if !readOnly {
		return ToolResult{}, deny(DenyNotReadOnly)
	}

	res, err := sess.CallTool(ctx, toolName, argsJSON)
	if err != nil {
		return ToolResult{}, fmt.Errorf("toolcall: 调用 %s/%s: %w", pluginID, toolName, err)
	}
	return res, nil
}

// Plugin root directory uses the same env var as daedalus-host: configured in one place at image level.
const (
	defaultPluginDir = "/opt/daedalus/plugins"
	pluginDirEnv     = "DAEDALUS_PLUGIN_DIR"
	// denoBinary matches the path used by the host when rendering systemd units; deno plugins carry
	// permission flags from entrypoint and the script path goes at the end of the argument list.
	denoBinary = "/usr/local/bin/deno"
)

// spawnDialer is the production Dialer: spawns an MCP stdio server per plugin manifest on demand.
//
// Lifecycle is "spawn per call + exit when done": read-only calls on a node are low-frequency
// inspection; persistent connections would need another process supervision and restart layer with
// a bigger crash surface, at the cost of just one MCP handshake per call.
type spawnDialer struct {
	root    string
	version string
}

// NewSpawnDialer constructs the production Dialer. The plugin root can be overridden by
// DAEDALUS_PLUGIN_DIR (the same variable as daedalus-host); version goes into the MCP client's implementation info.
func NewSpawnDialer(version string) Dialer {
	root := os.Getenv(pluginDirEnv)
	if root == "" {
		root = defaultPluginDir
	}
	return &spawnDialer{root: root, version: version}
}

func (d *spawnDialer) Dial(ctx context.Context, pluginID string) (Session, error) {
	cmd, err := d.command(ctx, pluginID)
	if err != nil {
		return nil, err
	}
	client := mcp.NewClient(&mcp.Implementation{
		Name:    "daedalus-agent",
		Version: d.version,
	}, nil)
	cs, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		return nil, fmt.Errorf("toolcall: MCP 握手失败(%s): %w", pluginID, err)
	}
	return &mcpSession{cs: cs}, nil
}

// command builds the launch command from the plugin directory's manifest.
//
// executable comes from the manifest and is not hardcoded; both plugin id and executable must pass
// the SDK's path validation so ../ in a manifest cannot point the command outside the plugin directory.
func (d *spawnDialer) command(ctx context.Context, pluginID string) (*exec.Cmd, error) {
	if !plugin.ValidID(pluginID) {
		return nil, fmt.Errorf("toolcall: 非法 plugin id %q", pluginID)
	}
	dir := filepath.Join(d.root, pluginID)
	manifestPath := filepath.Join(dir, plugin.ManifestFileName)
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("toolcall: 读取插件清单 %s: %w", manifestPath, err)
	}
	m, err := plugin.ParseManifest(data)
	if err != nil {
		return nil, fmt.Errorf("toolcall: 插件 %s: %w", pluginID, err)
	}
	if err := plugin.ValidateRelativePath("executable", m.Executable); err != nil {
		return nil, fmt.Errorf("toolcall: 插件 %s: %w", pluginID, err)
	}
	absExec := filepath.Join(dir, m.Executable)
	var cmd *exec.Cmd
	switch m.Runtime {
	case plugin.RuntimeDeno:
		args := append([]string{"run"}, m.Entrypoint...)
		args = append(args, absExec)
		cmd = exec.CommandContext(ctx, denoBinary, args...)
	case plugin.RuntimeNative:
		cmd = exec.CommandContext(ctx, absExec, m.Entrypoint...)
	default:
		return nil, fmt.Errorf("toolcall: 插件 %s 的 runtime %q 不受支持", pluginID, m.Runtime)
	}
	// Leaving stderr unconnected drops it into /dev/null: when the MCP handshake fails, the plugin's own
	// crash reason becomes invisible. Forward chunks into this process's log with a plugin id prefix.
	cmd.Stderr = &pluginStderr{pluginID: pluginID}
	cmd.Dir = dir
	cmd.Env = pluginEnv(d.root)
	return cmd, nil
}

// pluginEnv returns a clean environment for the plugin child process.
//
// Do not pass os.Environ() through: ALLOW_COMMANDS has REPLACE semantics; if the agent environment
// carries it, the plugin gets a command allowlist different from its systemd unit, bypassing plugin
// policy from the agent environment. Provide only runtime essentials: PATH, plugin root, and explicitly
// configured policy path and locale variables; ALLOW_COMMANDS / DAEDALUS_POLICY_MODE are never included.
func pluginEnv(root string) []string {
	env := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"DAEDALUS_PLUGIN_DIR=" + root,
	}
	for _, key := range []string{sdkpolicy.EnvPolicyPath, "LANG", "LC_ALL"} {
		if v := os.Getenv(key); v != "" {
			env = append(env, key+"="+v)
		}
	}
	return env
}

// pluginStderr forwards plugin stderr to the agent log.
type pluginStderr struct{ pluginID string }

func (w *pluginStderr) Write(p []byte) (int, error) {
	if line := strings.TrimRight(string(p), "\n"); line != "" {
		log.Printf("plugin %s stderr: %s", w.pluginID, line)
	}
	return len(p), nil
}

// mcpSession adapts the SDK's *mcp.ClientSession to this package's Session.
type mcpSession struct {
	cs *mcp.ClientSession
}

func (s *mcpSession) ListTools(ctx context.Context) ([]ToolInfo, error) {
	res, err := s.cs.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		return nil, err
	}
	out := make([]ToolInfo, 0, len(res.Tools))
	for _, tool := range res.Tools {
		if tool == nil {
			continue
		}
		schema, err := json.Marshal(tool.InputSchema)
		if err != nil {
			return nil, fmt.Errorf("toolcall: 序列化 %s 的 input schema: %w", tool.Name, err)
		}
		info := ToolInfo{
			Name:            tool.Name,
			Description:     tool.Description,
			InputSchemaJSON: string(schema),
		}
		if tool.Annotations != nil {
			info.ReadOnly = tool.Annotations.ReadOnlyHint
		}
		out = append(out, info)
	}
	return out, nil
}

func (s *mcpSession) CallTool(ctx context.Context, name, argsJSON string) (ToolResult, error) {
	// Empty arguments are sent as an empty object: plugins generally parse arguments as an object, and
	// sending an empty string makes JSON-RPC serialization fail on the client, looking like a transport issue.
	args := json.RawMessage(argsJSON)
	if strings.TrimSpace(argsJSON) == "" {
		args = json.RawMessage("{}")
	}
	res, err := s.cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		return ToolResult{}, err
	}
	content, err := json.Marshal(res.Content)
	if err != nil {
		return ToolResult{}, fmt.Errorf("toolcall: 序列化 %s 的返回内容: %w", name, err)
	}
	out := ToolResult{IsError: res.IsError, ContentJSON: string(content)}
	if res.Content == nil {
		out.ContentJSON = "[]"
	}
	if res.IsError {
		out.ErrorMessage = textOf(res.Content)
		if out.ErrorMessage == "" {
			out.ErrorMessage = out.ContentJSON
		}
	}
	return out, nil
}

func (s *mcpSession) Close() error { return s.cs.Close() }

// textOf joins text fragments in the returned content as a human-readable reason for business errors.
func textOf(content []mcp.Content) string {
	var b strings.Builder
	for _, item := range content {
		text, ok := item.(*mcp.TextContent)
		if !ok {
			continue
		}
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString(text.Text)
	}
	return b.String()
}
