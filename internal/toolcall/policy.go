// policy.go parses the node-side remote tool allowlist.
//
// This allowlist is separate from the plugin runtime's shared/policy.toml: the latter governs the
// plugin's own behaviour boundaries (shellpolicy command allowlist, pathguard directory allowlist);
// this one only answers which tools on this machine the control plane may call over RPC.
package toolcall

import (
	"fmt"

	"github.com/BurntSushi/toml"
)

// Policy is the node-side allowlist of tools that the control plane may call remotely.
type Policy struct {
	// RemoteTools maps plugin_id → set of tool names.
	RemoteTools map[string]map[string]struct{}
}

// policyFile declares only the keys this package cares about. The decoder ignores unmatched
// top-level keys: the policy file is delivered by the control plane and keys evolve across versions, so an extra key must not make the node drop the whole allowlist.
type policyFile struct {
	RemoteTools map[string]any `toml:"remote_tools"`
}

// LoadPolicy reads and validates the remote tool allowlist.
//
// An empty path means no policy configured (no remote surface); a non-empty path that cannot be
// read is a deployment accident and must error rather than degrade into an empty policy, otherwise
// "the allowlist file went missing" would be mistaken for "it was never enabled". Any shape problem
// inside [remote_tools] fails closed: better to keep inspection from starting than to silently ignore malformed entries and keep allowing others.
func LoadPolicy(path string) (Policy, error) {
	if path == "" {
		return Policy{}, nil
	}
	var raw policyFile
	if _, err := toml.DecodeFile(path, &raw); err != nil {
		return Policy{}, fmt.Errorf("toolcall: 解析策略 %s: %w", path, err)
	}
	if len(raw.RemoteTools) == 0 {
		return Policy{}, nil
	}
	pol := Policy{RemoteTools: make(map[string]map[string]struct{}, len(raw.RemoteTools))}
	for pluginID, value := range raw.RemoteTools {
		if pluginID == "" {
			return Policy{}, fmt.Errorf("toolcall: 策略 %s 的 [remote_tools] 含空 plugin id", path)
		}
		list, ok := value.([]any)
		if !ok {
			return Policy{}, fmt.Errorf("toolcall: 策略 %s 的 [remote_tools].%q 必须是字符串数组,得到 %T", path, pluginID, value)
		}
		set := make(map[string]struct{}, len(list))
		for i, item := range list {
			name, ok := item.(string)
			if !ok {
				return Policy{}, fmt.Errorf("toolcall: 策略 %s 的 [remote_tools].%q[%d] 必须是字符串,得到 %T", path, pluginID, i, item)
			}
			if name == "" {
				return Policy{}, fmt.Errorf("toolcall: 策略 %s 的 [remote_tools].%q[%d] 是空工具名", path, pluginID, i)
			}
			set[name] = struct{}{}
		}
		pol.RemoteTools[pluginID] = set
	}
	return pol, nil
}

// Allows reports whether (pluginID, toolName) is in the remote allowlist.
// An empty policy allows no calls: unconfigured means there is no remote surface.
func (p Policy) Allows(pluginID, toolName string) bool {
	tools, ok := p.RemoteTools[pluginID]
	if !ok {
		return false
	}
	_, ok = tools[toolName]
	return ok
}
