// Package agentclient provides the agent-side outbound gRPC client: it
// normalizes endpoint spellings from config into gRPC targets and assembles
// strict TLS from the CA / client cert / key trio.
//
// The design is fail-closed: missing cert material, an untrusted peer, or an
// unknown scheme always errors; it never degrades to plaintext or guesses
// "which address was probably meant".
package agentclient

import (
	"errors"
	"fmt"
	"strings"
)

// Endpoint normalizes the control-plane spelling from config into a gRPC target.
//
// Normalization rules (all fail-closed, never "guess one"):
//   - bare host:port is returned as-is;
//   - https://host:port drops the scheme and returns host:port;
//   - a custom gRPC target with :// but empty authority (passthrough:///bufnet)
//     is returned as-is -- in-memory links and local debugging rely on it;
//   - everything else (empty string, non-https scheme with non-empty authority)
//     errors; never degrade to plaintext.
func Endpoint(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("agentclient: Endpoint: 地址为空")
	}
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok {
		return raw, nil
	}
	if scheme == "https" {
		if rest == "" {
			return "", fmt.Errorf("agentclient: Endpoint: %q 的 host:port 为空", raw)
		}
		return rest, nil
	}
	if strings.HasPrefix(rest, "/") {
		// The empty-authority form of a custom gRPC target: pass through unchanged to the resolver.
		return raw, nil
	}
	return "", fmt.Errorf("agentclient: Endpoint: 不支持的 scheme %q(只接受 https 或裸 host:port)", scheme)
}
