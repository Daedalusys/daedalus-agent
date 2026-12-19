package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"
	"github.com/Daedalusys/daedalus-sdk/sysinfo"

	"github.com/Daedalusys/daedalus-agent/internal/agentclient"
	"github.com/Daedalusys/daedalus-agent/internal/audit"
	"github.com/Daedalusys/daedalus-agent/internal/cert"
	"github.com/Daedalusys/daedalus-agent/internal/config"
)

// dialClient is the dial injection seam: tests replace it to drive whole
// subcommand paths without touching cert files, and to assert that usage
// errors never dial at all.
var dialClient = agentclient.DialFromConfig

// clientConfig loads the config, applies the --addr override, and normalizes
// the address into a gRPC target. --addr is the operator's only way to point
// the client at the endpoint that is actually serving.
func clientConfig(cmd *cobra.Command, cfgPath string) (*config.Config, error) {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	if addr, err := cmd.Flags().GetString("addr"); err == nil && addr != "" {
		cfg.ControlPlaneAddr = addr
	}
	target, err := agentclient.Endpoint(cfg.ControlPlaneAddr)
	if err != nil {
		return nil, fmt.Errorf("--addr/control_plane_addr: %w", err)
	}
	cfg.ControlPlaneAddr = target
	return cfg, nil
}

// printProtoJSON prints indented JSON with proto field names: operators read
// the wire field names, not protojson's default lowerCamelCase.
//
// Indentation is applied via encoding/json rather than protojson's Multiline:
// protojson deliberately inserts a random extra space after colons, making the
// byte output unstable across the same response, so ops scripts cannot assert
// on fixed text. Reformatted output only touches whitespace, not field names
// or value representation.
func printProtoJSON(w io.Writer, msg proto.Message) error {
	compact, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(msg)
	if err != nil {
		return fmt.Errorf("序列化响应失败: %w", err)
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, compact, "", "  "); err != nil {
		return fmt.Errorf("序列化响应失败: %w", err)
	}
	_, err = fmt.Fprintln(w, pretty.String())
	return err
}

// clientCallContext bounds each RPC so a command never hangs on an unreachable peer.
func clientCallContext(cmd *cobra.Command) (context.Context, context.CancelFunc) {
	return context.WithTimeout(cmd.Context(), agentclient.DefaultCallTimeout)
}

// wrapPeerError turns "peer has no such service" into an actionable operator
// error: names the address and points at --addr. Other RPC errors only get an
// address prefix so the original gRPC status code stays distinguishable.
func wrapPeerError(cmd, addr string, err error) error {
	if status.Code(err) == codes.Unimplemented {
		return fmt.Errorf("%s: 对端 %s 未提供 AgentService(可能不是控制面/agent 端点);"+
			"用 --addr 指向实际在服务的端点: %w", cmd, addr, err)
	}
	return fmt.Errorf("%s: 调用 %s 失败: %w", cmd, addr, err)
}

// riskClassFromFlag maps the CLI risk class to the proto enum. The value set
// is deliberately closed: typos or wrong case are usage errors because the
// risk class decides the approval gate and must not be guessed.
func riskClassFromFlag(s string) (agentv1.RiskClass, error) {
	switch s {
	case "low":
		return agentv1.RiskClass_RISK_CLASS_LOW, nil
	case "high":
		return agentv1.RiskClass_RISK_CLASS_HIGH, nil
	default:
		return agentv1.RiskClass_RISK_CLASS_UNSPECIFIED, fmt.Errorf("--risk-class=%q: 只接受 low|high", s)
	}
}

// collectRegisterRequest builds the Register request. Identity fields all come
// from this host: version from the ldflags-injected binary version, fingerprint
// from the current client cert, resume point from the local audit chain.
func collectRegisterRequest(cfg *config.Config) (*agentv1.RegisterRequest, error) {
	fingerprint, err := cert.FingerprintFromFile(cfg.CertPath)
	if err != nil {
		return nil, fmt.Errorf("读取 cert 指纹: %w", err)
	}
	store, err := audit.New(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("打开审计链: %w", err)
	}
	_, lastSeq, err := store.Since(0)
	if err != nil {
		return nil, fmt.Errorf("读取审计链 seq: %w", err)
	}
	return &agentv1.RegisterRequest{
		AgentId:         cfg.AgentID,
		AgentVersion:    version,
		OsInfo:          collectOsInfo(),
		CertFingerprint: fingerprint,
		LastAuditSeq:    lastSeq,
	}, nil
}

// collectOsInfo gathers the self-reported OS fields. Any probe failure leaves
// that field empty: Register availability must not be blocked by a missing
// /etc/os-release, and the control plane accepts empty fields.
func collectOsInfo() *agentv1.OsInfo {
	release := sysinfo.NewService(nil, "", nil).OSRelease()
	distro, _ := release["NAME"].(string)
	versionID, _ := release["VERSION_ID"].(string)
	var kernel string
	if raw, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		kernel = strings.TrimSpace(string(raw))
	}
	hostname, _ := os.Hostname()
	return &agentv1.OsInfo{
		Distro:   distro,
		Version:  versionID,
		Kernel:   kernel,
		Arch:     runtime.GOARCH,
		Hostname: hostname,
	}
}
