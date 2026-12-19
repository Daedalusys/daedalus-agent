package agentclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"

	"github.com/Daedalusys/daedalus-agent/internal/config"
)

// DefaultCallTimeout bounds a single RPC call. It lives on the call side, not
// the dial side: operator commands need a deterministic failure time, but the
// long-lived connection itself must not be bound by it.
const DefaultCallTimeout = 30 * time.Second

// dialContext is the dial injection seam. Tests replace it with bufconn to run
// a full mTLS handshake and round trip without a real listening port.
var dialContext = grpc.DialContext

// DialConfig is Dial's input. When ServerName is empty it is derived from
// Addr's host part; a custom gRPC target has no host:port form and must supply
// ServerName explicitly.
type DialConfig struct {
	Addr        string
	CertPath    string
	KeyPath     string
	CAPath      string
	ServerName  string
	CallTimeout time.Duration
}

// Dial assembles strict mTLS from cfg and returns an AgentService client and a
// close function.
//
// Every failure path returns nil client and nil closer: callers never need to
// reason about a "partial success".
func Dial(ctx context.Context, cfg DialConfig) (agentv1.AgentServiceClient, func() error, error) {
	target, err := Endpoint(cfg.Addr)
	if err != nil {
		return nil, nil, err
	}
	cfg.Addr = target
	tlsCfg, err := tlsConfigFor(cfg)
	if err != nil {
		return nil, nil, err
	}
	conn, err := dialContext(ctx, cfg.Addr, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	if err != nil {
		return nil, nil, fmt.Errorf("agentclient: 连接 %s 失败: %w", cfg.Addr, err)
	}
	return agentv1.NewAgentServiceClient(conn), conn.Close, nil
}

// DialFromConfig turns config into DialConfig.
//
// If any of the three cert pieces is empty it refuses: production and ops use
// the same path, so it must not degrade to "plaintext in dev mode" -- one
// missing config field would turn a debug command into plaintext RPC.
func DialFromConfig(cfg *config.Config) (agentv1.AgentServiceClient, func() error, error) {
	if cfg == nil {
		return nil, nil, errors.New("agentclient: DialFromConfig: nil 配置")
	}
	var missing []string
	if cfg.CAPath == "" {
		missing = append(missing, "ca_path")
	}
	if cfg.CertPath == "" {
		missing = append(missing, "cert_path")
	}
	if cfg.KeyPath == "" {
		missing = append(missing, "key_path")
	}
	if len(missing) > 0 {
		return nil, nil, fmt.Errorf("agentclient: 缺证书路径 %v:拒绝无 mTLS 建连(fail-closed)", missing)
	}
	return Dial(context.Background(), DialConfig{
		Addr:        cfg.ControlPlaneAddr,
		CertPath:    cfg.CertPath,
		KeyPath:     cfg.KeyPath,
		CAPath:      cfg.CAPath,
		CallTimeout: DefaultCallTimeout,
	})
}

// tlsConfigFor builds the client TLS config.
//
// The three non-empty checks run before any I/O: report the missing field by
// name rather than letting os.ReadFile("")'s "no such file or directory" mask
// a config error. InsecureSkipVerify stays zero -- the peer must be verified
// by the CA, and the client cert must be required by the peer.
func tlsConfigFor(cfg DialConfig) (*tls.Config, error) {
	var missing []string
	if cfg.CAPath == "" {
		missing = append(missing, "CAPath")
	}
	if cfg.CertPath == "" {
		missing = append(missing, "CertPath")
	}
	if cfg.KeyPath == "" {
		missing = append(missing, "KeyPath")
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("agentclient: 缺证书材料 %v:拒绝无 mTLS 建连", missing)
	}

	caPEM, err := os.ReadFile(cfg.CAPath)
	if err != nil {
		return nil, fmt.Errorf("agentclient: 读 CA %s 失败: %w", cfg.CAPath, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("agentclient: CA %s 不含可用证书", cfg.CAPath)
	}
	clientCert, err := tls.LoadX509KeyPair(cfg.CertPath, cfg.KeyPath)
	if err != nil {
		return nil, fmt.Errorf("agentclient: 加载客户端证书 %s / %s 失败: %w", cfg.CertPath, cfg.KeyPath, err)
	}

	serverName := cfg.ServerName
	if serverName == "" {
		host, _, err := net.SplitHostPort(cfg.Addr)
		if err != nil {
			return nil, fmt.Errorf("agentclient: Addr %q 无 host:port(自定义 target 需显式 ServerName)", cfg.Addr)
		}
		serverName = host
	}

	return &tls.Config{
		Certificates: []tls.Certificate{clientCert},
		RootCAs:      pool,
		ServerName:   serverName,
		MinVersion:   tls.VersionTLS12,
	}, nil
}
