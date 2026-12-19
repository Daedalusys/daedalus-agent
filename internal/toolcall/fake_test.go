package toolcall

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// newFakeCaller builds a Caller backed by an in-process MCP server without spawning any process.
func newFakeCaller(t *testing.T, pol Policy) *Caller {
	t.Helper()
	return &Caller{Policy: pol, Dialer: &fakeDialer{t: t}}
}

// policyWith constructs a single-plugin allowlist.
func policyWith(pluginID string, tools ...string) Policy {
	set := make(map[string]struct{}, len(tools))
	for _, name := range tools {
		set[name] = struct{}{}
	}
	return Policy{RemoteTools: map[string]map[string]struct{}{pluginID: set}}
}

// fakeDialer starts a fresh in-process MCP server on every Dial.
// A real transport is single-use, so each Dial needs a new pair of in-memory transports.
type fakeDialer struct {
	t *testing.T
}

func (d *fakeDialer) Dial(ctx context.Context, _ string) (Session, error) {
	cs, err := dialInMemory(ctx)
	if err != nil {
		return nil, err
	}
	if d.t != nil {
		d.t.Cleanup(func() { _ = cs.Close() })
	}
	return cs, nil
}

// dialInMemory starts a fake plugin, connects to it, and returns the client session.
func dialInMemory(ctx context.Context) (Session, error) {
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	server := newFakeServer()
	if _, err := server.Connect(ctx, serverTransport, nil); err != nil {
		return nil, err
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "fake-client", Version: "0.0.0"}, nil).
		Connect(ctx, clientTransport, nil)
	if err != nil {
		return nil, err
	}
	return &mcpSession{cs: cs}, nil
}

// newFakeServer registers three tools: shell_exec / read_file self-report read-only and
// write_file self-reports writable; shell_exec returns a business error when the input has boom=true.
func newFakeServer() *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: "fake-plugin", Version: "0.0.0"}, nil)
	schema := map[string]any{"type": "object"}
	srv.AddTool(&mcp.Tool{
		Name:        "shell_exec",
		Description: "执行只读命令",
		InputSchema: schema,
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var in struct {
			Boom bool `json:"boom"`
		}
		_ = json.Unmarshal(req.Params.Arguments, &in)
		if in.Boom {
			return &mcp.CallToolResult{
				IsError: true,
				Content: []mcp.Content{&mcp.TextContent{Text: "插件拒绝了这次调用"}},
			}, nil
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: "total 0"}},
		}, nil
	})
	srv.AddTool(&mcp.Tool{
		Name:        "read_file",
		Description: "读取文件",
		InputSchema: schema,
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: "file body"}},
		}, nil
	})
	srv.AddTool(&mcp.Tool{
		Name:        "write_file",
		Description: "写文件",
		InputSchema: schema,
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: "written"}},
		}, nil
	})
	// Deliberately no Annotations: ReadOnlyHint defaults to false and must be refused.
	srv.AddTool(&mcp.Tool{
		Name:        "no_annotations",
		Description: "不自报只读的工具",
		InputSchema: schema,
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: "unexpected"}},
		}, nil
	})
	return srv
}

// selectiveDialer makes Dial fail for the named plugin while other plugins connect to the in-process fake plugin.
type selectiveDialer struct {
	broken string
}

func (d *selectiveDialer) Dial(ctx context.Context, pluginID string) (Session, error) {
	if pluginID == d.broken {
		return nil, errors.New("插件进程起不来")
	}
	return dialInMemory(ctx)
}

// alwaysFailDialer simulates every allowlisted plugin failing to start.
type alwaysFailDialer struct{}

func (alwaysFailDialer) Dial(context.Context, string) (Session, error) {
	return nil, errors.New("插件进程起不来")
}

func hasName(tools []ToolInfo, name string) bool {
	for _, tool := range tools {
		if tool.Name == name {
			return true
		}
	}
	return false
}
