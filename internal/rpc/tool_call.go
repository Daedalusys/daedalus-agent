// tool_call.go implements the ListTools / CallTool read-only tool-call RPCs.
//
// The handler only does protocol mapping and auditing: the allowlist and ReadOnlyHint
// gates live in internal/toolcall, so this layer does not re-implement policy or validate
// arguments for the plugin — arguments pass through verbatim and the plugin's own shellpolicy / pathguard still apply.
//
// Audit outcomes follow the repo's existing vocabulary: success `ok`; admission denial
// `refused: <reason>`; execution failure `<kind>: <detail>` (kind is list_failed /
// plugin_unavailable / policy_unavailable / tool_failed).
package rpc

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"

	"github.com/Daedalusys/daedalus-agent/internal/audit"
	"github.com/Daedalusys/daedalus-agent/internal/toolcall"
)

// Audit tool names. List and call are separate so control plane / ops can filter by them directly.
const (
	auditToolCallListTools = "tool_call_list_tools"
	auditToolCall          = "tool_call"
)

// auditIdentityToolCall marks these events as initiated by control-plane remote calls, not local operations.
const auditIdentityToolCall = "control-plane"

// ListTools returns tools on the node that are both allowlisted and self-report read-only.
//
// When the tool-call surface is not configured (ToolCaller == nil), return an empty tool set rather than an error:
// a node with no remote surface is a normal shape, the RPC succeeds and audit records success too (with reason
// to distinguish "empty allowlist" from "incomplete list").
func (s *agentService) ListTools(ctx context.Context, _ *agentv1.ListToolsRequest) (*agentv1.ListToolsResponse, error) {
	if s.toolCaller == nil {
		seq := s.recordToolCallEvent(auditToolCallListTools, "ok", map[string]string{
			"count":  "0",
			"reason": "no_remote_surface",
		})
		return &agentv1.ListToolsResponse{AuditSeq: seq}, nil
	}

	result, err := s.toolCaller.ListTools(ctx)
	if err != nil {
		args := map[string]string{
			"skipped": strconv.Itoa(result.SkippedPlugins),
		}
		if errors.Is(err, toolcall.ErrPolicyUnavailable) {
			args["reason"] = "policy_unavailable"
			s.recordToolCallEvent(auditToolCallListTools, fmt.Sprintf("policy_unavailable: %v", err), args)
			log.Printf("agent: ListTools 策略不可用: %v", err)
			return nil, status.Error(codes.FailedPrecondition, "节点远程工具白名单不可用")
		}
		args["reason"] = "list_failed"
		s.recordToolCallEvent(auditToolCallListTools, fmt.Sprintf("list_failed: %v", err), args)
		log.Printf("agent: ListTools failed: %v", err)
		return nil, status.Error(codes.Unavailable, "列出节点工具失败")
	}

	out := make([]*agentv1.ToolDescriptor, 0, len(result.Tools))
	for _, tool := range result.Tools {
		out = append(out, &agentv1.ToolDescriptor{
			PluginId:        tool.PluginID,
			ToolName:        tool.Name,
			Description:     tool.Description,
			InputSchemaJson: tool.InputSchemaJSON,
			ReadOnly:        tool.ReadOnly,
		})
	}
	seq := s.recordToolCallEvent(auditToolCallListTools, "ok", map[string]string{
		"count":   strconv.Itoa(len(out)),
		"skipped": strconv.Itoa(result.SkippedPlugins),
	})
	return &agentv1.ListToolsResponse{Tools: out, AuditSeq: seq}, nil
}

// CallTool remotely invokes a read-only tool. Every call (including denials) writes an audit record.
//
// Error codes map one-to-one to the control plane's classification contract:
//   - FailedPrecondition: the node has no tool-call surface, or the policy file cannot currently be read;
//   - PermissionDenied: allowlist or read-only check failed;
//   - Unavailable: plugin process cannot start / protocol failure (the node cannot reach the plugin).
//
// A business error self-reported by the plugin is not an RPC error: it is returned as-is in IsError and the
// original evidence text stays in ContentJson.
func (s *agentService) CallTool(ctx context.Context, req *agentv1.CallToolRequest) (*agentv1.CallToolResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "请求不能为空")
	}
	args := map[string]string{
		"plugin_id": req.GetPluginId(),
		"tool_name": req.GetToolName(),
	}

	if s.toolCaller == nil {
		args["reason"] = "no_remote_surface"
		s.recordToolCallEvent(auditToolCall, "refused: no_remote_surface", args)
		return nil, status.Error(codes.FailedPrecondition, "节点未配置只读工具调用面")
	}

	res, err := s.toolCaller.CallTool(ctx, req.GetPluginId(), req.GetToolName(), req.GetArgumentsJson())
	if errors.Is(err, toolcall.ErrPolicyUnavailable) {
		args["reason"] = "policy_unavailable"
		s.recordToolCallEvent(auditToolCall, "refused: policy_unavailable", args)
		log.Printf("agent: CallTool 策略不可用: %v", err)
		return nil, status.Error(codes.FailedPrecondition, "节点远程工具白名单不可用")
	}
	if errors.Is(err, toolcall.ErrDenied) {
		reason := string(toolcall.DenyReasonOf(err))
		if reason == "" {
			reason = "denied"
		}
		args["reason"] = reason
		s.recordToolCallEvent(auditToolCall, "refused: "+reason, args)
		return nil, status.Error(codes.PermissionDenied, "工具调用被拒: "+reason)
	}
	if err != nil {
		args["reason"] = "plugin_unavailable"
		s.recordToolCallEvent(auditToolCall, fmt.Sprintf("plugin_unavailable: %v", err), args)
		log.Printf("agent: CallTool %s/%s failed: %v", req.GetPluginId(), req.GetToolName(), err)
		return nil, status.Error(codes.Unavailable, "调用节点工具失败")
	}

	if res.IsError {
		outcome := "tool_failed"
		if res.ErrorMessage != "" {
			outcome = fmt.Sprintf("tool_failed: %s", res.ErrorMessage)
		}
		seq := s.recordToolCallEvent(auditToolCall, outcome, args)
		return &agentv1.CallToolResponse{
			IsError:      true,
			ContentJson:  res.ContentJSON,
			ErrorMessage: res.ErrorMessage,
			AuditSeq:     seq,
		}, nil
	}
	seq := s.recordToolCallEvent(auditToolCall, "ok", args)
	return &agentv1.CallToolResponse{
		IsError:     false,
		ContentJson: res.ContentJSON,
		AuditSeq:    seq,
	}, nil
}

// recordToolCallEvent writes one remote tool call into the per-process hash chain and returns the new seq.
//
// When audit is nil (tests or unconfigured chain) it returns 0; a chain write failure only logs and never
// changes the RPC's outward result — consistent with existing handlers.
func (s *agentService) recordToolCallEvent(tool, outcome string, args map[string]string) uint64 {
	if s.audit == nil {
		return 0
	}
	seq, err := s.audit.Log(audit.Event{
		Identity: auditIdentityToolCall,
		Tool:     tool,
		Args:     args,
		Outcome:  outcome,
	})
	if err != nil {
		log.Printf("agent: audit log (%s) failed: %v", tool, err)
		return 0
	}
	return seq
}
