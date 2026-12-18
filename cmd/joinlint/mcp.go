package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/dnoe/joinlint/pkg/barrier"
)

const maxMCPMessageBytes = 2 * 1024 * 1024

var errMCPRequestTooLarge = errors.New("request too large")

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func newMCPResult(id json.RawMessage, res any) rpcResponse {
	raw, _ := json.Marshal(res)
	if len(raw) == 0 {
		raw = []byte("null")
	}
	return rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  json.RawMessage(raw),
	}
}

func readBoundedLine(br *bufio.Reader, limit int) ([]byte, error) {
	var buf []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(buf)+len(frag) > limit {
			// Drain remaining bytes until newline or EOF so the stdio MCP server stays alive.
			if errors.Is(err, bufio.ErrBufferFull) {
				for errors.Is(err, bufio.ErrBufferFull) {
					_, err = br.ReadSlice('\n')
				}
			}
			if err != nil && !errors.Is(err, io.EOF) {
				return nil, err
			}
			return nil, errMCPRequestTooLarge
		}
		buf = append(buf, frag...)
		if err == nil {
			return buf, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			if len(buf) == 0 {
				return nil, io.EOF
			}
			return buf, nil
		}
		return nil, err
	}
}

func serveMCP(r io.Reader, w io.Writer) error {
	br := bufio.NewReaderSize(r, 64*1024)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)

	for {
		rawLine, err := readBoundedLine(br, maxMCPMessageBytes)
		if errors.Is(err, errMCPRequestTooLarge) {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32600, Message: "request too large (exceeds 2 MiB)"},
			})
			continue
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		line := strings.TrimSpace(string(rawLine))
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "parse error"},
			})
			continue
		}
		idTrimmed := bytes.TrimSpace(req.ID)
		if len(idTrimmed) == 0 {
			continue
		}
		if bytes.Equal(idTrimmed, []byte("null")) {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32600, Message: "invalid request: id must not be null"},
			})
			continue
		}
		if !isValidJSONRPCID(idTrimmed) {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32600, Message: "invalid request: id must be string or number"},
			})
			continue
		}
		if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32600, Message: "invalid request"},
			})
			continue
		}
		if err := enc.Encode(handleMCPRequest(req)); err != nil {
			return err
		}
	}
}

func handleMCPRequest(req rpcRequest) rpcResponse {
	switch req.Method {
	case "ping":
		return newMCPResult(req.ID, map[string]any{})
	case "initialize":
		return newMCPResult(req.ID, map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities": map[string]any{
				"tools": map[string]any{},
			},
			"serverInfo": map[string]any{
				"name":    "joinlint",
				"version": Version,
			},
		})
	case "tools/list":
		return newMCPResult(req.ID, map[string]any{
			"tools": []map[string]any{
				{
					"name":        "joinlint_validate",
					"description": "Validate a JoinHook barrier specification (YAML, JSON, or JSONC) including slots, SLA timers, quorum logic, and zero-float reconcile checks.",
					"inputSchema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"barrier":            map[string]any{"type": "string", "description": "Barrier spec in YAML, JSON, or JSONC"},
							"plan":               map[string]any{"type": "string", "enum": []string{"sandbox", "pro", "scale", "unlimited"}, "description": "Optional JoinHook plan limits preset"},
							"require_target_url": map[string]any{"type": "boolean", "description": "Whether emit.target_url is required"},
						},
						"required": []string{"barrier"},
					},
				},
				{
					"name":        "joinlint_key_test",
					"description": "Test how raw correlation keys from multiple protocols normalize under a JoinHook barrier's key.normalize pipeline.",
					"inputSchema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"barrier": map[string]any{"type": "string", "description": "Barrier spec in YAML or JSON"},
							"keys":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Raw correlation keys to normalize"},
						},
						"required": []string{"barrier", "keys"},
					},
				},
				{
					"name":        "joinlint_sim",
					"description": "Run a deterministic virtual-clock simulation timeline against a JoinHook barrier spec (cross-protocol quorum, 3-way match, and SLA timeouts).",
					"inputSchema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"barrier":  map[string]any{"type": "string", "description": "Barrier spec in YAML or JSON"},
							"timeline": map[string]any{"type": "string", "description": "Timeline YAML or JSON containing steps"},
							"plan":     map[string]any{"type": "string", "enum": []string{"sandbox", "pro", "scale", "unlimited"}, "description": "Optional JoinHook plan limits preset"},
						},
						"required": []string{"barrier", "timeline"},
					},
				},
			},
		})
	case "tools/call":
		var params struct {
			Name      string                     `json:"name"`
			Arguments map[string]json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid tool arguments"}}
		}
		text, isErr := dispatchMCPTool(params.Name, params.Arguments)
		return newMCPResult(req.ID, map[string]any{
			"isError": isErr,
			"content": []map[string]any{
				{"type": "text", "text": text},
			},
		})
	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}
	}
}

func isValidJSONRPCID(id []byte) bool {
	if len(id) == 0 {
		return false
	}
	if id[0] == '"' {
		var s string
		return json.Unmarshal(id, &s) == nil
	}
	if id[0] == '-' || (id[0] >= '0' && id[0] <= '9') {
		var n json.Number
		dec := json.NewDecoder(bytes.NewReader(id))
		dec.UseNumber()
		if err := dec.Decode(&n); err != nil {
			return false
		}
		return dec.More() == false && n.String() != ""
	}
	return false
}

func dispatchMCPTool(name string, args map[string]json.RawMessage) (string, bool) {
	switch name {
	case "joinlint_validate":
		rawBarrier, ok := args["barrier"]
		if !ok {
			return "missing required argument: barrier", true
		}
		var barrierSrc string
		if err := json.Unmarshal(rawBarrier, &barrierSrc); err != nil {
			return fmt.Sprintf("invalid barrier argument: %v", err), true
		}
		var reqTarget bool
		if rawReq, ok := args["require_target_url"]; ok && len(bytes.TrimSpace(rawReq)) > 0 {
			if err := json.Unmarshal(rawReq, &reqTarget); err != nil {
				return fmt.Sprintf("invalid require_target_url argument: %v", err), true
			}
		}
		planName := "unlimited"
		if rawPlan, ok := args["plan"]; ok && len(bytes.TrimSpace(rawPlan)) > 0 {
			if err := json.Unmarshal(rawPlan, &planName); err != nil {
				return fmt.Sprintf("invalid plan argument: %v", err), true
			}
		}
		if strings.ToLower(strings.TrimSpace(planName)) != "" && strings.ToLower(strings.TrimSpace(planName)) != "unlimited" {
			reqTarget = true
		}
		lim, err := barrier.LimitsForPlan(planName, reqTarget)
		if err != nil {
			return err.Error(), true
		}
		cb, err := barrier.Compile([]byte(barrierSrc), lim)
		if err != nil {
			return err.Error(), true
		}
		b, _ := json.MarshalIndent(map[string]any{
			"valid":           true,
			"name":            cb.Name,
			"ttl_sec":         cb.TTLSec,
			"slots":           len(cb.Slots),
			"quorum_mode":     cb.QuorumMode,
			"reconcile_rules": len(cb.Reconcile),
		}, "", "  ")
		return string(b), false
	case "joinlint_key_test":
		rawBarrier, ok := args["barrier"]
		if !ok {
			return "missing required argument: barrier", true
		}
		var barrierSrc string
		if err := json.Unmarshal(rawBarrier, &barrierSrc); err != nil {
			return fmt.Sprintf("invalid barrier argument: %v", err), true
		}
		rawKeys, ok := args["keys"]
		if !ok {
			return "missing required argument: keys", true
		}
		var keys []string
		if err := json.Unmarshal(rawKeys, &keys); err != nil {
			return fmt.Sprintf("invalid keys argument: %v", err), true
		}
		cb, err := barrier.Compile([]byte(barrierSrc), barrier.UnlimitedLimits(false))
		if err != nil {
			return err.Error(), true
		}
		res := make([]map[string]string, 0, len(keys))
		for _, k := range keys {
			nk, err := cb.NormalizeKey(k)
			if err != nil {
				res = append(res, map[string]string{"raw": k, "error": err.Error()})
			} else {
				res = append(res, map[string]string{"raw": k, "normalized": nk})
			}
		}
		b, _ := json.MarshalIndent(res, "", "  ")
		return string(b), false
	case "joinlint_sim":
		rawBarrier, ok := args["barrier"]
		if !ok {
			return "missing required argument: barrier", true
		}
		var barrierSrc string
		if err := json.Unmarshal(rawBarrier, &barrierSrc); err != nil {
			return fmt.Sprintf("invalid barrier argument: %v", err), true
		}
		rawTL, ok := args["timeline"]
		if !ok {
			return "missing required argument: timeline", true
		}
		var timelineSrc string
		if err := json.Unmarshal(rawTL, &timelineSrc); err != nil {
			return fmt.Sprintf("invalid timeline argument: %v", err), true
		}
		planName := "unlimited"
		if rawPlan, ok := args["plan"]; ok && len(bytes.TrimSpace(rawPlan)) > 0 {
			if err := json.Unmarshal(rawPlan, &planName); err != nil {
				return fmt.Sprintf("invalid plan argument: %v", err), true
			}
		}
		lim, err := barrier.LimitsForPlan(planName, false)
		if err != nil {
			return err.Error(), true
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		rep, err := barrier.SimulateTimelineContext(ctx, []byte(barrierSrc), []byte(timelineSrc), lim)
		if err != nil {
			return err.Error(), true
		}
		b, _ := json.MarshalIndent(rep, "", "  ")
		return string(b), !rep.Passed
	default:
		return fmt.Sprintf("unknown tool: %s", name), true
	}
}
