package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPAllToolsErrorsAndIDValidation(t *testing.T) {
	specBytes, err := os.ReadFile(filepath.Join("..", "..", "examples", "procure-to-pay-3way.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	tl := "steps:\n  - at: \"0m\"\n    op: ingest\n    slot: po\n    body: {\"order_id\":\"PO-1\",\"total_amount\":\"10.00\",\"total_qty\":1}\n"

	mkReq := func(id any, method string, params any) string {
		b, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  method,
			"params":  params,
		})
		return string(b)
	}

	lines := []string{
		// ping
		mkReq("p1", "ping", map[string]any{}),
		// valid validate
		mkReq(1, "tools/call", map[string]any{
			"name":      "joinlint_validate",
			"arguments": map[string]any{"barrier": string(specBytes), "require_target_url": true},
		}),
		// invalid type for require_target_url MUST return isError: true (not silently pass)
		mkReq(2, "tools/call", map[string]any{
			"name":      "joinlint_validate",
			"arguments": map[string]any{"barrier": string(specBytes), "require_target_url": "not-a-bool"},
		}),
		// missing keys on key_test MUST return isError: true
		mkReq(3, "tools/call", map[string]any{
			"name":      "joinlint_key_test",
			"arguments": map[string]any{"barrier": string(specBytes)},
		}),
		// valid key_test
		mkReq(4, "tools/call", map[string]any{
			"name":      "joinlint_key_test",
			"arguments": map[string]any{"barrier": string(specBytes), "keys": []string{"PO-0042", "0042"}},
		}),
		// valid sim
		mkReq(5, "tools/call", map[string]any{
			"name":      "joinlint_sim",
			"arguments": map[string]any{"barrier": string(specBytes), "timeline": tl},
		}),
		// invalid id type ({})
		`{"jsonrpc":"2.0","id":{},"method":"ping","params":{}}`,
		// notification (no id -> zero response lines)
		`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`,
		// unknown method -> -32601
		mkReq(6, "unknown/method", map[string]any{}),
	}

	var out bytes.Buffer
	if err := serveMCP(strings.NewReader(strings.Join(lines, "\n")+"\n"), &out); err != nil {
		t.Fatalf("serveMCP err: %v", err)
	}
	outLines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(outLines) != 8 {
		t.Fatalf("expected 8 response lines (notification suppressed), got %d:\n%s", len(outLines), out.String())
	}

	checkErr := func(idx int, wantErr bool) {
		t.Helper()
		var resp struct {
			Result struct {
				IsError bool `json:"isError"`
			} `json:"result"`
		}
		if err := json.Unmarshal([]byte(outLines[idx]), &resp); err != nil {
			t.Fatalf("line %d unmarshal: %v", idx, err)
		}
		if resp.Result.IsError != wantErr {
			t.Fatalf("line %d isError=%v, want %v; line=%s", idx, resp.Result.IsError, wantErr, outLines[idx])
		}
	}
	checkErr(1, false)
	checkErr(2, true)
	checkErr(3, true)
	checkErr(4, false)
	checkErr(5, false)

	var badID rpcResponse
	_ = json.Unmarshal([]byte(outLines[6]), &badID)
	if badID.Error == nil || badID.Error.Code != -32600 {
		t.Fatalf("expected -32600 for object id, got %s", outLines[6])
	}
	var unkMethod rpcResponse
	_ = json.Unmarshal([]byte(outLines[7]), &unkMethod)
	if unkMethod.Error == nil || unkMethod.Error.Code != -32601 {
		t.Fatalf("expected -32601 for unknown method, got %s", outLines[7])
	}
}

func TestMCPOversizedLineDrainedAndCLIPlanJSON(t *testing.T) {
	// NIT-884: >2 MiB line returns -32600 without killing serveMCP; subsequent ping succeeds.
	huge := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"pad":"` + strings.Repeat("x", maxMCPMessageBytes+1024) + `"}}` + "\n"
	followUp := `{"jsonrpc":"2.0","id":2,"method":"ping","params":{}}` + "\n"
	var out bytes.Buffer
	if err := serveMCP(strings.NewReader(huge+followUp), &out); err != nil {
		t.Fatalf("serveMCP exited on oversized line: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 responses, got %d: %s", len(lines), out.String())
	}
	var errResp rpcResponse
	_ = json.Unmarshal([]byte(lines[0]), &errResp)
	if errResp.Error == nil || errResp.Error.Code != -32600 {
		t.Fatalf("expected -32600 for >2MiB line, got %s", lines[0])
	}
	var okResp rpcResponse
	_ = json.Unmarshal([]byte(lines[1]), &okResp)
	if okResp.Error != nil || string(okResp.ID) != "2" {
		t.Fatalf("expected follow-up ping id=2 success, got %s", lines[1])
	}

	// NIT-884: runValidate --plan sandbox --json rejects example 3-way spec (reconcile/many) on stdout JSON.
	specPath := filepath.Join("..", "..", "examples", "procure-to-pay-3way.yaml")
	var vOut, vErr bytes.Buffer
	code := run([]string{"validate", "--plan", "sandbox", "--json", specPath}, nil, &vOut, &vErr)
	if code == 0 {
		t.Fatalf("expected non-zero exit for sandbox plan on 3-way spec")
	}
	var parsed map[string]any
	if err := json.Unmarshal(vOut.Bytes(), &parsed); err != nil || parsed["valid"] != false {
		t.Fatalf("expected valid:false JSON on stdout, got %q err=%v", vOut.String(), err)
	}
}
