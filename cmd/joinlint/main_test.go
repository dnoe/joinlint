package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIValidateKeyTestSimAndMCP(t *testing.T) {
	specPath := filepath.Join("..", "..", "examples", "procure-to-pay-3way.yaml")
	suitePath := filepath.Join("..", "..", "examples", "procure-to-pay-suite.yaml")

	var out, errBuf bytes.Buffer
	if code := run([]string{"validate", specPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("validate failed (%d): %s %s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), `"valid": true`) {
		t.Fatalf("unexpected validate output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"key-test", "--expect-equal", "--json", specPath, "PO-004821", "004821", "po-4821"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("key-test failed (%d): %s %s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), `"all_equal": true`) {
		t.Fatalf("expected all_equal=true, got: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sim", "--json", suitePath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("sim failed (%d): %s %s", code, out.String(), errBuf.String())
	}
	var rep map[string]any
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || rep["passed"] != true {
		t.Fatalf("unexpected sim output: err=%v body=%s", err, out.String())
	}

	// MCP round-trip
	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}` + "\n")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"mcp"}, in, &out, &errBuf); code != 0 {
		t.Fatalf("mcp failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"joinlint_sim"`) || !strings.Contains(out.String(), `"joinlint_validate"`) {
		t.Fatalf("expected MCP tool catalog, got: %s", out.String())
	}
}
