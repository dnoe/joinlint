package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func FuzzServeMCP(f *testing.F) {
	seeds := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":"abc","method":"ping"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"joinlint_validate","arguments":{"barrier":"{}"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled"}`,
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":[],"method":"ping"}`,
		`{bad json`,
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, line string) {
		// Force single-line input semantics to test notification vs request invariants
		line = strings.ReplaceAll(strings.ReplaceAll(line, "\n", " "), "\r", " ")
		if strings.TrimSpace(line) == "" {
			return
		}
		var out bytes.Buffer
		if err := serveMCP(strings.NewReader(line+"\n"), &out); err != nil {
			t.Fatalf("serveMCP unexpected error: %v", err)
		}
		respBytes := bytes.TrimSpace(out.Bytes())
		if len(respBytes) == 0 {
			return
		}
		for _, rl := range bytes.Split(respBytes, []byte("\n")) {
			var resp rpcResponse
			if err := json.Unmarshal(rl, &resp); err != nil {
				t.Fatalf("serveMCP emitted invalid JSON: %v\n%s", err, rl)
			}
			if resp.JSONRPC != "2.0" {
				t.Fatalf("invalid jsonrpc version: %q", resp.JSONRPC)
			}
		}
	})
}
