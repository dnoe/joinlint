package spec

import (
	"errors"
	"strings"
	"testing"

	"github.com/dnoe/joinlint/pkg/ir"
)

func TestNormalizeYAMLJSONAndJSONCEdgeCases(t *testing.T) {
	// 1. Same-indent YAML sequences under mapping key (regression test)
	sameIndentYAML := `
name: test-barrier
key:
  normalize:
  - trim
  - upper
slots:
  a:
    required: true
  b:
    required: true
`
	canon, err := NormalizeToJSON([]byte(sameIndentYAML))
	if err != nil {
		t.Fatalf("same-indent YAML sequence failed: %v", err)
	}
	v, err := ir.DecodeJSON(canon)
	if err != nil {
		t.Fatal(err)
	}
	kv, _ := v.Get("key")
	nv, _ := kv.Get("normalize")
	if nv.Kind != ir.KindArray || len(nv.Arr) != 2 || nv.Arr[0].Str != "trim" || nv.Arr[1].Str != "upper" {
		t.Fatalf("unexpected normalize array: %+v", nv)
	}

	// 2. Unquoted apostrophe + inline comment stripping
	apostropheYAML := `
name: Buyer's PO # inline comment
desc: 'It''s # kept' # strip this comment
escaped: "https:\/\/example.com\/hook"
leadzero: 004821
plusone: +12
dotfive: .5
`
	canon2, err := NormalizeToJSON([]byte(apostropheYAML))
	if err != nil {
		t.Fatalf("apostrophe/escape YAML failed: %v", err)
	}
	v2, err := ir.DecodeJSON(canon2)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := v2.Get("name"); n.Str != "Buyer's PO" {
		t.Fatalf("got name=%q, want Buyer's PO", n.Str)
	}
	if d, _ := v2.Get("desc"); d.Str != "It's # kept" {
		t.Fatalf("got desc=%q, want It's # kept", d.Str)
	}
	if e, _ := v2.Get("escaped"); e.Str != "https://example.com/hook" {
		t.Fatalf("got escaped=%q", e.Str)
	}
	if lz, _ := v2.Get("leadzero"); lz.Kind != ir.KindString || lz.Str != "004821" {
		t.Fatalf("leading-zero string corrupted: %+v", lz)
	}
	if p, _ := v2.Get("plusone"); p.Kind != ir.KindString || p.Str != "+12" {
		t.Fatalf("+12 must stay KindString, got %+v", p)
	}
	if df, _ := v2.Get("dotfive"); df.Kind != ir.KindString || df.Str != ".5" {
		t.Fatalf(".5 must stay KindString, got %+v", df)
	}

	// 3. Unterminated JSONC block comment and malformed /*/ rejected
	for _, bad := range []string{
		`{"a":1} /* unterminated`,
		`/*/ {"a":1}`,
		"name: \"\nunclosed",
		"name: 'a' 'b'",
		"name:\n\tbad: tab",
	} {
		if _, err := NormalizeToJSON([]byte(bad)); !errors.Is(err, ErrInvalidSpec) {
			t.Fatalf("expected ErrInvalidSpec for %q, got %v", bad, err)
		}
	}

	// 4. JSONC comments + trailing commas round-trip cleanly
	jsonc := `{
		// line comment
		"name": "ok", /* block comment */
		# hash comment
		"arr": [1, 2, ],
	}`
	cj, err := NormalizeToJSON([]byte(jsonc))
	if err != nil {
		t.Fatalf("JSONC failed: %v", err)
	}
	if !strings.Contains(string(cj), `"arr":[1,2]`) {
		t.Fatalf("unexpected JSONC canonical output: %s", cj)
	}
}
