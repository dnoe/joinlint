package key

import (
	"strings"
	"testing"
)

func FuzzKeyNormalize(f *testing.F) {
	seeds := []string{
		" PO-004821 ",
		"po-4821",
		"0000",
		"PO-",
		"PO-1\r\nEvil: 1",
		strings.Repeat("X", MaxKeyBytes+5),
		strings.Repeat("Y", 1030),
		"\x00",
	}
	for _, s := range seeds {
		f.Add(s, uint8(0))
	}

	pipelines := [][]*Normalizer{}
	p1, _ := Compile([]any{"trim", "upper", map[string]any{"strip_prefix": "PO-"}, "strip_leading_zeros"})
	p2, _ := Compile([]any{"lower", "collapse_whitespace", map[string]any{"strip_suffix": "-v1"}, map[string]any{"strip_chars": "_-"}})
	p3, _ := Compile([]any{"trim", map[string]any{"regex_extract": `([A-Za-z0-9]+)`}, "strip_leading_zeros"})
	_ = pipelines
	norms := []*Normalizer{p1, p2, p3}

	f.Fuzz(func(t *testing.T, raw string, idx uint8) {
		n := norms[int(idx)%len(norms)]
		out, err := n.Normalize(raw)
		if err != nil {
			return
		}
		if len(out) == 0 || len(out) > MaxKeyBytes {
			t.Fatalf("Normalize(%q) returned invalid len=%d: %q", raw, len(out), out)
		}
		if strings.ContainsAny(out, "\r\n\x00") {
			t.Fatalf("Normalize(%q) retained forbidden control chars: %q", raw, out)
		}
	})
}
