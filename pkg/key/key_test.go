package key

import "testing"

func TestNormalizeCrossProtocolPOKeys(t *testing.T) {
	norm, err := Compile([]any{
		"trim",
		"upper",
		map[string]any{"strip_prefix": "PO-"},
		map[string]any{"strip_chars": "- "},
		"strip_leading_zeros",
	})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	inputs := []string{" PO-004821 ", "po-4821", "00004821", "PO-00-4821"}
	for _, in := range inputs {
		got, err := norm.Normalize(in)
		if err != nil {
			t.Fatalf("Normalize(%q) error: %v", in, err)
		}
		if got != "4821" {
			t.Fatalf("Normalize(%q) = %q, want 4821", in, got)
		}
	}
	if got, err := norm.Normalize("0000"); err != nil || got != "0" {
		t.Fatalf("Normalize(0000) = %q err=%v, want 0", got, err)
	}
	if _, err := norm.Normalize("PO-"); err == nil {
		t.Fatalf("expected error on key emptying after prefix strip")
	}
}

func TestRegexExtractAndBounds(t *testing.T) {
	norm, err := Compile([]any{
		"trim",
		"upper",
		map[string]any{"regex_extract": `^(?:ORD|PO)?[-#]?([A-Z0-9]+)$`},
		"strip_leading_zeros",
	})
	if err != nil {
		t.Fatalf("Compile regex_extract failed: %v", err)
	}
	got, err := norm.Normalize("ord#00991A")
	if err != nil || got != "991A" {
		t.Fatalf("Normalize(ord#00991A) = %q err=%v, want 991A", got, err)
	}
	if _, err := norm.Normalize("PO-123\r\nEvil: 1"); err == nil {
		t.Fatalf("expected control char rejection")
	}
}
