package key

import (
	"errors"
	"strings"
	"testing"
)

func TestKeyAllOpsAndErrorSentinels(t *testing.T) {
	norm, err := Compile([]any{
		"lower",
		"collapse_whitespace",
		map[string]any{"strip_suffix": "-FINAL"},
		map[string]any{"strip_chars": "[]"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := norm.Normalize("  [ab   c]-FINAL  ")
	if err != nil || got != "ab c-final" {
		// note: lower runs before strip_suffix so -FINAL doesn't match -final
		t.Fatalf("unexpected normalize result: (%q, %v)", got, err)
	}

	normSuffix, err := Compile([]any{
		"upper",
		map[string]any{"strip_suffix": "-FINAL"},
		"collapse_whitespace",
	})
	if err != nil {
		t.Fatal(err)
	}
	if s, err := normSuffix.Normalize("po   4821-final"); err != nil || s != "PO 4821" {
		t.Fatalf("got (%q, %v), want (\"PO 4821\", nil)", s, err)
	}

	if _, err := normSuffix.Normalize(""); !errors.Is(err, ErrEmptyKey) {
		t.Fatalf("expected ErrEmptyKey, got %v", err)
	}
	if _, err := normSuffix.Normalize(strings.Repeat("A", MaxKeyBytes+1)); !errors.Is(err, ErrKeyTooLong) {
		t.Fatalf("expected ErrKeyTooLong, got %v", err)
	}
	if _, err := Compile([]any{map[string]any{"regex_extract": "[unclosed"}}); !errors.Is(err, ErrInvalidNormalizeSpec) {
		t.Fatalf("expected ErrInvalidNormalizeSpec for bad regex, got %v", err)
	}

	// NIT-907: Reject all ASCII control bytes (0x00..0x1f and 0x7f) with ErrInvalidKey
	for _, ctl := range []string{"po\x001", "po\x011", "po\x071", "po\x091", "po\x1b1", "po\x7f1", "po\r1", "po\n1"} {
		if _, err := normSuffix.Normalize(ctl); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("expected ErrInvalidKey for control key %q, got %v", ctl, err)
		}
	}

	// NIT-907: Alternation regex_extract must select first non-empty capture group
	altNorm, err := Compile([]any{
		map[string]any{"regex_extract": `^(?:PO-([0-9]+)|ORD#([0-9]+))$`},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := altNorm.Normalize("PO-4821"); err != nil || got != "4821" {
		t.Fatalf("alt group 1 = (%q, %v), want 4821", got, err)
	}
	if got, err := altNorm.Normalize("ORD#9902"); err != nil || got != "9902" {
		t.Fatalf("alt group 2 = (%q, %v), want 9902", got, err)
	}
}
