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
}
