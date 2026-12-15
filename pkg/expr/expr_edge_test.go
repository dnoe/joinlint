package expr

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/dnoe/joinlint/pkg/ir"
	"github.com/dnoe/joinlint/pkg/jsonpath"
)

func TestExprAllBuiltinsChainsUTF8AndFalsyZero(t *testing.T) {
	doc, err := ir.DecodeJSON([]byte(`{
		"a": "  café à la carte  ",
		"b": {"x": 10, "y": "2.50"},
		"nums": [10, 20, null, "5.50"],
		"zero_f": 0.00,
		"zero_neg": -0
	}`))
	if err != nil {
		t.Fatal(err)
	}
	ec := EvalContext{
		Scope: jsonpath.Scope{
			Current: doc,
			Root:    doc,
			Vars:    map[string]ir.Value{"slots": doc},
		},
		SlotReady: map[string]bool{"s1": true, "s2": false},
		Budget:    &EvalBudget{MaxNodes: 10000},
	}

	checks := []struct {
		src  string
		want bool
	}{
		// Non-canonical zeros must evaluate to false
		{`!$.zero_f && !$.zero_neg && ($.zero_f == 0)`, true},
		{`$.zero_f || false`, false},
		// UTF-8 string containing 0xC3 0xA0 ('à') must not treat 0xA0 as whitespace
		{`contains(trim($.a), "à la") && starts_with(upper(trim($.a)), "CAF")`, true},
		{`ends_with(lower(trim($.a)), "carte")`, true},
		// Chained && / || beyond MaxCallDepth (16) must compile AND evaluate cleanly
		{strings.Repeat("s1 && ", 25) + "s1", true},
		{strings.Repeat("s2 || ", 25) + "s1", true},
		// All arithmetic & sequence built-ins
		{`dec_add("0.1", "0.2") == "0.3"`, true},
		{`dec_mul("19.99", "2") == "39.98"`, true},
		{`dec_div("10", "3", 2, "half_up") == "3.33"`, true},
		{`dec_round("2.505", 2, "half_even") == "2.50"`, true},
		{`dec_abs("-4.25") == "4.25"`, true},
		{`min($.nums[*]) == "5.5" && max(1, 9, 3) == 9`, true},
		{`coalesce(null, "   ", "chosen") == "chosen"`, true},
		{`len($.b) == 2 && len($.nums) == 4 && len("abc") == 3 && len(null) == 0`, true},
	}
	for _, tc := range checks {
		prog, err := Compile(tc.src)
		if err != nil {
			t.Fatalf("Compile(%q): %v", tc.src, err)
		}
		got, err := prog.EvaluateBool(ec)
		if err != nil {
			t.Fatalf("EvaluateBool(%q): %v", tc.src, err)
		}
		if got != tc.want {
			t.Fatalf("EvaluateBool(%q) = %v, want %v", tc.src, got, tc.want)
		}
	}

	// Budget exhaustion & context cancellation
	prog, err := Compile(`s1 && s1 && s1 && s1`)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := prog.EvaluateBool(EvalContext{SlotReady: ec.SlotReady, Budget: &EvalBudget{Ctx: ctx, MaxNodes: 100}}); !errors.Is(err, ErrEval) {
		t.Fatalf("expected ErrEval on canceled ctx, got %v", err)
	}
	if _, err := prog.EvaluateBool(EvalContext{SlotReady: ec.SlotReady, Budget: &EvalBudget{MaxNodes: 2}}); !errors.Is(err, ErrEval) {
		t.Fatalf("expected ErrEval on small budget, got %v", err)
	}
}
