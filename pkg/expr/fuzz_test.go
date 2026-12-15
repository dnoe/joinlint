package expr

import (
	"testing"

	"github.com/dnoe/joinlint/pkg/ir"
	"github.com/dnoe/joinlint/pkg/jsonpath"
)

func FuzzCompileAndEvalExpr(f *testing.F) {
	seeds := []string{
		`po && asn && invoice`,
		`abs(dec_sub($.invoice.grand_total, $.po.total_amount)) <= "0.05"`,
		`sum($slots.asn[*].total_qty) >= $slots.po.total_qty`,
		`exists($.po.order_id) && count($.asn[*]) >= 1`,
		`min($.asn[*].total_qty) <= max($.asn[*].total_qty)`,
		`dec_div(dec_mul($.po.total_amount, "1.07"), "1", 2, "half_even")`,
		`coalesce(null, "", $.po.order_id)`,
		`contains(upper(trim($.po.order_id)), "PO")`,
		`!0.00 && 0e0 == 0 && len($.asn) == 2`,
		`((((po || asn))))`,
		`(((`,
		`dec_div("1", "0")`,
	}
	for _, s := range seeds {
		f.Add(s)
	}

	doc, err := ir.DecodeJSON([]byte(`{
		"po": {"order_id": " PO-4821 ", "total_amount": "1250.00", "total_qty": 100},
		"asn": [{"total_qty": 60}, {"total_qty": 40}],
		"invoice": {"grand_total": "1250.05", "total_qty": 100}
	}`))
	if err != nil {
		f.Fatal(err)
	}
	baseEC := EvalContext{
		Scope: jsonpath.Scope{
			Current: doc,
			Root:    doc,
			Headers: ir.Object([]ir.Field{{Key: "x-hook-event", Val: ir.String("invoice")}}),
			Vars:    map[string]ir.Value{"slots": doc},
		},
		SlotReady: map[string]bool{"po": true, "asn": true, "invoice": true},
	}

	f.Fuzz(func(t *testing.T, src string) {
		prog, err := Compile(src)
		if err != nil {
			return
		}
		ec1 := baseEC
		ec1.Budget = &EvalBudget{MaxNodes: 2000}
		v1, err1 := prog.Evaluate(ec1)

		ec2 := baseEC
		ec2.Budget = &EvalBudget{MaxNodes: 2000}
		v2, err2 := prog.Evaluate(ec2)

		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("non-deterministic error for %q: %v vs %v", src, err1, err2)
		}
		if err1 == nil && !ir.Equal(v1, v2) {
			t.Fatalf("non-deterministic result for %q: %+v vs %+v", src, v1, v2)
		}
	})
}
