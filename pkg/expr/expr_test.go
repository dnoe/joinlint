package expr

import (
	"testing"

	"github.com/dnoe/joinlint/pkg/ir"
	"github.com/dnoe/joinlint/pkg/jsonpath"
)

func TestReconcileAndQuorumExpressions(t *testing.T) {
	slotsDoc, err := ir.DecodeJSON([]byte(`{
		"po": {"order_id": "PO-4821", "total_amount": "1250.00", "total_qty": 100},
		"asn": [{"shipment": "S1", "total_qty": 60}, {"shipment": "S2", "total_qty": 40}],
		"invoice": {"buyer_order_ref": "4821", "grand_total": "1250.03"}
	}`))
	if err != nil {
		t.Fatalf("DecodeJSON: %v", err)
	}
	ec := EvalContext{
		Scope: jsonpath.Scope{
			Current: slotsDoc,
			Root:    slotsDoc,
			Vars:    map[string]ir.Value{"slots": slotsDoc},
		},
		SlotReady: map[string]bool{
			"po":      true,
			"asn":     true,
			"invoice": true,
			"receipt": false,
		},
		Budget: &EvalBudget{MaxNodes: 10000},
	}

	checks := []struct {
		src  string
		want bool
	}{
		{`po && invoice && (asn || receipt)`, true},
		{`po && receipt`, false},
		{`abs(dec_sub($.invoice.grand_total, $.po.total_amount)) <= "0.05"`, true},
		{`abs(dec_sub($slots.invoice.grand_total, $slots.po.total_amount)) <= "0.01"`, false},
		{`sum($.asn[*].total_qty) >= $.po.total_qty`, true},
		{`count($.asn[*]) == 2`, true},
		{`starts_with($.po.order_id, "PO-") && exists($.invoice.grand_total)`, true},
	}
	for _, tc := range checks {
		prog, err := Compile(tc.src)
		if err != nil {
			t.Fatalf("Compile(%q): %v", tc.src, err)
		}
		got, err := prog.EvaluateBool(ec)
		if err != nil {
			t.Fatalf("Eval(%q): %v", tc.src, err)
		}
		if got != tc.want {
			t.Fatalf("Eval(%q) = %v, want %v", tc.src, got, tc.want)
		}
	}
}
