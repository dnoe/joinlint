package jsonpath

import (
	"testing"

	"github.com/dnoe/joinlint/pkg/ir"
)

func FuzzCompileAndEvalPath(f *testing.F) {
	seeds := []string{
		"$",
		"$root",
		"$headers.X-Hook-Event",
		"$headers['x-hook-event']",
		"$.asn[*].total_qty",
		"$.a[0]['b\\'c']",
		"$slots.po.total_amount",
		"$.items[0].sku",
		"$missing.field",
		"$.",
		"$[",
		"$[-1]",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	doc, err := ir.DecodeJSON([]byte(`{
		"po": {"total_amount": "1250.00", "items": [{"sku": "S1"}, {"sku": "S2"}]},
		"asn": [{"total_qty": 60}, {"total_qty": 40}],
		"a": [{"b'c": true}]
	}`))
	if err != nil {
		f.Fatal(err)
	}
	hdrs := ir.Object([]ir.Field{
		{Key: "x-hook-event", Val: ir.String("invoice.ready")},
		{Key: "x-hook-source", Val: ir.String("erp")},
	})
	sc := Scope{
		Current: doc,
		Root:    doc,
		Headers: hdrs,
		Vars:    map[string]ir.Value{"slots": doc, "item": ir.MustInt64(7)},
	}

	f.Fuzz(func(t *testing.T, expr string) {
		p, err := Compile(expr)
		if err != nil {
			return
		}
		if len(p.Steps) > MaxSegments {
			t.Fatalf("compiled %q exceeded MaxSegments=%d: %d", expr, MaxSegments, len(p.Steps))
		}
		v1, ok1 := p.EvalSingle(sc)
		v2, ok2 := p.EvalSingle(sc)
		if ok1 != ok2 || (ok1 && !ir.Equal(v1, v2)) {
			t.Fatalf("EvalSingle non-deterministic for %q", expr)
		}
		a1 := p.EvalAll(sc)
		a2 := p.EvalAll(sc)
		if len(a1) != len(a2) {
			t.Fatalf("EvalAll non-deterministic for %q", expr)
		}
		_ = p.EvalSequence(sc)
	})
}
