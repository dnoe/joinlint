package jsonpath

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/dnoe/joinlint/pkg/ir"
)

func TestJSONPathRootsHeadersWildcardsAndCaps(t *testing.T) {
	body, err := ir.DecodeJSON([]byte(`{
		"order_id": "PO-1",
		"a-b": {"c'd": 42},
		"asn": [
			{"total_qty": 60, "lines": [{"sku": "A"}, {"sku": "B"}]},
			{"total_qty": 40, "lines": [{"sku": "C"}]}
		],
		"null_arr": [null]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	hdrs := ir.Object([]ir.Field{
		{Key: "x-hook-event", Val: ir.String("order.created")},
	})
	sc := Scope{
		Current: body,
		Root:    body,
		Headers: hdrs,
		Vars:    map[string]ir.Value{"po": body},
	}

	p1, err := Compile(`$headers.X-Hook-Event`)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := p1.EvalSingle(sc); !ok || v.Str != "order.created" {
		t.Fatalf("expected case-insensitive header lookup, got (%v, %v)", v, ok)
	}

	p2, err := Compile(`$.a-b['c\'d']`)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := p2.EvalSingle(sc); !ok || v.Num.String() != "42" {
		t.Fatalf("bracketed escaped field failed: (%v, %v)", v, ok)
	}

	p3, err := Compile(`$po.asn[*].lines[*].sku`)
	if err != nil {
		t.Fatal(err)
	}
	all := p3.EvalAll(sc)
	if len(all) != 3 || all[0].Str != "A" || all[2].Str != "C" {
		t.Fatalf("unexpected wildcard eval: %+v", all)
	}

	// Segment cap
	tooLong := "$" + strings.Repeat(".a", MaxSegments+1)
	if _, err := Compile(tooLong); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath for >%d segments, got %v", MaxSegments, err)
	}

	// Wildcard fan-out cap prevents exponential memory blowup while remaining above expr.MaxSeqItems
	items100 := make([]ir.Value, 100)
	for i := range items100 {
		items100[i] = ir.MustInt64(int64(i))
	}
	sub := ir.Object([]ir.Field{{Key: "arr", Val: ir.Array(items100)}})
	outer := make([]ir.Value, 100)
	for i := range outer {
		outer[i] = sub
	}
	bigDoc := ir.Object([]ir.Field{{Key: "outer", Val: ir.Array(outer)}})
	pw, err := Compile(`$.outer[*].arr[*]`)
	if err != nil {
		t.Fatal(err)
	}
	res := pw.EvalAll(Scope{Current: bigDoc, Root: bigDoc})
	if len(res) != MaxWildcardResults {
		t.Fatalf("expected wildcard fan-out capped at %d, got %d", MaxWildcardResults, len(res))
	}
	_ = fmt.Sprint(ValidateVarName("item_1"))
}

func TestValidateVarName(t *testing.T) {
	for _, bad := range []string{"", "root", "headers", "1abc", "a-b"} {
		if err := ValidateVarName(bad); err == nil {
			t.Fatalf("expected error for var name %q", bad)
		}
	}
	if err := ValidateVarName("item_1"); err != nil {
		t.Fatalf("unexpected error for item_1: %v", err)
	}
}
