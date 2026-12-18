package barrier

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/dnoe/joinlint/pkg/ir"
)

func TestOneCentAndOneUnitBoundaryFaultSensitivity(t *testing.T) {
	cb, err := Compile([]byte(sampleThreeWaySpec), UnlimitedLimits(true))
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name        string
		poAmt       string
		invAmt      string
		asnSplits   []int
		invQty      int
		wantOutcome string
		wantTarget  string
	}{
		{"exact_upper_tolerance_0.05", "1250.00", "1250.05", []int{60, 40}, 100, "matched", cb.Emit.TargetURL},
		{"one_cent_over_0.06", "1250.00", "1250.06", []int{60, 40}, 100, "discrepancy", cb.Emit.ExceptionURL},
		{"exact_lower_tolerance_0.05", "1250.00", "1249.95", []int{60, 40}, 100, "matched", cb.Emit.TargetURL},
		{"one_cent_under_0.06", "1250.00", "1249.94", []int{60, 40}, 100, "discrepancy", cb.Emit.ExceptionURL},
		{"subcent_1e18_over", "1250.00", "1250.050000000000000001", []int{60, 40}, 100, "discrepancy", cb.Emit.ExceptionURL},
		{"huge_magnitude_0.05", "1000000000000.00", "1000000000000.05", []int{60, 40}, 100, "matched", cb.Emit.TargetURL},
		{"huge_magnitude_0.06", "1000000000000.00", "1000000000000.06", []int{60, 40}, 100, "discrepancy", cb.Emit.ExceptionURL},
		{"qty_exact_100", "1250.00", "1250.00", []int{60, 40}, 100, "matched", cb.Emit.TargetURL},
		{"qty_over_billed_by_1", "1250.00", "1250.00", []int{60, 40}, 101, "discrepancy", cb.Emit.ExceptionURL},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eng := NewMemoryEngine(cb, "bar_prop")
			now := BaseSimEpoch
			st, _, _, _, _, ems, err := eng.Ingest(now, "po", nil, []byte(fmt.Sprintf(`{"order_id":"PO-004821","total_amount":%q,"total_qty":100}`, tc.poAmt)))
			if err != nil || st != "accepted" || len(ems) != 0 {
				t.Fatalf("po ingest failed: st=%s len=%d err=%v", st, len(ems), err)
			}
			for i, q := range tc.asnSplits {
				st, _, _, _, _, ems, err = eng.Ingest(now+int64(i+1), "asn", nil, []byte(fmt.Sprintf(`{"prf01_po_number":"004821","shipment":"S%d","total_qty":%d}`, i+1, q)))
				if err != nil || st != "accepted" || len(ems) != 0 {
					t.Fatalf("asn ingest failed: st=%s len=%d err=%v", st, len(ems), err)
				}
			}
			st, _, _, _, outc, ems, err := eng.Ingest(now+10, "invoice", nil, []byte(fmt.Sprintf(`{"buyer_order_ref":"po-4821","grand_total":%q,"total_qty":%d}`, tc.invAmt, tc.invQty)))
			if err != nil || st != "quorum_emitted" || outc != tc.wantOutcome || len(ems) != 1 {
				t.Fatalf("invoice ingest got st=%s outc=%s len=%d err=%v, want %s", st, outc, len(ems), err, tc.wantOutcome)
			}
			if ems[0].TargetURL != tc.wantTarget {
				t.Fatalf("TargetURL=%s, want %s", ems[0].TargetURL, tc.wantTarget)
			}
		})
	}

	// Verify 60 + 39 holds open, and +1 triggers quorum_emitted
	eng := NewMemoryEngine(cb, "bar_unit")
	now := BaseSimEpoch
	_, _, _, _, _, _, _ = eng.Ingest(now, "po", nil, []byte(`{"order_id":"PO-1","total_amount":"100.00","total_qty":100}`))
	_, _, _, _, _, _, _ = eng.Ingest(now+1, "invoice", nil, []byte(`{"buyer_order_ref":"1","grand_total":"100.00","total_qty":100}`))
	_, _, _, _, _, _, _ = eng.Ingest(now+2, "asn", nil, []byte(`{"prf01_po_number":"1","total_qty":60}`))
	st, _, _, _, _, ems, _ := eng.Ingest(now+3, "asn", nil, []byte(`{"prf01_po_number":"1","total_qty":39}`))
	if st != "accepted" || len(ems) != 0 {
		t.Fatalf("60+39=99 must hold open, got st=%s ems=%d", st, len(ems))
	}
	st, _, _, _, outc, ems, _ := eng.Ingest(now+4, "asn", nil, []byte(`{"prf01_po_number":"1","total_qty":1}`))
	if st != "quorum_emitted" || outc != "matched" || len(ems) != 1 {
		t.Fatalf("+1 must close and match, got st=%s outc=%s ems=%d", st, outc, len(ems))
	}
}

func TestArrivalOrderPermutationInvariance(t *testing.T) {
	cb, err := Compile([]byte(sampleThreeWaySpec), UnlimitedLimits(true))
	if err != nil {
		t.Fatal(err)
	}
	type msg struct {
		slot string
		hop  string
		body string
	}
	runPerms := func(invAmt, wantOutcome, wantTarget string) {
		events := []msg{
			{slot: "po", hop: "2", body: `{"hook_type":"cxml.order","order_id":"PO-004821","total_amount":"1250.00","total_qty":100}`},
			{slot: "asn", hop: "1", body: `{"prf01_po_number":"004821","shipment":"S1","total_qty":60}`},
			{slot: "asn", hop: "3", body: `{"prf01_po_number":"4821","shipment":"S2","total_qty":40}`},
			{slot: "invoice", hop: "1", body: fmt.Sprintf(`{"schema_type":"zugferd","buyer_order_ref":"po-4821","grand_total":%q,"total_qty":100}`, invAmt)},
		}
		// Generate all 4! = 24 permutations
		var perms [][]int
		var gen func([]int, []bool)
		gen = func(cur []int, used []bool) {
			if len(cur) == len(events) {
				cp := append([]int(nil), cur...)
				perms = append(perms, cp)
				return
			}
			for i := range events {
				if !used[i] {
					used[i] = true
					gen(append(cur, i), used)
					used[i] = false
				}
			}
		}
		gen(nil, make([]bool, len(events)))
		if len(perms) != 24 {
			t.Fatalf("expected 24 permutations, got %d", len(perms))
		}

		for pi, p := range perms {
			eng := NewMemoryEngine(cb, "bar_perm")
			var finalEmission *SimEmission
			for step, idx := range p {
				ev := events[idx]
				h := http.Header{}
				h.Set("X-Hook-Hop-Count", ev.hop)
				// Omit explicit slot for PO & invoice when match applies, explicit for asn
				slotArg := ""
				if ev.slot == "asn" {
					slotArg = "asn"
				}
				st, _, _, _, outc, ems, err := eng.Ingest(BaseSimEpoch+int64(step*10), slotArg, h, []byte(ev.body))
				if err != nil {
					t.Fatalf("perm %d step %d failed: %v", pi, step, err)
				}
				if step < 3 {
					if st != "accepted" || len(ems) != 0 {
						t.Fatalf("perm %d emitted early at step %d: st=%s len=%d", pi, step, st, len(ems))
					}
				} else {
					if st != "quorum_emitted" || outc != wantOutcome || len(ems) != 1 {
						t.Fatalf("perm %d step 3 got st=%s outc=%s len=%d, want %s", pi, st, outc, len(ems), wantOutcome)
					}
					finalEmission = &ems[0]
				}
			}
			if finalEmission.TargetURL != wantTarget {
				t.Fatalf("perm %d TargetURL=%s, want %s", pi, finalEmission.TargetURL, wantTarget)
			}
			if finalEmission.Headers["X-Hook-Hop-Count"] != "4" {
				t.Fatalf("perm %d max hop = %s, want 4", pi, finalEmission.Headers["X-Hook-Hop-Count"])
			}
			var env map[string]any
			if err := json.Unmarshal(finalEmission.Payload, &env); err != nil {
				t.Fatal(err)
			}
			if env["outcome"] != wantOutcome {
				t.Fatalf("perm %d payload outcome=%v", pi, env["outcome"])
			}
			if missing, _ := env["missing_slots"].([]any); len(missing) != 0 {
				t.Fatalf("perm %d unexpected missing_slots: %v", pi, missing)
			}
		}
	}

	runPerms("1250.04", "matched", cb.Emit.TargetURL)
	runPerms("1250.06", "discrepancy", cb.Emit.ExceptionURL)
}

func TestDedupePostCloseRetryAndTombstoneAndChronologicalTimers(t *testing.T) {
	// 1. Chronological SLA vs TTL order & multi-key AdvanceTime determinism
	timerSpec := `version: 1
name: timer-order
ttl: 100s
slots:
  late_alert:
    required: true
    sla_after:
      anchor: first_seen
      timeout: 80s
      action: emit_alert
  early_close:
    required: true
    sla_after:
      anchor: first_seen
      timeout: 40s
      action: close_barrier
emit:
  target_url: https://example.com/ok
  exception_url: https://example.com/err
  on_late_arrival: emit_exception
  tombstone_ttl: 60s
`
	cbTimer, err := Compile([]byte(timerSpec), UnlimitedLimits(true))
	if err != nil {
		t.Fatal(err)
	}
	var firstRun []byte
	for i := 0; i < 30; i++ {
		eng := NewMemoryEngine(cbTimer, "bar_timer")
		_, _, _, _, _, _, _ = eng.Ingest(1000, "late_alert", nil, []byte(`{"id":1}`))
		// Use explicit key header for multi-key test
		hA := http.Header{"X-Hook-Correlation-Key": []string{"K-B"}}
		hB := http.Header{"X-Hook-Correlation-Key": []string{"K-A"}}
		_, _, _, _, _, _, _ = eng.Ingest(1000, "late_alert", hA, []byte(`{"id":1}`))
		_, _, _, _, _, _, _ = eng.Ingest(1000, "late_alert", hB, []byte(`{"id":2}`))
		ems := eng.AdvanceTime(1200)
		// Early close at t=1040 must prevent late_alert at t=1080 and TTL at t=1100
		if len(ems) != 2 {
			t.Fatalf("expected 2 close emissions (1 per key), got %d", len(ems))
		}
		if ems[0].Headers["X-Hook-Correlation-Key"] != "K-A" || ems[1].Headers["X-Hook-Correlation-Key"] != "K-B" {
			t.Fatalf("non-sorted emission order: %s, %s", ems[0].Headers["X-Hook-Correlation-Key"], ems[1].Headers["X-Hook-Correlation-Key"])
		}
		b, _ := json.Marshal(ems)
		if firstRun == nil {
			firstRun = b
		} else if !bytes.Equal(firstRun, b) {
			t.Fatalf("AdvanceTime non-deterministic across run %d", i)
		}
	}

	// 2. Post-close retry with same dedupe token returns "deduped" (not "late_arrival") & tombstone purge opens new barrier
	cb, err := Compile([]byte(sampleThreeWaySpec), UnlimitedLimits(true))
	if err != nil {
		t.Fatal(err)
	}
	eng := NewMemoryEngine(cb, "bar_dedupe")
	t0 := BaseSimEpoch
	hInv := http.Header{"X-Webhook-Idempotency-Key": []string{"inv-retry-1"}}
	_, _, _, _, _, _, _ = eng.Ingest(t0, "po", nil, []byte(`{"order_id":"PO-9","total_amount":"10.00","total_qty":1}`))
	_, _, _, _, _, _, _ = eng.Ingest(t0+1, "asn", nil, []byte(`{"prf01_po_number":"9","total_qty":1}`))
	st, _, _, _, outc, ems, _ := eng.Ingest(t0+2, "invoice", hInv, []byte(`{"buyer_order_ref":"9","grand_total":"10.00","total_qty":1}`))
	if st != "quorum_emitted" || outc != "matched" || len(ems) != 1 {
		t.Fatalf("expected closed matched, got st=%s len=%d", st, len(ems))
	}
	// Retry SAME invoice event within tombstone window -> MUST be deduped, zero emissions
	st, _, ded, _, _, ems, _ := eng.Ingest(t0+10, "invoice", hInv, []byte(`{"buyer_order_ref":"9","grand_total":"10.00","total_qty":1}`))
	if st != "deduped" || !ded || len(ems) != 0 {
		t.Fatalf("post-close duplicate retry got st=%s ded=%v ems=%d, want deduped/true/0", st, ded, len(ems))
	}
	// New distinct invoice inside tombstone window -> late_arrival
	st, _, _, _, _, ems, _ = eng.Ingest(t0+cb.Emit.TombstoneSec+1, "invoice", nil, []byte(`{"buyer_order_ref":"9","grand_total":"11.00","total_qty":1}`))
	if st != "late_arrival" || len(ems) != 1 {
		t.Fatalf("expected late_arrival inside tombstone window, got st=%s ems=%d", st, len(ems))
	}
	// Advance past tombstone expiry (t0 + 2 + TombstoneSec) -> purges tombstone cleanly so new correlation opens
	emsTick := eng.AdvanceTime(t0 + 2 + cb.Emit.TombstoneSec)
	if len(emsTick) != 0 {
		t.Fatalf("unexpected tick emissions: %d", len(emsTick))
	}
	if _, _, _, _, _, found := eng.Status("PO-9"); found {
		t.Fatalf("tombstone should be purged on AdvanceTime")
	}
	st, _, _, cstate, _, _, _ := eng.Ingest(t0+2+cb.Emit.TombstoneSec+1, "po", nil, []byte(`{"order_id":"PO-9","total_amount":"10.00","total_qty":1}`))
	if st != "accepted" || cstate != "open" {
		t.Fatalf("expected fresh open correlation after tombstone expiry, got st=%s state=%s", st, cstate)
	}

	// Ensure ComputeSLADeadlines + TTL interaction: TTL beats SLA beyond TTL
	if !strings.Contains(string(firstRun), "early_close") {
		t.Fatalf("expected early_close in timer output")
	}

	// 3. NIT-903: Retrying the SAME late arrival returns deduped; two distinct late arrivals in same second have distinct X-Hook-Dedupe-Key
	engLate := NewMemoryEngine(cb, "bar_late_dedupe")
	_, _, _, _, _, _, _ = engLate.Ingest(t0, "po", nil, []byte(`{"order_id":"PO-55","total_amount":"10.00","total_qty":1}`))
	_ = engLate.AdvanceTime(t0 + cb.TTLSec)
	hLate1 := http.Header{"X-Hook-Dedupe-Key": []string{"late-asn-1"}}
	hLate2 := http.Header{"X-Hook-Dedupe-Key": []string{"late-asn-2"}}
	st1, _, _, _, _, ems1, err := engLate.Ingest(t0+cb.TTLSec+5, "asn", hLate1, []byte(`{"prf01_po_number":"55","total_qty":1}`))
	if err != nil || st1 != "late_arrival" || len(ems1) != 1 {
		t.Fatalf("first late arrival failed: st=%s ems=%d err=%v", st1, len(ems1), err)
	}
	// Retry exact same late arrival -> deduped, 0 emissions
	stDup, _, dedDup, _, _, emsDup, err := engLate.Ingest(t0+cb.TTLSec+6, "asn", hLate1, []byte(`{"prf01_po_number":"55","total_qty":1}`))
	if err != nil || stDup != "deduped" || !dedDup || len(emsDup) != 0 {
		t.Fatalf("late arrival retry expected deduped/true/0, got st=%s ded=%v ems=%d err=%v", stDup, dedDup, len(emsDup), err)
	}
	// Second distinct late arrival in SAME second -> distinct X-Hook-Dedupe-Key
	st2, _, _, _, _, ems2, err := engLate.Ingest(t0+cb.TTLSec+5, "asn", hLate2, []byte(`{"prf01_po_number":"55","total_qty":2}`))
	if err != nil || st2 != "late_arrival" || len(ems2) != 1 {
		t.Fatalf("second late arrival failed: st=%s ems=%d err=%v", st2, len(ems2), err)
	}
	if ems1[0].Headers["X-Hook-Dedupe-Key"] == ems2[0].Headers["X-Hook-Dedupe-Key"] {
		t.Fatalf("same-second distinct late arrivals collided on X-Hook-Dedupe-Key: %s", ems1[0].Headers["X-Hook-Dedupe-Key"])
	}
}

func TestMultiPassReadyWhenSiblingMetaAndStrictValidation(t *testing.T) {
	// NIT-904: asn.ready_when depends on $meta.po.ready and invoice.ready_when depends on $meta.asn.ready
	specChain := `version: 1
name: chain-ready
ttl: 120s
slots:
  invoice:
    required: true
    ready_when: "$meta.invoice.count >= 1 && $meta.asn.ready"
    key_expr: $.id
  asn:
    required: true
    ready_when: "$meta.asn.count >= 1 && $meta.po.ready"
    key_expr: $.id
  po:
    required: true
    key_expr: $.id
quorum: "po && asn && invoice"
emit:
  target_url: https://example.com/ok
  tombstone_ttl: 60s
`
	cb, err := Compile([]byte(specChain), UnlimitedLimits(true))
	if err != nil {
		t.Fatalf("Compile chain-ready: %v", err)
	}
	// Test all 6 permutations of (invoice, asn, po)
	orderings := [][]string{
		{"po", "asn", "invoice"},
		{"po", "invoice", "asn"},
		{"asn", "po", "invoice"},
		{"asn", "invoice", "po"},
		{"invoice", "po", "asn"},
		{"invoice", "asn", "po"},
	}
	for oi, ord := range orderings {
		eng := NewMemoryEngine(cb, "bar_chain")
		for i, slot := range ord {
			st, _, _, _, outc, ems, err := eng.Ingest(BaseSimEpoch+int64(i), slot, nil, []byte(`{"id":"CHAIN-1"}`))
			if err != nil {
				t.Fatalf("ordering %d (%v) step %s err: %v", oi, ord, slot, err)
			}
			if i < 2 && (st != "accepted" || len(ems) != 0) {
				t.Fatalf("ordering %d (%v) emitted early at step %s: %s", oi, ord, slot, st)
			}
			if i == 2 && (st != "quorum_emitted" || outc != "matched" || len(ems) != 1) {
				t.Fatalf("ordering %d (%v) failed to emit at final step %s: st=%s outc=%s ems=%d", oi, ord, slot, st, outc, len(ems))
			}
		}
	}

	// NIT-905: Reject unknown keys, $slot typo, raw payload path in quorum, dead self-anchored SLA
	badSpecs := []string{
		`{"name":"unk","reconciles":[],"slots":{"a":{"required":true},"b":{"required":true}}}`,
		`{"name":"badroot","slots":{"a":{"required":true},"b":{"required":true}},"reconcile":[{"id":"r","check":"$slot.a.x == $slot.b.x"}]}`,
		`{"name":"badslot","slots":{"a":{"required":true},"b":{"required":true}},"reconcile":[{"id":"r","check":"$.typo.x == $.b.x"}]}`,
		`{"name":"badquorum","slots":{"a":{"required":true},"b":{"required":true}},"quorum":"$.a && $.b"}`,
		`{"name":"selfsla","slots":{"a":{"required":true,"cardinality":"one","sla_after":{"anchor":"a","timeout":"30s"}},"b":{"required":true}}}`,
		`{"name":"badmeta","slots":{"a":{"required":true,"ready_when":"$meta.a.bogus == 1"},"b":{"required":true}}}`,
	}
	for _, s := range badSpecs {
		if _, err := Compile([]byte(s), UnlimitedLimits(false)); err == nil {
			t.Fatalf("expected Compile error for %s", s)
		}
	}

	// NIT-907: Reject boolean key_expr and preserve raw whitespace symmetry before NormalizeKey
	symSpec := `version: 1
name: key-sym
key:
  normalize:
    - strip_prefix: "PO-"
slots:
  a:
    required: true
    key_expr: $.k
  b:
    required: true
    key_expr: $.flag
emit:
  target_url: https://example.com/ok
`
	cbSym, err := Compile([]byte(symSpec), UnlimitedLimits(true))
	if err != nil {
		t.Fatal(err)
	}
	hKey := http.Header{"X-Hook-Correlation-Key": []string{" PO-1 "}}
	emptyDoc, _ := ir.DecodeJSON([]byte(`{}`))
	keyDoc, _ := ir.DecodeJSON([]byte(`{"k":" PO-1 "}`))
	boolDoc, _ := ir.DecodeJSON([]byte(`{"flag":true}`))
	rkHdr, err := cbSym.ExtractRawKey(hKey, emptyDoc, cbSym.SlotMap["a"])
	if err != nil || rkHdr != " PO-1 " {
		t.Fatalf("header raw key = (%q, %v), want raw untrimmed", rkHdr, err)
	}
	rkBody, err := cbSym.ExtractRawKey(nil, keyDoc, cbSym.SlotMap["a"])
	if err != nil || rkBody != rkHdr {
		t.Fatalf("body raw key = (%q, %v), want %q", rkBody, err, rkHdr)
	}
	if _, err := cbSym.ExtractRawKey(nil, boolDoc, cbSym.SlotMap["b"]); err == nil {
		t.Fatalf("expected boolean key_expr rejection")
	}

	// NIT-906: SimulateTimelineContext enforces cancel, offset bounds, and step cap
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := SimulateTimelineContext(ctx, []byte(symSpec), []byte(`{"steps":[{"at":"0s","op":"tick"}]}`), UnlimitedLimits(false)); err == nil {
		t.Fatalf("expected canceled context error")
	}
	if _, err := SimulateTimeline([]byte(symSpec), []byte(`{"steps":[{"at":"9223372036854775000s","op":"tick"}]}`), UnlimitedLimits(false)); err == nil {
		t.Fatalf("expected offset cap error")
	}
	if _, err := SimulateTimeline([]byte(symSpec), []byte(`{"steps":[{"at":"0s","op":"tick","assert":{}}]}`), UnlimitedLimits(false)); err == nil {
		t.Fatalf("expected unknown step key 'assert' rejection")
	}
	var manySteps []string
	for i := 0; i < MaxSimSteps+1; i++ {
		manySteps = append(manySteps, `{"op":"tick"}`)
	}
	if _, err := SimulateTimeline([]byte(symSpec), []byte(`{"steps":[`+strings.Join(manySteps, ",")+`]}`), UnlimitedLimits(false)); err == nil {
		t.Fatalf("expected MaxSimSteps rejection")
	}

	// NIT-884: LimitsForPlan
	sb, err := LimitsForPlan("sandbox", true)
	if err != nil || sb.MaxTTLSec != 24*3600 || sb.MaxSlots != 3 || sb.AllowMany || sb.AllowReconcile {
		t.Fatalf("unexpected sandbox limits: %+v err=%v", sb, err)
	}
	sc, err := LimitsForPlan("scale", true)
	if err != nil || sc.MaxTTLSec != 60*24*3600 || sc.MaxSlots != 12 || !sc.AllowMany || !sc.AllowReconcile {
		t.Fatalf("unexpected scale limits: %+v err=%v", sc, err)
	}
	if _, err := LimitsForPlan("bogus", true); err == nil {
		t.Fatalf("expected error on unknown plan")
	}
}
