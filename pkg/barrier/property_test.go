package barrier

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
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
}
