package barrier

import (
	"encoding/json"
	"strings"
	"testing"
)

const sampleThreeWaySpec = `version: 1
name: procure-to-pay-3way
ttl: 168h
key:
  normalize:
    - trim
    - upper
    - strip_prefix: "PO-"
    - strip_leading_zeros
slots:
  po:
    required: true
    cardinality: one
    on_conflict: replace
    key_expr: $.order_id
    match: $.hook_type == "cxml.order"
  asn:
    required: true
    cardinality: many
    max_items: 16
    ready_when: "sum($slots.asn[*].total_qty) >= $slots.po.total_qty"
    sla_after:
      anchor: po
      timeout: 72h
      action: emit_alert
    key_expr: $.prf01_po_number
    match: $.transaction_set == "856"
  invoice:
    required: true
    cardinality: one
    on_conflict: replace
    key_expr: $.buyer_order_ref
    match: $.schema_type == "zugferd"
quorum: "po && asn && invoice"
reconcile:
  - id: total_amount_match
    check: 'abs(dec_sub($.invoice.grand_total, $.po.total_amount)) <= "0.05"'
    severity: discrepancy
  - id: billed_qty_covered_by_asn
    check: "$.invoice.total_qty <= sum($.asn[*].total_qty)"
    severity: discrepancy
emit:
  target_url: https://api.spoolhook.dev/v1/in/q_erp_autopost
  exception_url: https://api.spoolhook.dev/v1/in/q_ap_exceptions
  on_late_arrival: emit_exception
  tombstone_ttl: 168h
`

func TestSimulateThreeWaySplitShipmentAndVariance(t *testing.T) {
	timelineOK := `{
  "steps": [
    {
      "at": "0s",
      "op": "ingest",
      "headers": {"X-Hook-Hop-Count": "2"},
      "body": {"hook_type": "cxml.order", "order_id": "PO-004821", "total_amount": "1250.00", "total_qty": 100},
      "expect": {"status": "accepted", "emitted": 0}
    },
    {
      "at": "18h",
      "op": "ingest",
      "slot": "asn",
      "headers": {"X-Hook-Hop-Count": "1"},
      "body": {"prf01_po_number": "004821", "shipment": "S1", "total_qty": 60},
      "expect": {"status": "accepted", "emitted": 0}
    },
    {
      "at": "24h",
      "op": "ingest",
      "headers": {"X-Hook-Hop-Count": "1"},
      "body": {"schema_type": "zugferd", "buyer_order_ref": "po-4821", "grand_total": "1250.04", "total_qty": 100},
      "expect": {"status": "accepted", "emitted": 0, "missing_slot": "none-check-skip"}
    }
  ]
}`
	// Replace missing_slot expectation with clean test that partial ASN holds even after invoice arrives!
	timelineOK = strings.ReplaceAll(timelineOK, `, "missing_slot": "none-check-skip"`, ``)
	_ = timelineOK

	fullTimeline := `steps:
  - at: "0s"
    op: ingest
    headers:
      X-Hook-Hop-Count: "2"
      X-Hook-Dedupe-Key: "cxml-4821"
    body:
      hook_type: "cxml.order"
      order_id: "PO-004821"
      total_amount: "1250.00"
      total_qty: 100
    expect:
      status: accepted
      emitted: 0
  - at: "18h"
    op: ingest
    slot: asn
    headers:
      X-Hook-Hop-Count: "1"
    body:
      prf01_po_number: "004821"
      shipment: "S1"
      total_qty: 60
    expect:
      status: accepted
      emitted: 0
  - at: "24h"
    op: ingest
    headers:
      X-Hook-Hop-Count: "1"
    body:
      schema_type: "zugferd"
      buyer_order_ref: "po-4821"
      grand_total: "1250.04"
      total_qty: 100
    expect:
      status: accepted
      emitted: 0
  - at: "26h"
    op: ingest
    slot: asn
    headers:
      X-Hook-Hop-Count: "3"
    body:
      prf01_po_number: "4821"
      shipment: "S2"
      total_qty: 40
    expect:
      status: quorum_emitted
      outcome: matched
      emitted: 1
      emit_outcome: matched
  - at: "30h"
    op: ingest
    slot: invoice
    body:
      buyer_order_ref: "4821"
      grand_total: "1250.04"
      total_qty: 100
    expect:
      status: late_arrival
      emitted: 1
      emit_outcome: late_arrival
`
	rep, err := SimulateTimeline([]byte(sampleThreeWaySpec), []byte(fullTimeline), UnlimitedLimits(true))
	if err != nil {
		t.Fatalf("SimulateTimeline failed: %v", err)
	}
	if !rep.Passed {
		b, _ := json.MarshalIndent(rep, "", "  ")
		t.Fatalf("expected simulation pass, got failures:\n%s", string(b))
	}
	em := rep.Steps[3].Emissions[0]
	if em.Headers["X-Hook-Hop-Count"] != "4" {
		t.Fatalf("expected X-Hook-Hop-Count=4 (max(2,1,3)+1), got %q", em.Headers["X-Hook-Hop-Count"])
	}
	if em.TargetURL != "https://api.spoolhook.dev/v1/in/q_erp_autopost" {
		t.Fatalf("unexpected target_url: %q", em.TargetURL)
	}
}

func TestSimulateMissingASNAlertThenLateCompletionAndVariance(t *testing.T) {
	slaTimeline := `steps:
  - at: "0s"
    op: ingest
    slot: po
    body:
      order_id: "PO-00991"
      total_amount: "500.00"
      total_qty: 10
  - at: "72h"
    op: tick
    expect:
      emitted: 1
      emit_outcome: timeout
  - at: "75h"
    op: tick
    expect:
      emitted: 0
  - at: "80h"
    op: ingest
    slot: asn
    body:
      prf01_po_number: "991"
      total_qty: 10
    expect:
      status: accepted
  - at: "81h"
    op: ingest
    slot: invoice
    body:
      buyer_order_ref: "991"
      grand_total: "515.00"
      total_qty: 10
    expect:
      status: quorum_emitted
      outcome: discrepancy
      emit_outcome: discrepancy
`
	rep, err := SimulateTimeline([]byte(sampleThreeWaySpec), []byte(slaTimeline), UnlimitedLimits(true))
	if err != nil {
		t.Fatalf("SimulateTimeline failed: %v", err)
	}
	if !rep.Passed {
		b, _ := json.MarshalIndent(rep, "", "  ")
		t.Fatalf("expected simulation pass, got:\n%s", string(b))
	}
	// Timeout alert & discrepancy both route to exception_url.
	if rep.Steps[1].Emissions[0].TargetURL != "https://api.spoolhook.dev/v1/in/q_ap_exceptions" {
		t.Fatalf("timeout did not route to exception_url: %q", rep.Steps[1].Emissions[0].TargetURL)
	}
	if rep.Steps[4].Emissions[0].TargetURL != "https://api.spoolhook.dev/v1/in/q_ap_exceptions" {
		t.Fatalf("discrepancy did not route to exception_url: %q", rep.Steps[4].Emissions[0].TargetURL)
	}
}

func TestPlanLimitEnforcement(t *testing.T) {
	sandboxLim := Limits{
		MaxTTLSec:          24 * 3600,
		MaxSlots:           3,
		AllowMany:          false,
		MaxItemsPerSlot:    1,
		AllowReconcile:     false,
		MaxReconcileChecks: 0,
		RequireTargetURL:   true,
	}
	if _, err := Compile([]byte(sampleThreeWaySpec), sandboxLim); err == nil {
		t.Fatalf("expected sandbox limit failure on 168h TTL / many / reconcile")
	}
	sandboxOK := `version: 1
name: edi-997-watchdog
ttl: 12h
slots:
  outbound:
    required: true
    key_expr: $.control_num
  ack_997:
    required: true
    sla_after:
      anchor: outbound
      timeout: 2h
      action: close_barrier
    key_expr: $.ak1_group_control
emit:
  target_url: https://api.spoolhook.dev/v1/in/q_ok
`
	if _, err := Compile([]byte(sandboxOK), sandboxLim); err != nil {
		t.Fatalf("expected valid sandbox 2-slot watchdog spec, got error: %v", err)
	}
}

func TestAdvanceTimePurgesNewlyExpiredTombstoneWithoutIntermediateTick(t *testing.T) {
	specYAML := `version: 1
name: short-ttl-tombstone
ttl: 60s
slots:
  a:
    required: true
    key_expr: $.id
  b:
    required: true
    key_expr: $.id
emit:
  target_url: https://example.com/ok
  exception_url: https://example.com/exc
  on_late_arrival: emit_exception
  tombstone_ttl: 60s
`
	cb, err := Compile([]byte(specYAML), UnlimitedLimits(true))
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	eng := NewMemoryEngine(cb, "bar_tomb_01")

	status, _, _, state, _, ems, err := eng.Ingest(1000, "a", nil, []byte(`{"id":"K1","seq":1}`))
	if err != nil {
		t.Fatalf("first Ingest failed: %v", err)
	}
	if status != "accepted" || state != "open" || len(ems) != 0 {
		t.Fatalf("unexpected first ingest result: status=%q state=%q emissions=%d", status, state, len(ems))
	}

	// Jump straight past ttl (1060) + tombstone_ttl (60 -> 1120) with no intermediate ticks.
	status, _, _, state, outcome, ems, err := eng.Ingest(1120, "a", nil, []byte(`{"id":"K1","seq":2}`))
	if err != nil {
		t.Fatalf("second Ingest failed: %v", err)
	}
	if len(ems) != 1 || ems[0].Outcome != "timeout" || ems[0].EmittedAt != 1060 {
		t.Fatalf("expected 1 timeout emission at 1060, got %+v", ems)
	}
	if status != "accepted" || state != "open" || outcome != "" {
		t.Fatalf("expected fresh open correlation after tombstone expiry, got status=%q state=%q outcome=%q", status, state, outcome)
	}

	_, have, missing, st, outc, found := eng.Status("K1")
	if !found || st != "open" || outc != "" {
		t.Fatalf("expected open status for fresh correlation, got found=%v state=%q outcome=%q", found, st, outc)
	}
	if len(have) != 1 || have[0] != "a" || len(missing) != 1 || missing[0] != "b" {
		t.Fatalf("unexpected slots for fresh correlation: have=%v missing=%v", have, missing)
	}
}
