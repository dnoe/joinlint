package barrier

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func assertGoldenJSON(t *testing.T, rel string, got any) {
	t.Helper()
	b, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatalf("MarshalIndent: %v", err)
	}
	b = append(b, '\n')
	path := filepath.Join("testdata", "golden", rel)
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("missing golden %s (run UPDATE_GOLDEN=1): %v", path, err)
	}
	if !bytes.Equal(want, b) {
		t.Fatalf("golden mismatch for %s:\n--- want ---\n%s\n--- got ---\n%s", path, want, b)
	}
}

func TestGoldenEnvelopesRedactionAndNegativeSpecs(t *testing.T) {
	// 1. Canonical envelopes + secret header redaction (matched, warning, discrepancy, sla_timeout, ttl_expired, late_arrival)
	specWarning := `version: 1
name: golden-p2p
ttl: 120s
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
    match: $.kind == "po"
  asn:
    required: true
    cardinality: many
    max_items: 4
    ready_when: "sum($slots.asn[*].qty) >= $slots.po.qty"
    sla_after:
      anchor: po
      timeout: 60s
      action: emit_alert
    key_expr: $.po
    match: $.kind == "asn"
  invoice:
    required: true
    cardinality: one
    key_expr: $.ref
    match: $.kind == "invoice"
quorum: "po && asn && invoice"
reconcile:
  - id: amt_check
    check: 'abs(dec_sub($.invoice.total, $.po.total)) <= "0.05"'
    severity: discrepancy
  - id: warn_carrier
    check: '$.po.carrier == "UPS"'
    severity: warning
emit:
  target_url: https://api.spoolhook.dev/v1/in/q_ok
  exception_url: https://api.spoolhook.dev/v1/in/q_err
  on_late_arrival: emit_exception
  tombstone_ttl: 120s
`
	cb, err := Compile([]byte(specWarning), UnlimitedLimits(true))
	if err != nil {
		t.Fatal(err)
	}

	// Matched (with non-blocking warning) + ensure Authorization/Cookie stripped while X-Hook-Event retained
	eng := NewMemoryEngine(cb, "bar_golden_01")
	t0 := BaseSimEpoch
	hPO := http.Header{
		"X-Hook-Event":     []string{"po.created"},
		"Authorization":    []string{"Bearer super_secret_token"},
		"Cookie":           []string{"session=secret"},
		"X-Api-Key":        []string{"sk_live_secret"},
		"X-Hook-Signature": []string{"t=1,v1=deadbeef"},
	}
	_, _, _, _, _, _, err = eng.Ingest(t0, "", hPO, []byte(`{"kind":"po","order_id":"PO-0010","total":"100.00","qty":10,"carrier":"FEDEX"}`))
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, _, _, _, err = eng.Ingest(t0+10, "", nil, []byte(`{"kind":"asn","po":"0010","qty":10}`))
	if err != nil {
		t.Fatal(err)
	}
	st, _, _, _, outc, ems, err := eng.Ingest(t0+20, "", nil, []byte(`{"kind":"invoice","ref":"10","total":"100.05","qty":10}`))
	if err != nil || st != "quorum_emitted" || outc != "matched" || len(ems) != 1 {
		t.Fatalf("matched case failed: st=%s outc=%s len=%d err=%v", st, outc, len(ems), err)
	}
	rawStr := string(ems[0].Payload)
	for _, secret := range []string{"super_secret_token", "session=secret", "sk_live_secret", "deadbeef"} {
		if strings.Contains(rawStr, secret) {
			t.Fatalf("secret leaked into emitted envelope: %s", secret)
		}
	}
	if !strings.Contains(rawStr, "po.created") {
		t.Fatalf("allowlisted X-Hook-Event provenance lost: %s", rawStr)
	}
	assertGoldenJSON(t, "reconciled_matched_warning.json", ems[0])

	// SLA alert at t0+60 + TTL expiry at t0+120 + late_arrival at t0+130
	engT := NewMemoryEngine(cb, "bar_golden_02")
	_, _, _, _, _, _, err = engT.Ingest(t0, "", nil, []byte(`{"kind":"po","order_id":"PO-0020","total":"100.00","qty":10,"carrier":"UPS"}`))
	if err != nil {
		t.Fatal(err)
	}
	emsSLA := engT.AdvanceTime(t0 + 60)
	if len(emsSLA) != 1 {
		t.Fatalf("expected 1 SLA alert, got %d", len(emsSLA))
	}
	assertGoldenJSON(t, "timeout_sla_alert.json", emsSLA[0])

	emsTTL := engT.AdvanceTime(t0 + 120)
	if len(emsTTL) != 1 {
		t.Fatalf("expected 1 TTL expiry, got %d", len(emsTTL))
	}
	assertGoldenJSON(t, "timeout_ttl_expired.json", emsTTL[0])

	st, _, _, _, _, emsLate, err := engT.Ingest(t0+130, "", hPO, []byte(`{"kind":"invoice","ref":"20","total":"100.00","qty":10}`))
	if err != nil || st != "late_arrival" || len(emsLate) != 1 {
		t.Fatalf("late_arrival failed: st=%s len=%d err=%v", st, len(emsLate), err)
	}
	assertGoldenJSON(t, "late_arrival.json", emsLate[0])

	// 2. Negative spec matrix (must all fail Compile)
	badSpecs := []struct {
		name string
		spec string
		lim  Limits
	}{
		{"empty", "", UnlimitedLimits(false)},
		{"one_slot", `{"name":"s1","slots":{"only":{"required":true}}}`, UnlimitedLimits(false)},
		{"explicit_all_required_no_req_slots", `{"name":"r0","quorum":"all_required","slots":{"a":{"required":false},"b":{"required":false}}}`, UnlimitedLimits(false)},
		{"reserved_keyword_slot", `{"name":"kw","slots":{"true":{"required":true},"b":{"required":true}}}`, UnlimitedLimits(false)},
		{"duration_overflow", "{\"name\":\"ov\",\"ttl\":\"213503982334602d\",\"slots\":{\"a\":{\"required\":true},\"b\":{\"required\":true}}}", UnlimitedLimits(false)},
		{"ttl_below_60", `{"name":"t59","ttl":"59s","slots":{"a":{"required":true},"b":{"required":true}}}`, UnlimitedLimits(false)},
		{"unknown_quorum_slot", `{"name":"uq","quorum":"a && nope","slots":{"a":{"required":true},"b":{"required":true}}}`, UnlimitedLimits(false)},
		{"unknown_sla_anchor", `{"name":"ua","slots":{"a":{"required":true,"sla_after":{"anchor":"nope","timeout":"10s"}},"b":{"required":true}}}`, UnlimitedLimits(false)},
		{"sla_gt_ttl", `{"name":"sg","ttl":"60s","slots":{"a":{"required":true,"sla_after":{"anchor":"first_seen","timeout":"61s"}},"b":{"required":true}}}`, UnlimitedLimits(false)},
		{"sandbox_rejects_many", `{"name":"sb1","slots":{"a":{"cardinality":"many"},"b":{"required":true}}}`, Limits{MaxSlots: 3, MaxTTLSec: 86400}},
		{"sandbox_rejects_reconcile", `{"name":"sb2","slots":{"a":{"required":true},"b":{"required":true}},"reconcile":[{"id":"c","check":"1 == 1"}]}`, Limits{MaxSlots: 3, MaxTTLSec: 86400}},
		{"http_target_rejected_when_no_private", `{"name":"https","slots":{"a":{"required":true},"b":{"required":true}},"emit":{"target_url":"http://example.com/hook"}}`, Limits{MaxSlots: 3, MaxTTLSec: 86400, AllowPrivateTargets: false}},
		{"missing_target_url_when_required", `{"name":"notarget","slots":{"a":{"required":true},"b":{"required":true}}}`, UnlimitedLimits(true)},
	}
	for _, tc := range badSpecs {
		if _, err := Compile([]byte(tc.spec), tc.lim); err == nil {
			t.Fatalf("negative spec %q unexpectedly compiled", tc.name)
		}
	}
}
