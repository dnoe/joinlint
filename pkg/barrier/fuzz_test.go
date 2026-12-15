package barrier

import (
	"bytes"
	"encoding/json"
	"testing"
)

func FuzzCompileBarrier(f *testing.F) {
	f.Add([]byte(sampleThreeWaySpec), false)
	f.Add([]byte(`{"version":1,"name":"min","slots":{"a":{"required":true},"b":{"required":true}}}`), true)
	f.Add([]byte("version: 1\nname: same-indent\nkey:\n  normalize:\n  - trim\nslots:\n  a:\n    required: true\n  b:\n    required: false\nquorum: all_required\n"), false)
	f.Add([]byte("name: bad-overflow\nttl: 213503982334602d\nslots:\n  a:\n    required: true\n  b:\n    required: true\n"), false)

	f.Fuzz(func(t *testing.T, raw []byte, reqTarget bool) {
		cb, err := Compile(raw, UnlimitedLimits(reqTarget))
		if err != nil {
			return
		}
		if len(cb.Slots) < 2 || len(cb.Slots) > MaxAbsoluteSlots {
			t.Fatalf("compiled barrier with invalid slot count %d", len(cb.Slots))
		}
		if cb.TTLSec < 60 {
			t.Fatalf("compiled barrier with invalid TTLSec=%d", cb.TTLSec)
		}
		// Recompiling canonical JSON must succeed identically
		if _, err := Compile(cb.CanonicalJSON, UnlimitedLimits(reqTarget)); err != nil {
			t.Fatalf("CanonicalJSON failed re-compile: %v\n%s", err, cb.CanonicalJSON)
		}
	})
}

func FuzzSimulateTimeline(f *testing.F) {
	tl := `steps:
  - at: "0s"
    op: ingest
    headers: {"X-Hook-Hop-Count": "1"}
    body: {"hook_type": "cxml.order", "order_id": "PO-10", "total_amount": "100.00", "total_qty": 10}
  - at: "10m"
    op: ingest
    slot: asn
    body: {"prf01_po_number": "10", "total_qty": 10}
  - at: "20m"
    op: ingest
    slot: invoice
    body: {"buyer_order_ref": "10", "grand_total": "100.05", "total_qty": 10}
  - at: "30m"
    op: tick
`
	f.Add([]byte(sampleThreeWaySpec), []byte(tl))
	f.Fuzz(func(t *testing.T, specBytes, tlBytes []byte) {
		rep1, err1 := SimulateTimeline(specBytes, tlBytes, UnlimitedLimits(false))
		rep2, err2 := SimulateTimeline(specBytes, tlBytes, UnlimitedLimits(false))
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("non-deterministic error: %v vs %v", err1, err2)
		}
		if err1 != nil {
			return
		}
		b1, _ := json.Marshal(rep1)
		b2, _ := json.Marshal(rep2)
		if !bytes.Equal(b1, b2) {
			t.Fatalf("SimulateTimeline not deterministic:\nrun1=%s\nrun2=%s", b1, b2)
		}
	})
}
