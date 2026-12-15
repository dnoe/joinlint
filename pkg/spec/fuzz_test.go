package spec

import (
	"bytes"
	"testing"

	"github.com/dnoe/joinlint/pkg/ir"
)

func FuzzNormalizeToJSON(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"version":1,"name":"b","slots":{"a":{"required":true},"b":{"required":true}}}`),
		[]byte("{\n  // c\n  \"a\": [1, 2,],\n}\n"),
		[]byte("name: test # comment\nttl: 24h\nkey:\n  normalize:\n  - trim\n  - strip_prefix: \"PO-\"\nslots:\n  po:\n    required: true\n  asn:\n    required: true\n"),
		[]byte("desc: Buyer's PO # tail\nquote: 'It''s fine'\ncode: 0850\n"),
		[]byte(`{"a":1} /* oops`),
		[]byte(`/*/ {"a":1}`),
		[]byte("\tname: tab"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		canon, err := NormalizeToJSON(raw)
		if err != nil {
			return
		}
		if _, err := ir.DecodeJSON(canon); err != nil {
			t.Fatalf("NormalizeToJSON produced invalid JSON: %v\nout=%s", err, canon)
		}
		canon2, err := NormalizeToJSON(canon)
		if err != nil {
			t.Fatalf("NormalizeToJSON not idempotent (err): %v", err)
		}
		if !bytes.Equal(canon, canon2) {
			t.Fatalf("NormalizeToJSON not idempotent:\nfirst:  %s\nsecond: %s", canon, canon2)
		}
	})
}
