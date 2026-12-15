package ir

import (
	"strings"
	"testing"
)

func FuzzDecodeEncodeJSON(f *testing.F) {
	seeds := [][]byte{
		[]byte(`null`),
		[]byte(`true`),
		[]byte(`"hello\u2028\u2029\t\"\\"`),
		[]byte(`19.990`),
		[]byte(`{"a":1,"a":2.00,"b":[null,false,"x"]}`),
		append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"bom":true}`)...),
		[]byte(strings.Repeat("[", MaxDepth) + "0" + strings.Repeat("]", MaxDepth)),
		[]byte(strings.Repeat("[", MaxDepth+1) + "0" + strings.Repeat("]", MaxDepth+1)),
		[]byte(`{"dup":1} trailing`),
		[]byte(`{"badnum":01}`),
	}
	for _, s := range seeds {
		f.Add(s, false, uint16(128))
	}

	f.Fuzz(func(t *testing.T, raw []byte, pretty bool, boundSeed uint16) {
		v, err := DecodeJSON(raw)
		if err != nil {
			return
		}
		compact, err := EncodeJSON(v, false)
		if err != nil {
			t.Fatalf("EncodeJSON(compact) failed after DecodeJSON succeeded: %v", err)
		}
		prettyBytes, err := EncodeJSON(v, true)
		if err != nil {
			t.Fatalf("EncodeJSON(pretty) failed after DecodeJSON succeeded: %v", err)
		}

		vCompact, err := DecodeJSON(compact)
		if err != nil {
			t.Fatalf("DecodeJSON(EncodeJSON(compact)) failed: %v\nencoded=%s", err, compact)
		}
		if !Equal(v, vCompact) {
			t.Fatalf("round-trip Equal(v, compact) false")
		}
		vPretty, err := DecodeJSON(prettyBytes)
		if err != nil || !Equal(v, vPretty) {
			t.Fatalf("DecodeJSON(EncodeJSON(pretty)) failed: err=%v", err)
		}

		bound := int(boundSeed%512) + 1
		if _, err := EncodeJSONBounded(v, pretty, bound); err == nil {
			out, _ := EncodeJSONBounded(v, pretty, bound)
			if len(out) > bound {
				t.Fatalf("EncodeJSONBounded exceeded bound %d: len=%d", bound, len(out))
			}
		}
	})
}
