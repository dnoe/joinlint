package ir

import (
	"errors"
	"strings"
	"testing"
)

func TestDecodeEncodeRoundTripOrderBOMAndDupes(t *testing.T) {
	// UTF-8 BOM + duplicate keys (last wins, preserving first key slot) + exact decimal literal preserved
	raw := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"z":1.500,"a":"hi\u2028\t\"","z":2.500,"nested":{"k":19.990}}`)...)
	v, err := DecodeJSON(raw)
	if err != nil {
		t.Fatalf("DecodeJSON err: %v", err)
	}
	if len(v.Fields) != 3 || v.Fields[0].Key != "z" || v.Fields[1].Key != "a" || v.Fields[2].Key != "nested" {
		t.Fatalf("unexpected field order: %+v", v.Fields)
	}
	zv, _ := v.Get("z")
	if zv.Num.String() != "2.500" {
		t.Fatalf("expected last-key-wins 2.500, got %v", zv)
	}
	av, _ := v.GetCaseInsensitive("A")
	if !strings.Contains(av.Str, "\u2028") {
		t.Fatalf("expected U+2028 decoded, got %q", av.Str)
	}

	enc, err := EncodeJSON(v, false)
	if err != nil {
		t.Fatalf("EncodeJSON err: %v", err)
	}
	if !strings.Contains(string(enc), `\u2028`) || !strings.Contains(string(enc), `2.500`) {
		t.Fatalf("unexpected encoded JSON: %s", enc)
	}
	v2, err := DecodeJSON(enc)
	if err != nil || !Equal(v, v2) {
		t.Fatalf("round-trip Equal failed: err=%v", err)
	}

	// Trailing tokens rejected
	if _, err := DecodeJSON([]byte(`{"a":1}{"b":2}`)); !errors.Is(err, ErrInvalidJSON) {
		t.Fatalf("expected ErrInvalidJSON on trailing token, got %v", err)
	}
	// Leading zero rejected per RFC 8259
	if _, err := DecodeJSON([]byte(`{"a":01}`)); !errors.Is(err, ErrInvalidJSON) {
		t.Fatalf("expected ErrInvalidJSON on leading zero, got %v", err)
	}
}

func TestDepthBoundsAndEncodeBounded(t *testing.T) {
	okRaw := strings.Repeat("[", MaxDepth) + "1" + strings.Repeat("]", MaxDepth)
	if _, err := DecodeJSON([]byte(okRaw)); err != nil {
		t.Fatalf("depth %d should succeed, got %v", MaxDepth, err)
	}
	tooDeep := strings.Repeat("[", MaxDepth+1) + "1" + strings.Repeat("]", MaxDepth+1)
	if _, err := DecodeJSON([]byte(tooDeep)); !errors.Is(err, ErrMaxDepth) {
		t.Fatalf("depth %d expected ErrMaxDepth, got %v", MaxDepth+1, err)
	}

	doc, err := DecodeJSON([]byte(`{"items":[1,2,3,4,5],"text":"abcdef"}`))
	if err != nil {
		t.Fatalf("DecodeJSON err: %v", err)
	}
	if _, err := EncodeJSONBounded(doc, false, 10); !errors.Is(err, ErrOutputTooLarge) {
		t.Fatalf("expected ErrOutputTooLarge, got %v", err)
	}
}
