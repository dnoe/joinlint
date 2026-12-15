package decimal

import (
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"testing"
)

func mustParse(t *testing.T, v any) *big.Rat {
	t.Helper()
	r, err := Parse(v)
	if err != nil {
		t.Fatalf("Parse(%v) unexpected error: %v", v, err)
	}
	return r
}

func TestIEEE754FloatTrapsExact(t *testing.T) {
	// 0.1 + 0.2 == 0.3 exact
	sum := Add(mustParse(t, "0.1"), mustParse(t, "0.2"))
	if sum.Cmp(mustParse(t, "0.3")) != 0 {
		t.Fatalf("0.1 + 0.2 = %s, want 0.3", sum.RatString())
	}

	// 1250.05 - 1250.00 <= 0.05 (IEEE-754 float64 gives 0.0500000000001819 > 0.05)
	diff := Abs(Sub(mustParse(t, "1250.05"), mustParse(t, "1250.00")))
	if diff.Cmp(mustParse(t, "0.05")) != 0 {
		t.Fatalf("|1250.05 - 1250.00| = %s, want 0.05", diff.RatString())
	}

	// 19.99 - 19.94 == 0.05
	diff2 := Sub(mustParse(t, "19.99"), mustParse(t, "19.94"))
	if diff2.Cmp(mustParse(t, "0.05")) != 0 {
		t.Fatalf("19.99 - 19.94 = %s, want 0.05", diff2.RatString())
	}

	// Huge magnitude preserved to 1 cent without float64 ULP loss
	diff3 := Sub(mustParse(t, "1000000000000.05"), mustParse(t, "1000000000000.00"))
	if diff3.Cmp(mustParse(t, "0.05")) != 0 {
		t.Fatalf("large 1-cent diff = %s, want 0.05", diff3.RatString())
	}
}

func TestRoundingModesMidpointAndSensitivity(t *testing.T) {
	cases := []struct {
		raw   string
		scale int
		mode  string
		want  string
	}{
		// Positive and negative midpoints at 2 decimals
		{"2.505", 2, RoundHalfUp, "2.51"},
		{"-2.505", 2, RoundHalfUp, "-2.51"},
		{"2.505", 2, RoundHalfEven, "2.50"},
		{"2.515", 2, RoundHalfEven, "2.52"},
		{"-2.505", 2, RoundHalfEven, "-2.50"},
		{"-2.515", 2, RoundHalfEven, "-2.52"},
		{"2.505", 2, RoundFloor, "2.50"},
		{"-2.505", 2, RoundFloor, "-2.51"},
		{"2.501", 2, RoundCeil, "2.51"},
		{"-2.509", 2, RoundCeil, "-2.50"},
		{"2.509", 2, RoundTrunc, "2.50"},
		{"-2.509", 2, RoundTrunc, "-2.50"},

		// 1e-18 sensitivity off midpoint
		{"2.504999999999999999", 2, RoundHalfUp, "2.50"},
		{"2.505000000000000001", 2, RoundHalfEven, "2.51"},
		{"2.504999999999999999", 2, RoundHalfEven, "2.50"},

		// Alias modes & 0 scale
		{"2.5", 0, "", "3"},
		{"-2.5", 0, "half_up", "-3"},
		{"2.5", 0, "bankers", "2"},
		{"3.5", 0, "half_even", "4"},
		{"2.9", 0, "down", "2"},
	}
	for _, tc := range cases {
		r := mustParse(t, tc.raw)
		got, err := FormatFixed(r, tc.scale, tc.mode)
		if err != nil {
			t.Fatalf("FormatFixed(%s, %d, %s) err: %v", tc.raw, tc.scale, tc.mode, err)
		}
		if got != tc.want {
			t.Fatalf("FormatFixed(%s, %d, %s) = %q, want %q", tc.raw, tc.scale, tc.mode, got, tc.want)
		}
		rr, err := Round(r, tc.scale, tc.mode)
		if err != nil {
			t.Fatalf("Round err: %v", err)
		}
		if gotRR, _ := FormatFixed(rr, tc.scale, tc.mode); gotRR != tc.want {
			t.Fatalf("Round(%s) formatted = %q, want %q", tc.raw, gotRR, tc.want)
		}
	}
}

func TestMinorUnitsAndOverflowAndNilGuards(t *testing.T) {
	cents, err := ToMinorUnits(mustParse(t, "19.995"), 2, RoundHalfUp)
	if err != nil || cents != 2000 {
		t.Fatalf("ToMinorUnits(19.995) = (%d, %v), want (2000, nil)", cents, err)
	}
	s, err := FromMinorUnits(-5, 2)
	if err != nil || s != "-0.05" {
		t.Fatalf("FromMinorUnits(-5, 2) = (%q, %v), want (-0.05, nil)", s, err)
	}

	// Div by zero & nil guards
	if _, err := Div(mustParse(t, "1"), mustParse(t, "0")); !errors.Is(err, ErrDivisionByZero) {
		t.Fatalf("expected ErrDivisionByZero, got %v", err)
	}
	if _, err := Div(nil, big.NewRat(1, 1)); !errors.Is(err, ErrInvalidNumber) {
		t.Fatalf("expected ErrInvalidNumber on nil numerator, got %v", err)
	}
	if Add(nil, big.NewRat(2, 1)).Cmp(big.NewRat(2, 1)) != 0 {
		t.Fatalf("Add(nil, 2) failed")
	}
	if Sub(nil, big.NewRat(2, 1)).Cmp(big.NewRat(-2, 1)) != 0 {
		t.Fatalf("Sub(nil, 2) failed")
	}
	if Mul(nil, big.NewRat(2, 1)).Sign() != 0 || Abs(nil).Sign() != 0 {
		t.Fatalf("Mul/Abs nil guard failed")
	}

	// Giant *big.Rat bitlen check in Parse
	hugeInt := new(big.Int).Lsh(big.NewInt(1), MaxBigIntBits+1)
	if _, err := Parse(new(big.Rat).SetInt(hugeInt)); !errors.Is(err, ErrNumberTooLarge) {
		t.Fatalf("expected ErrNumberTooLarge on oversized *big.Rat, got %v", err)
	}

	// FormatNormalized must enforce MaxDecimalLen on non-integers
	bigNonInt := Add(mustParse(t, "1e63"), mustParse(t, "0.5"))
	if _, err := FormatNormalized(bigNonInt, MaxScale); !errors.Is(err, ErrNumberTooLarge) {
		t.Fatalf("expected ErrNumberTooLarge on 1e63+0.5, got %v", err)
	}

	// MaxInt64 minor units overflow
	overflow := new(big.Rat).SetInt64(math.MaxInt64)
	if _, err := ToMinorUnits(overflow, 2, RoundHalfUp); !errors.Is(err, ErrIntegerOverflow) {
		t.Fatalf("expected ErrIntegerOverflow, got %v", err)
	}

	// ValuesEqual
	if !ValuesEqual(json.Number("19.990"), json.Number("1.999e1")) {
		t.Fatal("19.990 should equal 1.999e1")
	}
	if ValuesEqual(json.Number("1"), "1") {
		t.Fatal("json.Number(\"1\") must not equal string \"1\"")
	}
}
