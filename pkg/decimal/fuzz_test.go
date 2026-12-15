package decimal

import (
	"encoding/json"
	"math/big"
	"strings"
	"testing"
)

func FuzzDecimalParseAndRound(f *testing.F) {
	seeds := []string{
		"0", "-0", "0.00", "1250.05", "1e-18", "1e-300", "1e300",
		"+1.23", ".5", "12.", "007", "1e301", "-1e-301", "1e63",
		"9999999999999999999999999999999999999999999999999999999999999999",
		"", "NaN", "Inf", "+Infinity", "1e999", "--1", "1.2.3",
	}
	for _, s := range seeds {
		f.Add(s, uint8(2), uint8(0))
	}

	modes := []string{RoundHalfUp, RoundHalfEven, RoundFloor, RoundCeil, RoundTrunc}
	f.Fuzz(func(t *testing.T, raw string, scaleSeed, modeSeed uint8) {
		scale := int(scaleSeed % (MaxScale + 1))
		mode := modes[int(modeSeed)%len(modes)]

		synErr := ValidateSyntax(raw)
		jsonErr := ValidateJSONNumber(raw)
		if jsonErr == nil && synErr != nil {
			t.Fatalf("ValidateJSONNumber accepted %q while ValidateSyntax rejected: %v", raw, synErr)
		}

		r, err := Parse(raw)
		if err != nil {
			return
		}
		if err := ValidateRat(r); err != nil {
			// Extreme parsed strings like 1e300 still fit under MaxBigIntBits (10^300 < 2^1000).
			t.Fatalf("Parse(%q) returned invalid rat: %v", raw, err)
		}

		rounded, err := Round(r, scale, mode)
		if err != nil {
			t.Fatalf("Round(%q) err: %v", raw, err)
		}
		fixed, err := FormatFixed(r, scale, mode)
		if err != nil {
			t.Fatalf("FormatFixed(%q) err: %v", raw, err)
		}
		rFromFixed, ok := new(big.Rat).SetString(fixed)
		if !ok {
			t.Fatalf("SetString(FormatFixed(%q)=%q) failed", raw, fixed)
		}
		if len(fixed) <= MaxDecimalLen {
			pFromFixed, pErr := Parse(fixed)
			if pErr != nil {
				t.Fatalf("Parse(FormatFixed(%q)=%q) err: %v", raw, fixed, pErr)
			}
			rFromFixed = pFromFixed
		}
		if rFromFixed.Cmp(rounded) != 0 {
			t.Fatalf("Round vs FormatFixed mismatch for %q: %s vs %s", raw, rounded.RatString(), rFromFixed.RatString())
		}

		if units, uErr := ToMinorUnits(r, scale, mode); uErr == nil {
			fromU, fErr := FromMinorUnits(units, scale)
			if fErr != nil {
				t.Fatalf("FromMinorUnits(%d, %d) err: %v", units, scale, fErr)
			}
			// Negative zero edge case: -0.00 formats as 0.00 from 0 minor units.
			if fromU != strings.TrimPrefix(fixed, "-") || (fromU != fixed && fixed != "-0."+strings.Repeat("0", scale) && fixed != "-0") {
				if fixed != "-0" && fixed != "-0."+strings.Repeat("0", scale) && fromU != fixed {
					t.Fatalf("ToMinorUnits/FromMinorUnits mismatch for %q: %q vs %q", raw, fromU, fixed)
				}
			}
		}

		if norm, nErr := FormatNormalized(r, scale); nErr == nil {
			if jErr := ValidateJSONNumber(norm.String()); jErr != nil {
				t.Fatalf("FormatNormalized(%q) produced non-RFC8259 JSON number %q: %v", raw, norm, jErr)
			}
			if !ValuesEqual(norm, rounded) {
				if mode == RoundHalfUp && !ValuesEqual(json.Number(fixed), norm) {
					t.Fatalf("ValuesEqual failed for norm=%q vs fixed=%q", norm, fixed)
				}
			}
		}

		// ValuesEqual symmetry and reflexivity on exact numeric types
		if !ValuesEqual(r, new(big.Rat).Set(r)) {
			t.Fatalf("ValuesEqual not reflexive for %q", raw)
		}
	})
}
