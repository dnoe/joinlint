package key

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const (
	MaxSteps    = 16
	MaxKeyBytes = 256
	MaxArgBytes = 256
	MaxRegexLen = 256
)

var (
	ErrInvalidNormalizeSpec = errors.New("invalid key normalization step")
	ErrInvalidKey           = errors.New("invalid correlation key")
	ErrEmptyKey             = errors.New("correlation key is empty after normalization")
	ErrKeyTooLong           = errors.New("correlation key exceeds maximum length")
)

type StepSpec struct {
	Op  string
	Arg string
	re  *regexp.Regexp
}

type Normalizer struct {
	Steps []StepSpec
}

// Compile compiles declarative key normalization rules into a deterministic pipeline.
func Compile(rawSteps []any) (*Normalizer, error) {
	if len(rawSteps) > MaxSteps {
		return nil, fmt.Errorf("%w: max %d steps allowed", ErrInvalidNormalizeSpec, MaxSteps)
	}
	steps := make([]StepSpec, 0, len(rawSteps))
	for i, item := range rawSteps {
		st, err := compileOne(item)
		if err != nil {
			return nil, fmt.Errorf("%w (step %d): %v", ErrInvalidNormalizeSpec, i, err)
		}
		steps = append(steps, st)
	}
	return &Normalizer{Steps: steps}, nil
}

func compileOne(item any) (StepSpec, error) {
	switch v := item.(type) {
	case string:
		op := strings.TrimSpace(v)
		switch op {
		case "trim", "upper", "lower", "strip_leading_zeros", "collapse_whitespace":
			return StepSpec{Op: op}, nil
		default:
			return StepSpec{}, fmt.Errorf("unknown step %q", op)
		}
	case map[string]any:
		if len(v) != 1 {
			return StepSpec{}, errors.New("object step must contain exactly one operation")
		}
		for k, rawArg := range v {
			arg, ok := rawArg.(string)
			if !ok {
				return StepSpec{}, fmt.Errorf("argument for %q must be a string", k)
			}
			if len(arg) > MaxArgBytes {
				return StepSpec{}, fmt.Errorf("argument for %q exceeds %d bytes", k, MaxArgBytes)
			}
			switch k {
			case "strip_prefix", "strip_suffix", "strip_chars":
				if arg == "" {
					return StepSpec{}, fmt.Errorf("%q requires a non-empty argument", k)
				}
				return StepSpec{Op: k, Arg: arg}, nil
			case "regex_extract":
				if arg == "" || len(arg) > MaxRegexLen {
					return StepSpec{}, fmt.Errorf("regex_extract pattern must be 1..%d chars", MaxRegexLen)
				}
				re, err := regexp.Compile(arg)
				if err != nil {
					return StepSpec{}, fmt.Errorf("invalid regex_extract pattern %q: %v", arg, err)
				}
				return StepSpec{Op: k, Arg: arg, re: re}, nil
			default:
				return StepSpec{}, fmt.Errorf("unknown parameterized step %q", k)
			}
		}
	default:
		return StepSpec{}, fmt.Errorf("unsupported step type %T", item)
	}
	return StepSpec{}, errors.New("unreachable")
}

// Normalize applies the configured steps deterministically and rejects empty, control-char, or oversized keys.
func (n *Normalizer) Normalize(raw string) (string, error) {
	if len(raw) > MaxKeyBytes*4 {
		return "", fmt.Errorf("%w: input exceeds bounds", ErrKeyTooLong)
	}
	if hasASCIIControlChar(raw) {
		return "", fmt.Errorf("%w: control characters are not allowed in correlation key", ErrInvalidKey)
	}
	cur := raw
	if n != nil {
		for _, st := range n.Steps {
			switch st.Op {
			case "trim":
				cur = strings.TrimSpace(cur)
			case "upper":
				cur = strings.ToUpper(cur)
			case "lower":
				cur = strings.ToLower(cur)
			case "collapse_whitespace":
				cur = strings.Join(strings.Fields(cur), " ")
			case "strip_prefix":
				cur = strings.TrimPrefix(cur, st.Arg)
			case "strip_suffix":
				cur = strings.TrimSuffix(cur, st.Arg)
			case "strip_chars":
				cur = removeChars(cur, st.Arg)
			case "strip_leading_zeros":
				cur = stripLeadingZeros(cur)
			case "regex_extract":
				matches := st.re.FindStringSubmatch(cur)
				if len(matches) == 0 {
					return "", fmt.Errorf("%w: key %q did not match regex_extract %q", ErrEmptyKey, cur, st.Arg)
				}
				if len(matches) > 1 {
					picked := ""
					for _, g := range matches[1:] {
						if g != "" {
							picked = g
							break
						}
					}
					if picked == "" {
						return "", fmt.Errorf("%w: key %q matched regex_extract %q with empty capture group", ErrEmptyKey, cur, st.Arg)
					}
					cur = picked
				} else {
					cur = matches[0]
				}
			}
		}
	}
	cur = strings.TrimSpace(cur)
	if hasASCIIControlChar(cur) {
		return "", fmt.Errorf("%w: control characters are not allowed in correlation key", ErrInvalidKey)
	}
	if cur == "" {
		return "", ErrEmptyKey
	}
	if len(cur) > MaxKeyBytes {
		return "", fmt.Errorf("%w: normalized key exceeds %d bytes", ErrKeyTooLong, MaxKeyBytes)
	}
	return cur, nil
}

func hasASCIIControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b == 0x7f {
			return true
		}
	}
	return false
}

func removeChars(s, cut string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if !strings.ContainsRune(cut, r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func stripLeadingZeros(s string) string {
	if s == "" {
		return ""
	}
	i := 0
	for i < len(s) && s[i] == '0' {
		i++
	}
	if i == len(s) {
		return "0"
	}
	return s[i:]
}
