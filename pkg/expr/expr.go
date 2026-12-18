package expr

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/dnoe/joinlint/pkg/decimal"
	"github.com/dnoe/joinlint/pkg/ir"
	"github.com/dnoe/joinlint/pkg/jsonpath"
)

const (
	MaxExprLen   = 1024
	MaxCallDepth = 16
	MaxSeqItems  = 4096
)

var (
	ErrInvalidExpr = errors.New("invalid expression")
	ErrEval        = errors.New("expression evaluation error")
)

type EvalBudget struct {
	Ctx      context.Context
	MaxNodes int
	Nodes    int
}

func (b *EvalBudget) Step() error {
	if b == nil {
		return nil
	}
	b.Nodes++
	if b.Ctx != nil && (b.Nodes&63 == 0 || b.Nodes == 1) {
		if err := b.Ctx.Err(); err != nil {
			return fmt.Errorf("%w: evaluation canceled: %v", ErrEval, err)
		}
	}
	if b.MaxNodes > 0 && b.Nodes > b.MaxNodes {
		return fmt.Errorf("%w: evaluation step budget exceeded (%d)", ErrEval, b.MaxNodes)
	}
	return nil
}

type EvalContext struct {
	Scope     jsonpath.Scope
	SlotReady map[string]bool
	Budget    *EvalBudget
}

type Program struct {
	raw    string
	root   node
	idents []string
	paths  []jsonpath.CompiledPath
}

func (p *Program) Source() string   { return p.raw }
func (p *Program) Idents() []string { return append([]string(nil), p.idents...) }
func (p *Program) Paths() []jsonpath.CompiledPath {
	return append([]jsonpath.CompiledPath(nil), p.paths...)
}
func (p *Program) Evaluate(ec EvalContext) (ir.Value, error) {
	if p == nil || p.root == nil {
		return ir.Null(), nil
	}
	v, _, err := evalExprNode(p.root, ec, 0)
	return v, err
}

func (p *Program) EvaluateBool(ec EvalContext) (bool, error) {
	v, err := p.Evaluate(ec)
	if err != nil {
		return false, err
	}
	return truthy(v), nil
}

func Compile(src string) (*Program, error) {
	trimmed := strings.TrimSpace(src)
	if trimmed == "" || len(trimmed) > MaxExprLen {
		return nil, fmt.Errorf("%w: expression empty or exceeds %d chars", ErrInvalidExpr, MaxExprLen)
	}
	lex := &lexer{src: trimmed}
	toks, err := lex.tokenize()
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	root, err := p.parseOr(0)
	if err != nil {
		return nil, err
	}
	if p.cur().kind != tokEOF {
		return nil, fmt.Errorf("%w: unexpected token %q", ErrInvalidExpr, p.cur().val)
	}
	seen := make(map[string]bool)
	var idents []string
	collectIdents(root, seen, &idents)
	var paths []jsonpath.CompiledPath
	collectPaths(root, &paths)
	return &Program{raw: trimmed, root: root, idents: idents, paths: paths}, nil
}

type tokKind int

const (
	tokEOF tokKind = iota
	tokLParen
	tokRParen
	tokComma
	tokOr
	tokAnd
	tokNot
	tokEq
	tokNeq
	tokLt
	tokLte
	tokGt
	tokGte
	tokStr
	tokNum
	tokBool
	tokNull
	tokPath
	tokIdent
)

type token struct {
	kind tokKind
	val  string
	bval bool
}

type lexer struct {
	src string
	pos int
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func (l *lexer) tokenize() ([]token, error) {
	var out []token
	for l.pos < len(l.src) {
		ch := l.src[l.pos]
		if isASCIIWhitespace(ch) {
			l.pos++
			continue
		}
		if ch >= 0x80 {
			r, size := utf8.DecodeRuneInString(l.src[l.pos:])
			if unicode.IsSpace(r) {
				l.pos += size
				continue
			}
		}
		switch {
		case ch == '(':
			out = append(out, token{kind: tokLParen, val: "("})
			l.pos++
		case ch == ')':
			out = append(out, token{kind: tokRParen, val: ")"})
			l.pos++
		case ch == ',':
			out = append(out, token{kind: tokComma, val: ","})
			l.pos++
		case ch == '&' && l.peek(1) == '&':
			out = append(out, token{kind: tokAnd, val: "&&"})
			l.pos += 2
		case ch == '|' && l.peek(1) == '|':
			out = append(out, token{kind: tokOr, val: "||"})
			l.pos += 2
		case ch == '=' && l.peek(1) == '=':
			out = append(out, token{kind: tokEq, val: "=="})
			l.pos += 2
		case ch == '!' && l.peek(1) == '=':
			out = append(out, token{kind: tokNeq, val: "!="})
			l.pos += 2
		case ch == '!':
			out = append(out, token{kind: tokNot, val: "!"})
			l.pos++
		case ch == '<' && l.peek(1) == '=':
			out = append(out, token{kind: tokLte, val: "<="})
			l.pos += 2
		case ch == '<':
			out = append(out, token{kind: tokLt, val: "<"})
			l.pos++
		case ch == '>' && l.peek(1) == '=':
			out = append(out, token{kind: tokGte, val: ">="})
			l.pos += 2
		case ch == '>':
			out = append(out, token{kind: tokGt, val: ">"})
			l.pos++
		case ch == '"' || ch == '\'':
			s, err := l.readString(ch)
			if err != nil {
				return nil, err
			}
			out = append(out, token{kind: tokStr, val: s})
		case ch == '$':
			p, err := l.readPath()
			if err != nil {
				return nil, err
			}
			out = append(out, token{kind: tokPath, val: p})
		case (ch >= '0' && ch <= '9') || (ch == '-' && l.peek(1) >= '0' && l.peek(1) <= '9'):
			num, err := l.readNumber()
			if err != nil {
				return nil, err
			}
			out = append(out, token{kind: tokNum, val: num})
		case isIdentStart(ch):
			id := l.readIdent()
			switch id {
			case "true":
				out = append(out, token{kind: tokBool, val: id, bval: true})
			case "false":
				out = append(out, token{kind: tokBool, val: id, bval: false})
			case "null":
				out = append(out, token{kind: tokNull, val: id})
			case "AND", "and":
				out = append(out, token{kind: tokAnd, val: "&&"})
			case "OR", "or":
				out = append(out, token{kind: tokOr, val: "||"})
			case "NOT", "not":
				out = append(out, token{kind: tokNot, val: "!"})
			default:
				out = append(out, token{kind: tokIdent, val: id})
			}
		default:
			return nil, fmt.Errorf("%w: unexpected character %q at offset %d", ErrInvalidExpr, ch, l.pos)
		}
	}
	out = append(out, token{kind: tokEOF})
	return out, nil
}

func (l *lexer) peek(off int) byte {
	if l.pos+off >= len(l.src) {
		return 0
	}
	return l.src[l.pos+off]
}

func (l *lexer) readString(quote byte) (string, error) {
	l.pos++ // skip opening quote
	var b strings.Builder
	for l.pos < len(l.src) {
		ch := l.src[l.pos]
		if ch == quote {
			l.pos++
			return b.String(), nil
		}
		if ch == '\\' {
			l.pos++
			if l.pos >= len(l.src) {
				return "", fmt.Errorf("%w: unterminated string escape", ErrInvalidExpr)
			}
			esc := l.src[l.pos]
			l.pos++
			switch esc {
			case '\\', '"', '\'':
				b.WriteByte(esc)
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			default:
				b.WriteByte(esc)
			}
			continue
		}
		b.WriteByte(ch)
		l.pos++
	}
	return "", fmt.Errorf("%w: unterminated string literal", ErrInvalidExpr)
}

func (l *lexer) readPath() (string, error) {
	start := l.pos
	l.pos++ // skip '$'
	bracket := 0
	var inQ byte
	for l.pos < len(l.src) {
		ch := l.src[l.pos]
		if inQ != 0 {
			if ch == '\\' && l.pos+1 < len(l.src) {
				l.pos += 2
				continue
			}
			if ch == inQ {
				inQ = 0
			}
			l.pos++
			continue
		}
		if ch == '[' {
			bracket++
			l.pos++
			continue
		}
		if ch == ']' && bracket > 0 {
			bracket--
			l.pos++
			continue
		}
		if (ch == '\'' || ch == '"') && bracket > 0 {
			inQ = ch
			l.pos++
			continue
		}
		if bracket == 0 && (isASCIIWhitespace(ch) || ch == ')' || ch == ',' || ch == '=' || ch == '!' || ch == '<' || ch == '>' || ch == '&' || ch == '|') {
			break
		}
		l.pos++
	}
	if bracket != 0 {
		return "", fmt.Errorf("%w: unclosed '[' in path", ErrInvalidExpr)
	}
	return l.src[start:l.pos], nil
}

func (l *lexer) readNumber() (string, error) {
	start := l.pos
	if l.src[l.pos] == '-' {
		l.pos++
	}
	for l.pos < len(l.src) {
		ch := l.src[l.pos]
		if (ch >= '0' && ch <= '9') || ch == '.' || ch == 'e' || ch == 'E' || ((ch == '+' || ch == '-') && l.pos > start && (l.src[l.pos-1] == 'e' || l.src[l.pos-1] == 'E')) {
			l.pos++
			continue
		}
		break
	}
	raw := l.src[start:l.pos]
	if err := decimal.ValidateJSONNumber(raw); err != nil {
		return "", fmt.Errorf("%w: invalid number %q: %v", ErrInvalidExpr, raw, err)
	}
	return raw, nil
}

func isIdentStart(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
}

func (l *lexer) readIdent() string {
	start := l.pos
	for l.pos < len(l.src) {
		ch := l.src[l.pos]
		if isIdentStart(ch) || (ch >= '0' && ch <= '9') || ch == '-' {
			// Stop before unary or whitespace? '-' allowed in slot names only if not followed by space/digit? Wait: keep '-' allowed inside slot names like "erp-po" except if followed by nothing/operator.
			l.pos++
			continue
		}
		break
	}
	return l.src[start:l.pos]
}

type node interface {
	eval(ec EvalContext, depth int) (ir.Value, error)
}

type literalNode struct{ val ir.Value }

func (n *literalNode) eval(ec EvalContext, _ int) (ir.Value, error) {
	if err := ec.Budget.Step(); err != nil {
		return ir.Null(), err
	}
	return n.val, nil
}

type identNode struct{ name string }

func (n *identNode) eval(ec EvalContext, _ int) (ir.Value, error) {
	if err := ec.Budget.Step(); err != nil {
		return ir.Null(), err
	}
	if ec.SlotReady != nil {
		if ready, ok := ec.SlotReady[n.name]; ok {
			return ir.Bool(ready), nil
		}
	}
	return ir.Bool(false), nil
}

type pathNode struct{ compiled jsonpath.CompiledPath }

func (n *pathNode) eval(ec EvalContext, _ int) (ir.Value, error) {
	if err := ec.Budget.Step(); err != nil {
		return ir.Null(), err
	}
	v, ok := n.compiled.EvalSingle(ec.Scope)
	if !ok {
		return ir.Null(), nil
	}
	return v, nil
}

func (n *pathNode) exists(ec EvalContext) (bool, error) {
	if err := ec.Budget.Step(); err != nil {
		return false, err
	}
	if n.compiled.HasWildcard() {
		return len(n.compiled.EvalAll(ec.Scope)) > 0, nil
	}
	v, ok := n.compiled.EvalSingle(ec.Scope)
	return ok && v.Kind != ir.KindNull, nil
}

func (n *pathNode) evalSeq(ec EvalContext) ([]ir.Value, error) {
	if err := ec.Budget.Step(); err != nil {
		return nil, err
	}
	return n.compiled.EvalSequence(ec.Scope), nil
}

type notNode struct{ inner node }

func evalExprNode(n node, ec EvalContext, depth int) (ir.Value, bool, error) {
	switch x := n.(type) {
	case *notNode:
		return x.eval3(ec, depth)
	case *chainLogicNode:
		return x.eval3(ec, depth)
	case *cmpNode:
		return x.eval3(ec, depth)
	default:
		v, err := n.eval(ec, depth)
		return v, false, err
	}
}

func (n *notNode) eval(ec EvalContext, depth int) (ir.Value, error) {
	v, _, err := n.eval3(ec, depth)
	return v, err
}

func (n *notNode) eval3(ec EvalContext, depth int) (ir.Value, bool, error) {
	if depth >= MaxCallDepth {
		return ir.Null(), false, fmt.Errorf("%w: max expression depth exceeded", ErrEval)
	}
	if err := ec.Budget.Step(); err != nil {
		return ir.Null(), false, err
	}
	v, unk, err := evalExprNode(n.inner, ec, depth+1)
	if err != nil {
		return ir.Null(), false, err
	}
	if unk {
		// Propagate three-valued unknown across negation so !(null < x) never evaluates to true.
		return ir.Null(), true, nil
	}
	return ir.Bool(!truthy(v)), false, nil
}

type chainLogicNode struct {
	op    tokKind
	terms []node
}

func (n *chainLogicNode) eval(ec EvalContext, depth int) (ir.Value, error) {
	v, _, err := n.eval3(ec, depth)
	return v, err
}

func (n *chainLogicNode) eval3(ec EvalContext, depth int) (ir.Value, bool, error) {
	if depth >= MaxCallDepth {
		return ir.Null(), false, fmt.Errorf("%w: max expression depth exceeded", ErrEval)
	}
	if err := ec.Budget.Step(); err != nil {
		return ir.Null(), false, err
	}
	hasUnknown := false
	for _, term := range n.terms {
		v, unk, err := evalExprNode(term, ec, depth+1)
		if err != nil {
			return ir.Null(), false, err
		}
		if unk {
			hasUnknown = true
			continue
		}
		t := truthy(v)
		if n.op == tokAnd && !t {
			return ir.Bool(false), false, nil
		}
		if n.op == tokOr && t {
			return ir.Bool(true), false, nil
		}
	}
	if hasUnknown {
		return ir.Null(), true, nil
	}
	if n.op == tokAnd {
		return ir.Bool(true), false, nil
	}
	return ir.Bool(false), false, nil
}

type cmpNode struct {
	op          tokKind
	left, right node
}

func (n *cmpNode) eval(ec EvalContext, depth int) (ir.Value, error) {
	v, _, err := n.eval3(ec, depth)
	return v, err
}

func (n *cmpNode) eval3(ec EvalContext, depth int) (ir.Value, bool, error) {
	if depth >= MaxCallDepth {
		return ir.Null(), false, fmt.Errorf("%w: max expression depth exceeded", ErrEval)
	}
	if err := ec.Budget.Step(); err != nil {
		return ir.Null(), false, err
	}
	lr, lv, lNull, lNum, err := evalOperandForCmp(n.left, ec, depth+1, n.op == tokEq || n.op == tokNeq)
	if err != nil {
		return ir.Null(), false, err
	}
	rr, rv, rNull, rNum, err := evalOperandForCmp(n.right, ec, depth+1, n.op == tokEq || n.op == tokNeq)
	if err != nil {
		return ir.Null(), false, err
	}
	if n.op == tokEq || n.op == tokNeq {
		eq := false
		if lNull || rNull {
			eq = lNull && rNull
		} else if lr != nil && rr != nil && (lNum || rNum) {
			eq = lr.Cmp(rr) == 0
		} else if lr != nil && lNum && rv.Kind == ir.KindString {
			if decimal.ValidateJSONNumber(rv.Str) == nil {
				if parsed, pErr := decimal.Parse(rv.Str); pErr == nil {
					eq = lr.Cmp(parsed) == 0
				}
			}
		} else if rr != nil && rNum && lv.Kind == ir.KindString {
			if decimal.ValidateJSONNumber(lv.Str) == nil {
				if parsed, pErr := decimal.Parse(lv.Str); pErr == nil {
					eq = parsed.Cmp(rr) == 0
				}
			}
		} else {
			eq = ir.Equal(lv, rv)
		}
		if n.op == tokNeq {
			return ir.Bool(!eq), false, nil
		}
		return ir.Bool(eq), false, nil
	}
	if lNull || rNull {
		return ir.Null(), true, nil
	}
	if lr == nil {
		var rErr error
		lr, rErr = toRat(lv)
		if rErr != nil {
			return ir.Null(), false, rErr
		}
	}
	if rr == nil {
		var rErr error
		rr, rErr = toRat(rv)
		if rErr != nil {
			return ir.Null(), false, rErr
		}
	}
	cmp := lr.Cmp(rr)
	switch n.op {
	case tokLt:
		return ir.Bool(cmp < 0), false, nil
	case tokLte:
		return ir.Bool(cmp <= 0), false, nil
	case tokGt:
		return ir.Bool(cmp > 0), false, nil
	case tokGte:
		return ir.Bool(cmp >= 0), false, nil
	default:
		return ir.Null(), false, fmt.Errorf("%w: unknown comparison operator", ErrEval)
	}
}

type callNode struct {
	name string
	args []node
}

func (n *callNode) eval(ec EvalContext, depth int) (ir.Value, error) {
	if depth >= MaxCallDepth {
		return ir.Null(), fmt.Errorf("%w: max expression depth exceeded", ErrEval)
	}
	if err := ec.Budget.Step(); err != nil {
		return ir.Null(), err
	}
	switch n.name {
	case "exists":
		if p, ok := n.args[0].(*pathNode); ok {
			b, err := p.exists(ec)
			if err != nil {
				return ir.Null(), err
			}
			return ir.Bool(b), nil
		}
		v, err := n.args[0].eval(ec, depth+1)
		if err != nil {
			return ir.Null(), err
		}
		return ir.Bool(v.Kind != ir.KindNull), nil
	case "count":
		items, err := evalArgSequence(n.args[0], ec, depth+1)
		if err != nil {
			return ir.Null(), err
		}
		return ir.MustInt64(int64(len(items))), nil
	case "sum":
		acc, err := evalSumRat(n.args[0], ec, depth+1)
		if err != nil {
			return ir.Null(), err
		}
		num, err := decimal.FormatNormalized(acc, decimal.MaxScale)
		if err != nil {
			return ir.Null(), err
		}
		return ir.Number(num.String())
	case "min", "max":
		best, isNull, err := evalMinMaxRat(n.name, n.args, ec, depth+1)
		if err != nil {
			return ir.Null(), err
		}
		if isNull {
			return ir.Null(), nil
		}
		num, err := decimal.FormatNormalized(best, decimal.MaxScale)
		if err != nil {
			return ir.Null(), err
		}
		return ir.Number(num.String())
	case "abs", "dec_abs":
		r, isNull, err := evalRat(n.args[0], ec, depth+1)
		if err != nil {
			return ir.Null(), fmt.Errorf("%w: %s(): %v", ErrEval, n.name, err)
		}
		if isNull {
			return ir.Null(), fmt.Errorf("%w: %s(): expected decimal or number, got null", ErrEval, n.name)
		}
		r = new(big.Rat).Abs(r)
		num, err := decimal.FormatNormalized(r, decimal.MaxScale)
		if err != nil {
			return ir.Null(), err
		}
		return ir.Number(num.String())
	case "dec_add", "dec_sub", "dec_mul":
		out, err := evalArithRat(n.name, n.args[0], n.args[1], ec, depth+1)
		if err != nil {
			return ir.Null(), err
		}
		num, err := decimal.FormatNormalized(out, decimal.MaxScale)
		if err != nil {
			return ir.Null(), err
		}
		return ir.Number(num.String())
	case "dec_eq", "dec_cmp":
		ar, aNull, err := evalRatAllowNull(n.args[0], ec, depth+1)
		if err != nil {
			return ir.Null(), err
		}
		br, bNull, err := evalRatAllowNull(n.args[1], ec, depth+1)
		if err != nil {
			return ir.Null(), err
		}
		if aNull || bNull {
			if n.name == "dec_eq" {
				return ir.Bool(false), nil
			}
			return ir.Null(), nil
		}
		c := ar.Cmp(br)
		if n.name == "dec_eq" {
			return ir.Bool(c == 0), nil
		}
		return ir.MustInt64(int64(c)), nil
	case "dec_div":
		ar, aNull, err := evalRat(n.args[0], ec, depth+1)
		if err != nil {
			return ir.Null(), err
		}
		if aNull {
			return ir.Null(), fmt.Errorf("%w: expected decimal or number, got null", ErrEval)
		}
		br, bNull, err := evalRat(n.args[1], ec, depth+1)
		if err != nil {
			return ir.Null(), err
		}
		if bNull {
			return ir.Null(), fmt.Errorf("%w: expected decimal or number, got null", ErrEval)
		}
		scale := 6
		mode := decimal.RoundHalfUp
		if len(n.args) >= 3 {
			sv, err := n.args[2].eval(ec, depth+1)
			if err != nil {
				return ir.Null(), err
			}
			sc, err := toInt(sv)
			if err != nil {
				return ir.Null(), err
			}
			scale = sc
		}
		if len(n.args) >= 4 {
			mv, err := n.args[3].eval(ec, depth+1)
			if err != nil {
				return ir.Null(), err
			}
			ms, err := mv.ScalarString()
			if err != nil {
				return ir.Null(), err
			}
			mode = ms
		}
		q, err := decimal.Div(ar, br)
		if err != nil {
			return ir.Null(), err
		}
		rq, err := decimal.Round(q, scale, mode)
		if err != nil {
			return ir.Null(), err
		}
		num, err := decimal.FormatNormalized(rq, scale)
		if err != nil {
			return ir.Null(), err
		}
		return ir.Number(num.String())
	case "dec_round":
		xr, xNull, err := evalRat(n.args[0], ec, depth+1)
		if err != nil {
			return ir.Null(), err
		}
		if xNull {
			return ir.Null(), fmt.Errorf("%w: expected decimal or number, got null", ErrEval)
		}
		sv, err := n.args[1].eval(ec, depth+1)
		if err != nil {
			return ir.Null(), err
		}
		sc, err := toInt(sv)
		if err != nil {
			return ir.Null(), err
		}
		mode := decimal.RoundHalfUp
		if len(n.args) >= 3 {
			mv, err := n.args[2].eval(ec, depth+1)
			if err != nil {
				return ir.Null(), err
			}
			ms, err := mv.ScalarString()
			if err != nil {
				return ir.Null(), err
			}
			mode = ms
		}
		rr, err := decimal.Round(xr, sc, mode)
		if err != nil {
			return ir.Null(), err
		}
		num, err := decimal.FormatNormalized(rr, sc)
		if err != nil {
			return ir.Null(), err
		}
		return ir.Number(num.String())
	case "coalesce":
		for _, a := range n.args {
			v, err := a.eval(ec, depth+1)
			if err != nil {
				return ir.Null(), err
			}
			if v.Kind == ir.KindNull {
				continue
			}
			if v.Kind == ir.KindString && strings.TrimSpace(v.Str) == "" {
				continue
			}
			return v, nil
		}
		return ir.Null(), nil
	case "upper", "lower", "trim":
		v, err := n.args[0].eval(ec, depth+1)
		if err != nil {
			return ir.Null(), err
		}
		s, err := v.ScalarString()
		if err != nil {
			return ir.Null(), err
		}
		switch n.name {
		case "upper":
			return ir.String(strings.ToUpper(s)), nil
		case "lower":
			return ir.String(strings.ToLower(s)), nil
		default:
			return ir.String(strings.TrimSpace(s)), nil
		}
	case "contains", "starts_with", "ends_with":
		av, err := n.args[0].eval(ec, depth+1)
		if err != nil {
			return ir.Null(), err
		}
		bv, err := n.args[1].eval(ec, depth+1)
		if err != nil {
			return ir.Null(), err
		}
		as, err := av.ScalarString()
		if err != nil {
			return ir.Null(), err
		}
		bs, err := bv.ScalarString()
		if err != nil {
			return ir.Null(), err
		}
		switch n.name {
		case "contains":
			return ir.Bool(strings.Contains(as, bs)), nil
		case "starts_with":
			return ir.Bool(strings.HasPrefix(as, bs)), nil
		default:
			return ir.Bool(strings.HasSuffix(as, bs)), nil
		}
	case "len":
		v, err := n.args[0].eval(ec, depth+1)
		if err != nil {
			return ir.Null(), err
		}
		switch v.Kind {
		case ir.KindNull:
			return ir.MustInt64(0), nil
		case ir.KindString:
			return ir.MustInt64(int64(len(v.Str))), nil
		case ir.KindArray:
			return ir.MustInt64(int64(len(v.Arr))), nil
		case ir.KindObject:
			return ir.MustInt64(int64(len(v.Fields))), nil
		default:
			return ir.Null(), fmt.Errorf("%w: len() unsupported kind %s", ErrEval, v.Kind)
		}
	case "concat":
		var b strings.Builder
		for _, a := range n.args {
			v, err := a.eval(ec, depth+1)
			if err != nil {
				return ir.Null(), err
			}
			switch v.Kind {
			case ir.KindNull:
				continue
			case ir.KindString:
				if b.Len()+len(v.Str) > ir.MaxScalarStringBytes {
					return ir.Null(), fmt.Errorf("%w: concat() exceeds max string size", ErrEval)
				}
				b.WriteString(v.Str)
			case ir.KindNumber:
				ns := v.Num.String()
				if b.Len()+len(ns) > ir.MaxScalarStringBytes {
					return ir.Null(), fmt.Errorf("%w: concat() exceeds max string size", ErrEval)
				}
				b.WriteString(ns)
			default:
				return ir.Null(), fmt.Errorf("%w: concat() unsupported kind %s", ErrEval, v.Kind)
			}
		}
		return ir.String(b.String()), nil
	case "join_key":
		var b strings.Builder
		for i, a := range n.args {
			v, err := a.eval(ec, depth+1)
			if err != nil {
				return ir.Null(), err
			}
			var s string
			switch v.Kind {
			case ir.KindNull:
				return ir.Null(), nil
			case ir.KindString:
				s = v.Str
			case ir.KindNumber:
				s = v.Num.String()
			default:
				return ir.Null(), fmt.Errorf("%w: join_key() unsupported kind %s", ErrEval, v.Kind)
			}
			if strings.TrimSpace(s) == "" {
				return ir.Null(), nil
			}
			part := strconv.Itoa(len(s)) + ":" + s
			if i > 0 {
				part = "|" + part
			}
			if b.Len()+len(part) > ir.MaxScalarStringBytes {
				return ir.Null(), fmt.Errorf("%w: join_key() exceeds max string size", ErrEval)
			}
			b.WriteString(part)
		}
		return ir.String(b.String()), nil
	default:
		return ir.Null(), fmt.Errorf("%w: unknown function %q", ErrInvalidExpr, n.name)
	}
}

func evalArgSequence(arg node, ec EvalContext, depth int) ([]ir.Value, error) {
	if pn, ok := arg.(*pathNode); ok {
		items, err := pn.evalSeq(ec)
		if err != nil {
			return nil, err
		}
		if len(items) > MaxSeqItems {
			return nil, fmt.Errorf("%w: sequence exceeds %d items", ErrEval, MaxSeqItems)
		}
		return items, nil
	}
	v, err := arg.eval(ec, depth)
	if err != nil {
		return nil, err
	}
	if v.Kind == ir.KindNull {
		return nil, nil
	}
	if v.Kind == ir.KindArray {
		if len(v.Arr) > MaxSeqItems {
			return nil, fmt.Errorf("%w: sequence exceeds %d items", ErrEval, MaxSeqItems)
		}
		return v.Arr, nil
	}
	return []ir.Value{v}, nil
}

type parser struct {
	toks []token
	pos  int
}

func (p *parser) cur() token {
	if p.pos >= len(p.toks) {
		return token{kind: tokEOF}
	}
	return p.toks[p.pos]
}

func (p *parser) next() token {
	t := p.cur()
	if p.pos < len(p.toks) {
		p.pos++
	}
	return t
}

func (p *parser) parseOr(depth int) (node, error) {
	if depth >= MaxCallDepth {
		return nil, fmt.Errorf("%w: max nesting depth exceeded", ErrInvalidExpr)
	}
	left, err := p.parseAnd(depth)
	if err != nil {
		return nil, err
	}
	if p.cur().kind != tokOr {
		return left, nil
	}
	terms := []node{left}
	for p.cur().kind == tokOr {
		p.next()
		right, err := p.parseAnd(depth)
		if err != nil {
			return nil, err
		}
		terms = append(terms, right)
	}
	return &chainLogicNode{op: tokOr, terms: terms}, nil
}

func (p *parser) parseAnd(depth int) (node, error) {
	left, err := p.parseCmp(depth)
	if err != nil {
		return nil, err
	}
	if p.cur().kind != tokAnd {
		return left, nil
	}
	terms := []node{left}
	for p.cur().kind == tokAnd {
		p.next()
		right, err := p.parseCmp(depth)
		if err != nil {
			return nil, err
		}
		terms = append(terms, right)
	}
	return &chainLogicNode{op: tokAnd, terms: terms}, nil
}

func (p *parser) parseCmp(depth int) (node, error) {
	left, err := p.parseUnary(depth)
	if err != nil {
		return nil, err
	}
	switch p.cur().kind {
	case tokEq, tokNeq, tokLt, tokLte, tokGt, tokGte:
		op := p.next().kind
		right, err := p.parseUnary(depth)
		if err != nil {
			return nil, err
		}
		return &cmpNode{op: op, left: left, right: right}, nil
	}
	return left, nil
}

func (p *parser) parseUnary(depth int) (node, error) {
	if depth >= MaxCallDepth {
		return nil, fmt.Errorf("%w: max nesting depth exceeded", ErrInvalidExpr)
	}
	if p.cur().kind == tokNot {
		p.next()
		inner, err := p.parseUnary(depth + 1)
		if err != nil {
			return nil, err
		}
		return &notNode{inner: inner}, nil
	}
	return p.parsePrimary(depth)
}

func (p *parser) parsePrimary(depth int) (node, error) {
	if depth >= MaxCallDepth {
		return nil, fmt.Errorf("%w: max nesting depth exceeded", ErrInvalidExpr)
	}
	t := p.next()
	switch t.kind {
	case tokLParen:
		inner, err := p.parseOr(depth + 1)
		if err != nil {
			return nil, err
		}
		if p.cur().kind != tokRParen {
			return nil, fmt.Errorf("%w: expected ')'", ErrInvalidExpr)
		}
		p.next()
		return inner, nil
	case tokStr:
		return &literalNode{val: ir.String(t.val)}, nil
	case tokNum:
		nv, err := ir.Number(t.val)
		if err != nil {
			return nil, err
		}
		return &literalNode{val: nv}, nil
	case tokBool:
		return &literalNode{val: ir.Bool(t.bval)}, nil
	case tokNull:
		return &literalNode{val: ir.Null()}, nil
	case tokPath:
		cp, err := jsonpath.Compile(t.val)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidExpr, err)
		}
		return &pathNode{compiled: cp}, nil
	case tokIdent:
		if p.cur().kind == tokLParen {
			p.next()
			var args []node
			if p.cur().kind != tokRParen {
				for {
					a, err := p.parseOr(depth + 1)
					if err != nil {
						return nil, err
					}
					args = append(args, a)
					if p.cur().kind != tokComma {
						break
					}
					p.next()
				}
			}
			if p.cur().kind != tokRParen {
				return nil, fmt.Errorf("%w: expected ')' after %s(", ErrInvalidExpr, t.val)
			}
			p.next()
			if err := validateCallArity(t.val, len(args)); err != nil {
				return nil, err
			}
			return &callNode{name: t.val, args: args}, nil
		}
		return &identNode{name: t.val}, nil
	default:
		return nil, fmt.Errorf("%w: unexpected token %q", ErrInvalidExpr, t.val)
	}
}

func validateCallArity(name string, n int) error {
	switch name {
	case "exists", "count", "sum", "abs", "dec_abs", "upper", "lower", "trim", "len":
		if n != 1 {
			return fmt.Errorf("%w: %s() expects 1 argument, got %d", ErrInvalidExpr, name, n)
		}
	case "min", "max", "coalesce", "concat":
		if n < 1 || n > 16 {
			return fmt.Errorf("%w: %s() expects 1..16 arguments, got %d", ErrInvalidExpr, name, n)
		}
	case "join_key":
		if n < 2 || n > 16 {
			return fmt.Errorf("%w: join_key() expects 2..16 arguments, got %d", ErrInvalidExpr, n)
		}
	case "dec_add", "dec_sub", "dec_mul", "dec_eq", "dec_cmp", "contains", "starts_with", "ends_with":
		if n != 2 {
			return fmt.Errorf("%w: %s() expects 2 arguments, got %d", ErrInvalidExpr, name, n)
		}
	case "dec_round":
		if n < 2 || n > 3 {
			return fmt.Errorf("%w: dec_round() expects 2 or 3 arguments, got %d", ErrInvalidExpr, n)
		}
	case "dec_div":
		if n < 2 || n > 4 {
			return fmt.Errorf("%w: dec_div() expects 2..4 arguments, got %d", ErrInvalidExpr, n)
		}
	default:
		return fmt.Errorf("%w: unknown function %q", ErrInvalidExpr, name)
	}
	return nil
}

func collectIdents(n node, seen map[string]bool, out *[]string) {
	switch x := n.(type) {
	case *identNode:
		if !seen[x.name] {
			seen[x.name] = true
			*out = append(*out, x.name)
		}
	case *notNode:
		collectIdents(x.inner, seen, out)
	case *chainLogicNode:
		for _, t := range x.terms {
			collectIdents(t, seen, out)
		}
	case *cmpNode:
		collectIdents(x.left, seen, out)
		collectIdents(x.right, seen, out)
	case *callNode:
		for _, a := range x.args {
			collectIdents(a, seen, out)
		}
	}
}

func collectPaths(n node, out *[]jsonpath.CompiledPath) {
	switch x := n.(type) {
	case *pathNode:
		*out = append(*out, x.compiled)
	case *notNode:
		collectPaths(x.inner, out)
	case *chainLogicNode:
		for _, t := range x.terms {
			collectPaths(t, out)
		}
	case *cmpNode:
		collectPaths(x.left, out)
		collectPaths(x.right, out)
	case *callNode:
		for _, a := range x.args {
			collectPaths(a, out)
		}
	}
}

func isRatCallName(name string) bool {
	switch name {
	case "sum", "min", "max", "abs", "dec_abs", "dec_add", "dec_sub", "dec_mul":
		return true
	}
	return false
}

// evalOperandForCmp evaluates one side of a comparison while keeping exact *big.Rat
// precision across arithmetic AST nodes and preserving null/string distinction.
func evalOperandForCmp(n node, ec EvalContext, depth int, isEq bool) (rat *big.Rat, val ir.Value, isNull bool, isNum bool, err error) {
	if cn, ok := n.(*callNode); ok && isRatCallName(cn.name) {
		r, nullRes, err := evalRatAllowNull(cn, ec, depth)
		if err != nil {
			return nil, ir.Null(), false, false, err
		}
		if nullRes {
			return nil, ir.Null(), true, true, nil
		}
		return r, ir.Null(), false, true, nil
	}
	v, _, err := evalExprNode(n, ec, depth)
	if err != nil {
		return nil, ir.Null(), false, false, err
	}
	if v.Kind == ir.KindNull {
		return nil, v, true, false, nil
	}
	if v.Kind == ir.KindNumber {
		r, err := decimal.Parse(v.Num)
		if err != nil {
			return nil, ir.Null(), false, false, err
		}
		return r, v, false, true, nil
	}
	if !isEq && v.Kind == ir.KindString {
		// Defer toRat failure until after cmpNode checks whether either side is null.
		return nil, v, false, false, nil
	}
	return nil, v, false, false, nil
}

func evalRatAllowNull(n node, ec EvalContext, depth int) (*big.Rat, bool, error) {
	if depth >= MaxCallDepth {
		return nil, false, fmt.Errorf("%w: max expression depth exceeded", ErrEval)
	}
	if cn, ok := n.(*callNode); ok && isRatCallName(cn.name) {
		if err := ec.Budget.Step(); err != nil {
			return nil, false, err
		}
		switch cn.name {
		case "sum":
			r, err := evalSumRat(cn.args[0], ec, depth+1)
			return r, false, err
		case "min", "max":
			return evalMinMaxRat(cn.name, cn.args, ec, depth+1)
		case "abs", "dec_abs":
			r, isNull, err := evalRat(cn.args[0], ec, depth+1)
			if err != nil {
				return nil, false, fmt.Errorf("%w: %s(): %v", ErrEval, cn.name, err)
			}
			if isNull {
				return nil, false, fmt.Errorf("%w: %s(): expected decimal or number, got null", ErrEval, cn.name)
			}
			return new(big.Rat).Abs(r), false, nil
		case "dec_add", "dec_sub", "dec_mul":
			r, err := evalArithRat(cn.name, cn.args[0], cn.args[1], ec, depth+1)
			return r, false, err
		}
	}
	v, _, err := evalExprNode(n, ec, depth)
	if err != nil {
		return nil, false, err
	}
	if v.Kind == ir.KindNull {
		return nil, true, nil
	}
	r, err := toRat(v)
	if err != nil {
		return nil, false, err
	}
	return r, false, nil
}

func evalRat(n node, ec EvalContext, depth int) (*big.Rat, bool, error) {
	return evalRatAllowNull(n, ec, depth)
}

func evalSumRat(arg node, ec EvalContext, depth int) (*big.Rat, error) {
	items, err := evalArgSequence(arg, ec, depth)
	if err != nil {
		return nil, err
	}
	acc := new(big.Rat)
	for _, it := range items {
		if it.Kind == ir.KindNull {
			continue
		}
		r, err := toRat(it)
		if err != nil {
			return nil, fmt.Errorf("%w: sum() element %v", ErrEval, err)
		}
		acc.Add(acc, r)
		if err := decimal.ValidateRat(acc); err != nil {
			return nil, err
		}
	}
	return acc, nil
}

func evalMinMaxRat(name string, args []node, ec EvalContext, depth int) (*big.Rat, bool, error) {
	if len(args) == 1 {
		if cn, ok := args[0].(*callNode); ok && isRatCallName(cn.name) {
			r, isNull, err := evalRatAllowNull(cn, ec, depth)
			return r, isNull, err
		}
		vals, err := evalArgSequence(args[0], ec, depth)
		if err != nil {
			return nil, false, err
		}
		var best *big.Rat
		for _, it := range vals {
			if it.Kind == ir.KindNull {
				continue
			}
			r, err := toRat(it)
			if err != nil {
				return nil, false, fmt.Errorf("%w: %s() element %v", ErrEval, name, err)
			}
			if best == nil || (name == "min" && r.Cmp(best) < 0) || (name == "max" && r.Cmp(best) > 0) {
				best = r
			}
		}
		if best == nil {
			return nil, true, nil
		}
		return best, false, nil
	}
	var best *big.Rat
	for _, a := range args {
		r, isNull, err := evalRatAllowNull(a, ec, depth)
		if err != nil {
			return nil, false, fmt.Errorf("%w: %s() element %v", ErrEval, name, err)
		}
		if isNull {
			continue
		}
		if best == nil || (name == "min" && r.Cmp(best) < 0) || (name == "max" && r.Cmp(best) > 0) {
			best = r
		}
	}
	if best == nil {
		return nil, true, nil
	}
	return best, false, nil
}

func evalArithRat(op string, left, right node, ec EvalContext, depth int) (*big.Rat, error) {
	ar, aNull, err := evalRat(left, ec, depth)
	if err != nil {
		return nil, err
	}
	if aNull {
		return nil, fmt.Errorf("%w: expected decimal or number, got null", ErrEval)
	}
	br, bNull, err := evalRat(right, ec, depth)
	if err != nil {
		return nil, err
	}
	if bNull {
		return nil, fmt.Errorf("%w: expected decimal or number, got null", ErrEval)
	}
	var out *big.Rat
	switch op {
	case "dec_add":
		out = decimal.Add(ar, br)
	case "dec_sub":
		out = decimal.Sub(ar, br)
	case "dec_mul":
		out = decimal.Mul(ar, br)
	}
	if err := decimal.ValidateRat(out); err != nil {
		return nil, err
	}
	return out, nil
}

func truthy(v ir.Value) bool {
	switch v.Kind {
	case ir.KindNull:
		return false
	case ir.KindBool:
		return v.Bool
	case ir.KindNumber:
		r, err := decimal.Parse(v.Num)
		if err != nil {
			return v.Num.String() != "0"
		}
		return r.Sign() != 0
	case ir.KindString:
		return v.Str != ""
	case ir.KindArray:
		return len(v.Arr) > 0
	case ir.KindObject:
		return len(v.Fields) > 0
	default:
		return false
	}
}

func toRat(v ir.Value) (*big.Rat, error) {
	switch v.Kind {
	case ir.KindNumber:
		return decimal.Parse(v.Num)
	case ir.KindString:
		return decimal.Parse(v.Str)
	default:
		return nil, fmt.Errorf("%w: expected decimal or number, got %s", ErrEval, v.Kind)
	}
}

func toInt(v ir.Value) (int, error) {
	if v.Kind == ir.KindNumber {
		n, err := strconv.Atoi(v.Num.String())
		if err != nil {
			return 0, fmt.Errorf("%w: invalid integer %q", ErrEval, v.Num.String())
		}
		return n, nil
	}
	return 0, fmt.Errorf("%w: expected integer, got %s", ErrEval, v.Kind)
}

func compareValues(op tokKind, lv, rv ir.Value) (bool, error) {
	if op == tokEq || op == tokNeq {
		eq := ir.Equal(lv, rv)
		// Allow exact decimal equality ONLY when comparing KindNumber to a strict canonical RFC 8259 number string.
		if !eq && lv.Kind == ir.KindNumber && rv.Kind == ir.KindString {
			if decimal.ValidateJSONNumber(rv.Str) == nil {
				if lr, err1 := toRat(lv); err1 == nil {
					if rr, err2 := decimal.Parse(rv.Str); err2 == nil {
						eq = lr.Cmp(rr) == 0
					}
				}
			}
		} else if !eq && lv.Kind == ir.KindString && rv.Kind == ir.KindNumber {
			if decimal.ValidateJSONNumber(lv.Str) == nil {
				if lr, err1 := decimal.Parse(lv.Str); err1 == nil {
					if rr, err2 := toRat(rv); err2 == nil {
						eq = lr.Cmp(rr) == 0
					}
				}
			}
		}
		if op == tokNeq {
			return !eq, nil
		}
		return eq, nil
	}
	if lv.Kind == ir.KindNull || rv.Kind == ir.KindNull {
		return false, nil
	}
	lr, err := toRat(lv)
	if err != nil {
		return false, err
	}
	rr, err := toRat(rv)
	if err != nil {
		return false, err
	}
	cmp := lr.Cmp(rr)
	switch op {
	case tokLt:
		return cmp < 0, nil
	case tokLte:
		return cmp <= 0, nil
	case tokGt:
		return cmp > 0, nil
	case tokGte:
		return cmp >= 0, nil
	default:
		return false, fmt.Errorf("%w: unknown comparison operator", ErrEval)
	}
}
