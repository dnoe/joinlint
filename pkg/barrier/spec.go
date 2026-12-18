package barrier

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/dnoe/joinlint/pkg/expr"
	"github.com/dnoe/joinlint/pkg/ir"
	"github.com/dnoe/joinlint/pkg/jsonpath"
	"github.com/dnoe/joinlint/pkg/key"
	"github.com/dnoe/joinlint/pkg/spec"
)

const (
	DefaultTTLSec         int64 = 24 * 3600
	DefaultTombstoneSec   int64 = 7 * 24 * 3600
	MaxTombstoneSec       int64 = 30 * 24 * 3600
	DefaultKeyHeader            = "X-Hook-Correlation-Key"
	DefaultSlotHeader           = "X-Hook-Slot"
	MaxAbsoluteSlots            = 12
	MaxAbsoluteItems            = 64
	MaxAbsoluteReconciles       = 64
)

var (
	ErrInvalidBarrier = errors.New("invalid barrier spec")
	ErrSlotNotFound   = errors.New("matching slot not found")
	ErrNoKey          = errors.New("correlation key not found")
	slotNameRe        = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,31}$`)
	reconcileIDRe     = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}$`)
)

type Limits struct {
	MaxTTLSec           int64
	MaxSlots            int
	AllowMany           bool
	MaxItemsPerSlot     int
	AllowReconcile      bool
	MaxReconcileChecks  int
	RequireTargetURL    bool
	AllowPrivateTargets bool
}

func UnlimitedLimits(requireTargetURL bool) Limits {
	return Limits{
		MaxTTLSec:           90 * 24 * 3600,
		MaxSlots:            MaxAbsoluteSlots,
		AllowMany:           true,
		MaxItemsPerSlot:     MaxAbsoluteItems,
		AllowReconcile:      true,
		MaxReconcileChecks:  MaxAbsoluteReconciles,
		RequireTargetURL:    requireTargetURL,
		AllowPrivateTargets: true,
	}
}

// LimitsForPlan returns compiler limits aligned with JoinHook's billing tiers
// ("sandbox", "pro", "scale", or "unlimited").
func LimitsForPlan(plan string, requireTargetURL bool) (Limits, error) {
	switch strings.ToLower(strings.TrimSpace(plan)) {
	case "", "unlimited":
		return UnlimitedLimits(requireTargetURL), nil
	case "sandbox":
		return Limits{
			MaxTTLSec:           24 * 3600,
			MaxSlots:            3,
			AllowMany:           false,
			MaxItemsPerSlot:     1,
			AllowReconcile:      false,
			MaxReconcileChecks:  0,
			RequireTargetURL:    requireTargetURL,
			AllowPrivateTargets: false,
		}, nil
	case "pro":
		return Limits{
			MaxTTLSec:           14 * 24 * 3600,
			MaxSlots:            6,
			AllowMany:           true,
			MaxItemsPerSlot:     16,
			AllowReconcile:      true,
			MaxReconcileChecks:  16,
			RequireTargetURL:    requireTargetURL,
			AllowPrivateTargets: false,
		}, nil
	case "scale":
		return Limits{
			MaxTTLSec:           60 * 24 * 3600,
			MaxSlots:            12,
			AllowMany:           true,
			MaxItemsPerSlot:     64,
			AllowReconcile:      true,
			MaxReconcileChecks:  64,
			RequireTargetURL:    requireTargetURL,
			AllowPrivateTargets: false,
		}, nil
	default:
		return Limits{}, fmt.Errorf("%w: unsupported plan %q (expected sandbox, pro, scale, or unlimited)", ErrInvalidBarrier, plan)
	}
}

type SLAConfig struct {
	Anchor     string `json:"anchor"`
	TimeoutSec int64  `json:"timeout_sec"`
	Action     string `json:"action"` // "emit_alert" | "close_barrier"
}

type SlotConfig struct {
	Name        string        `json:"name"`
	Required    bool          `json:"required"`
	Cardinality string        `json:"cardinality"` // "one" | "many"
	MinItems    int           `json:"min_items"`
	MaxItems    int           `json:"max_items"`
	OnConflict  string        `json:"on_conflict"` // "replace" | "keep_first" | "reject_409"
	InboundAuth string        `json:"inbound_auth,omitempty"`
	MatchSrc    string        `json:"match,omitempty"`
	KeyExprSrc  string        `json:"key_expr,omitempty"`
	ReadySrc    string        `json:"ready_when,omitempty"`
	SLA         *SLAConfig    `json:"sla_after,omitempty"`
	MatchProg   *expr.Program `json:"-"`
	KeyProg     *expr.Program `json:"-"`
	ReadyProg   *expr.Program `json:"-"`
}

type ReconcileRule struct {
	ID          string        `json:"id"`
	Description string        `json:"description,omitempty"`
	CheckSrc    string        `json:"check"`
	Severity    string        `json:"severity"` // "discrepancy" | "warning"
	CheckProg   *expr.Program `json:"-"`
}

type EmitConfig struct {
	TargetURL     string `json:"target_url,omitempty"`
	ExceptionURL  string `json:"exception_url,omitempty"`
	OnLateArrival string `json:"on_late_arrival"` // "drop_200" | "emit_exception"
	TombstoneSec  int64  `json:"tombstone_ttl_sec"`
}

type CompiledBarrier struct {
	Version        int                    `json:"version"`
	Name           string                 `json:"name"`
	TTLSec         int64                  `json:"ttl_sec"`
	KeyHeader      string                 `json:"key_header"`
	Normalizer     *key.Normalizer        `json:"-"`
	NormalizeSteps []any                  `json:"normalize_steps,omitempty"`
	Slots          []*SlotConfig          `json:"slots"`
	SlotMap        map[string]*SlotConfig `json:"-"`
	QuorumMode     string                 `json:"quorum_mode"` // "all_required" | "expr"
	QuorumSrc      string                 `json:"quorum_expr,omitempty"`
	QuorumProg     *expr.Program          `json:"-"`
	Reconcile      []ReconcileRule        `json:"reconcile,omitempty"`
	Emit           EmitConfig             `json:"emit"`
	CanonicalJSON  []byte                 `json:"-"`
}

// ParseDurationSec parses compact duration strings like "30s", "15m", "72h", "14d" without floats.
func ParseDurationSec(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("empty duration")
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		if n <= 0 {
			return 0, errors.New("duration must be positive")
		}
		return n, nil
	}
	unit := s[len(s)-1]
	numStr := strings.TrimSpace(s[:len(s)-1])
	n, err := strconv.ParseInt(numStr, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid duration %q", raw)
	}
	var factor int64
	switch unit {
	case 's', 'S':
		factor = 1
	case 'm', 'M':
		factor = 60
	case 'h', 'H':
		factor = 3600
	case 'd', 'D':
		factor = 86400
	default:
		return 0, fmt.Errorf("unsupported duration unit %q (use s, m, h, d)", raw)
	}
	if n > math.MaxInt64/factor {
		return 0, fmt.Errorf("duration overflow %q", raw)
	}
	return n * factor, nil
}

func Compile(raw []byte, lim Limits) (*CompiledBarrier, error) {
	canon, err := spec.NormalizeToJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidBarrier, err)
	}
	rootVal, err := ir.DecodeJSONStrict(canon)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidBarrier, err)
	}
	if rootVal.Kind != ir.KindObject {
		return nil, fmt.Errorf("%w: top-level spec must be an object", ErrInvalidBarrier)
	}
	if err := rejectUnknownKeys(rootVal, "spec", "version", "name", "ttl", "ttl_sec", "key", "slots", "quorum", "reconcile", "emit"); err != nil {
		return nil, err
	}
	if _, hasTTL := rootVal.Get("ttl"); hasTTL {
		if _, hasTTLSec := rootVal.Get("ttl_sec"); hasTTLSec {
			return nil, fmt.Errorf("%w: specify either ttl or ttl_sec, not both", ErrInvalidBarrier)
		}
	}

	b := &CompiledBarrier{
		Version:       1,
		KeyHeader:     DefaultKeyHeader,
		SlotMap:       make(map[string]*SlotConfig),
		QuorumMode:    "all_required",
		CanonicalJSON: canon,
	}

	if vVal, ok := rootVal.Get("version"); ok {
		if vVal.Kind != ir.KindNumber || vVal.Num.String() != "1" {
			return nil, fmt.Errorf("%w: version must be 1", ErrInvalidBarrier)
		}
	}

	if nameVal, ok := rootVal.Get("name"); ok {
		if nameVal.Kind != ir.KindString || strings.TrimSpace(nameVal.Str) == "" || len(nameVal.Str) > 120 {
			return nil, fmt.Errorf("%w: name must be 1..120 chars", ErrInvalidBarrier)
		}
		b.Name = strings.TrimSpace(nameVal.Str)
	} else {
		b.Name = "unnamed-barrier"
	}

	b.TTLSec = DefaultTTLSec
	if ttlSecVal, ok := rootVal.Get("ttl_sec"); ok {
		n, err := asInt64(ttlSecVal)
		if err != nil || n < 60 {
			return nil, fmt.Errorf("%w: ttl_sec must be integer >= 60", ErrInvalidBarrier)
		}
		b.TTLSec = n
	} else if ttlVal, ok := rootVal.Get("ttl"); ok {
		n, err := parseDurationIR(ttlVal)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid ttl (%v)", ErrInvalidBarrier, err)
		}
		if n < 60 {
			return nil, fmt.Errorf("%w: ttl must be >= 60s (got %ds)", ErrInvalidBarrier, n)
		}
		b.TTLSec = n
	}
	if lim.MaxTTLSec > 0 && b.TTLSec > lim.MaxTTLSec {
		return nil, fmt.Errorf("%w: ttl %ds exceeds plan limit %ds", ErrInvalidBarrier, b.TTLSec, lim.MaxTTLSec)
	}

	var normSteps []any
	if keyVal, ok := rootVal.Get("key"); ok {
		if keyVal.Kind != ir.KindObject {
			return nil, fmt.Errorf("%w: key must be an object", ErrInvalidBarrier)
		}
		if err := rejectUnknownKeys(keyVal, "key", "header", "normalize"); err != nil {
			return nil, err
		}
		if hdrVal, ok := keyVal.Get("header"); ok {
			if hdrVal.Kind != ir.KindString || strings.TrimSpace(hdrVal.Str) == "" {
				return nil, fmt.Errorf("%w: key.header must be a non-empty header name", ErrInvalidBarrier)
			}
			b.KeyHeader = textHeaderCanonical(hdrVal.Str)
		}
		if normVal, ok := keyVal.Get("normalize"); ok {
			if normVal.Kind != ir.KindArray {
				return nil, fmt.Errorf("%w: key.normalize must be an array", ErrInvalidBarrier)
			}
			normSteps, err = irArrayToAny(normVal)
			if err != nil {
				return nil, fmt.Errorf("%w: key.normalize: %v", ErrInvalidBarrier, err)
			}
		}
	}
	norm, err := key.Compile(normSteps)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidBarrier, err)
	}
	b.Normalizer = norm
	b.NormalizeSteps = normSteps

	slotsVal, ok := rootVal.Get("slots")
	if !ok || slotsVal.Kind != ir.KindObject {
		return nil, fmt.Errorf("%w: slots object is required", ErrInvalidBarrier)
	}
	maxSlots := lim.MaxSlots
	if maxSlots <= 0 || maxSlots > MaxAbsoluteSlots {
		maxSlots = MaxAbsoluteSlots
	}
	if len(slotsVal.Fields) < 2 {
		return nil, fmt.Errorf("%w: barrier requires at least 2 slots", ErrInvalidBarrier)
	}
	if len(slotsVal.Fields) > maxSlots {
		return nil, fmt.Errorf("%w: %d slots exceeds limit %d", ErrInvalidBarrier, len(slotsVal.Fields), maxSlots)
	}

	for _, f := range slotsVal.Fields {
		sname := f.Key
		if !slotNameRe.MatchString(sname) {
			return nil, fmt.Errorf("%w: invalid slot name %q", ErrInvalidBarrier, sname)
		}
		switch strings.ToLower(sname) {
		case "true", "false", "null", "and", "or", "not":
			return nil, fmt.Errorf("%w: reserved keyword cannot be used as slot name %q", ErrInvalidBarrier, sname)
		}
		if _, dup := b.SlotMap[sname]; dup {
			return nil, fmt.Errorf("%w: duplicate slot %q", ErrInvalidBarrier, sname)
		}
		if f.Val.Kind != ir.KindObject {
			return nil, fmt.Errorf("%w: slot %q must be an object", ErrInvalidBarrier, sname)
		}
		sc, err := compileSlot(sname, f.Val, b.TTLSec, lim)
		if err != nil {
			return nil, err
		}
		b.Slots = append(b.Slots, sc)
		b.SlotMap[sname] = sc
	}

	// Second pass: validate SLA anchor references and cross-slot ready_when expressions now that all slot names are known.
	for _, sc := range b.Slots {
		if sc.ReadyProg != nil {
			if err := validateCrossSlotExpr(sc.ReadyProg, b.SlotMap, fmt.Sprintf("slot %q ready_when", sc.Name), true); err != nil {
				return nil, err
			}
		}
		if sc.SLA != nil {
			if sc.SLA.Anchor != "first_seen" {
				if _, exists := b.SlotMap[sc.SLA.Anchor]; !exists {
					return nil, fmt.Errorf("%w: slot %q sla_after.anchor %q is not first_seen or a declared slot", ErrInvalidBarrier, sc.Name, sc.SLA.Anchor)
				}
				if sc.SLA.Anchor == sc.Name && sc.Cardinality == "one" && sc.ReadyProg == nil {
					return nil, fmt.Errorf("%w: slot %q sla_after.anchor cannot reference itself on cardinality=one without ready_when", ErrInvalidBarrier, sc.Name)
				}
			}
		}
	}

	// Quorum validation
	if qVal, ok := rootVal.Get("quorum"); ok {
		if qVal.Kind != ir.KindString || strings.TrimSpace(qVal.Str) == "" {
			return nil, fmt.Errorf("%w: quorum must be 'all_required' or a boolean slot expression", ErrInvalidBarrier)
		}
		qStr := strings.TrimSpace(qVal.Str)
		if qStr == "all_required" {
			b.QuorumMode = "all_required"
		} else {
			prog, err := expr.Compile(qStr)
			if err != nil {
				return nil, fmt.Errorf("%w: quorum expression: %v", ErrInvalidBarrier, err)
			}
			if err := validateCrossSlotExpr(prog, b.SlotMap, "quorum", false); err != nil {
				return nil, err
			}
			b.QuorumMode = "expr"
			b.QuorumSrc = qStr
			b.QuorumProg = prog
		}
	}
	if b.QuorumMode == "all_required" {
		hasReq := false
		for _, sc := range b.Slots {
			if sc.Required {
				hasReq = true
				break
			}
		}
		if !hasReq {
			return nil, fmt.Errorf("%w: at least one slot must be required when quorum is all_required", ErrInvalidBarrier)
		}
	}

	// Reconcile checks
	if recVal, ok := rootVal.Get("reconcile"); ok {
		if recVal.Kind != ir.KindArray {
			return nil, fmt.Errorf("%w: reconcile must be an array", ErrInvalidBarrier)
		}
		if len(recVal.Arr) > 0 && !lim.AllowReconcile {
			return nil, fmt.Errorf("%w: cross-slot reconcile rules require Pro or Scale plan", ErrInvalidBarrier)
		}
		maxRec := lim.MaxReconcileChecks
		if maxRec <= 0 && lim.AllowReconcile {
			maxRec = MaxAbsoluteReconciles
		}
		if len(recVal.Arr) > maxRec {
			return nil, fmt.Errorf("%w: %d reconcile rules exceeds limit %d", ErrInvalidBarrier, len(recVal.Arr), maxRec)
		}
		seenRec := make(map[string]bool)
		for i, item := range recVal.Arr {
			if item.Kind != ir.KindObject {
				return nil, fmt.Errorf("%w: reconcile[%d] must be an object", ErrInvalidBarrier, i)
			}
			if err := rejectUnknownKeys(item, fmt.Sprintf("reconcile[%d]", i), "id", "description", "check", "severity"); err != nil {
				return nil, err
			}
			idV, _ := item.Get("id")
			if idV.Kind != ir.KindString || !reconcileIDRe.MatchString(strings.TrimSpace(idV.Str)) {
				return nil, fmt.Errorf("%w: reconcile[%d].id must match [a-zA-Z0-9_.-]{1,64}", ErrInvalidBarrier, i)
			}
			idStr := strings.TrimSpace(idV.Str)
			if seenRec[idStr] {
				return nil, fmt.Errorf("%w: duplicate reconcile id %q", ErrInvalidBarrier, idStr)
			}
			seenRec[idStr] = true
			chkV, _ := item.Get("check")
			if chkV.Kind != ir.KindString || strings.TrimSpace(chkV.Str) == "" {
				return nil, fmt.Errorf("%w: reconcile[%s].check must be a non-empty expression", ErrInvalidBarrier, idStr)
			}
			prog, err := expr.Compile(chkV.Str)
			if err != nil {
				return nil, fmt.Errorf("%w: reconcile[%s].check: %v", ErrInvalidBarrier, idStr, err)
			}
			if err := validateCrossSlotExpr(prog, b.SlotMap, fmt.Sprintf("reconcile[%s].check", idStr), true); err != nil {
				return nil, err
			}
			sev := "discrepancy"
			if sevV, ok := item.Get("severity"); ok {
				if sevV.Kind != ir.KindString || (sevV.Str != "discrepancy" && sevV.Str != "warning") {
					return nil, fmt.Errorf("%w: reconcile[%s].severity must be discrepancy or warning", ErrInvalidBarrier, idStr)
				}
				sev = sevV.Str
			}
			var desc string
			if dV, ok := item.Get("description"); ok {
				if dV.Kind != ir.KindString {
					return nil, fmt.Errorf("%w: reconcile[%s].description must be string", ErrInvalidBarrier, idStr)
				}
				desc = strings.TrimSpace(dV.Str)
			}
			b.Reconcile = append(b.Reconcile, ReconcileRule{
				ID:          idStr,
				Description: desc,
				CheckSrc:    strings.TrimSpace(chkV.Str),
				Severity:    sev,
				CheckProg:   prog,
			})
		}
	}

	// Emit settings
	b.Emit = EmitConfig{
		OnLateArrival: "drop_200",
		TombstoneSec:  DefaultTombstoneSec,
	}
	if b.TTLSec < b.Emit.TombstoneSec {
		b.Emit.TombstoneSec = b.TTLSec
	}
	if emitVal, ok := rootVal.Get("emit"); ok {
		if emitVal.Kind != ir.KindObject {
			return nil, fmt.Errorf("%w: emit must be an object", ErrInvalidBarrier)
		}
		if err := rejectUnknownKeys(emitVal, "emit", "target_url", "exception_url", "on_late_arrival", "tombstone_ttl", "tombstone_ttl_sec"); err != nil {
			return nil, err
		}
		if _, hasTT := emitVal.Get("tombstone_ttl"); hasTT {
			if _, hasTTS := emitVal.Get("tombstone_ttl_sec"); hasTTS {
				return nil, fmt.Errorf("%w: emit specify either tombstone_ttl or tombstone_ttl_sec, not both", ErrInvalidBarrier)
			}
		}
		if tv, ok := emitVal.Get("target_url"); ok {
			if tv.Kind != ir.KindString {
				return nil, fmt.Errorf("%w: emit.target_url must be string", ErrInvalidBarrier)
			}
			b.Emit.TargetURL = strings.TrimSpace(tv.Str)
		}
		if ev, ok := emitVal.Get("exception_url"); ok {
			if ev.Kind != ir.KindString {
				return nil, fmt.Errorf("%w: emit.exception_url must be string", ErrInvalidBarrier)
			}
			b.Emit.ExceptionURL = strings.TrimSpace(ev.Str)
		}
		if lv, ok := emitVal.Get("on_late_arrival"); ok {
			if lv.Kind != ir.KindString || (lv.Str != "drop_200" && lv.Str != "emit_exception") {
				return nil, fmt.Errorf("%w: emit.on_late_arrival must be drop_200 or emit_exception", ErrInvalidBarrier)
			}
			b.Emit.OnLateArrival = lv.Str
		}
		if tsv, ok := emitVal.Get("tombstone_ttl_sec"); ok {
			n, err := asInt64(tsv)
			if err != nil || n < 60 || n > MaxTombstoneSec {
				return nil, fmt.Errorf("%w: tombstone_ttl_sec must be 60..%d", ErrInvalidBarrier, MaxTombstoneSec)
			}
			b.Emit.TombstoneSec = n
		} else if ttv, ok := emitVal.Get("tombstone_ttl"); ok {
			n, err := parseDurationIR(ttv)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid tombstone_ttl (%v)", ErrInvalidBarrier, err)
			}
			if n < 60 || n > MaxTombstoneSec {
				return nil, fmt.Errorf("%w: tombstone_ttl must be 60..%ds (got %ds)", ErrInvalidBarrier, MaxTombstoneSec, n)
			}
			b.Emit.TombstoneSec = n
		}
	}
	if lim.RequireTargetURL && b.Emit.TargetURL == "" {
		return nil, fmt.Errorf("%w: emit.target_url is required", ErrInvalidBarrier)
	}
	if b.Emit.TargetURL != "" {
		if err := validateTargetURL(b.Emit.TargetURL, lim.AllowPrivateTargets); err != nil {
			return nil, fmt.Errorf("%w: emit.target_url: %v", ErrInvalidBarrier, err)
		}
	}
	if b.Emit.ExceptionURL != "" {
		if err := validateTargetURL(b.Emit.ExceptionURL, lim.AllowPrivateTargets); err != nil {
			return nil, fmt.Errorf("%w: emit.exception_url: %v", ErrInvalidBarrier, err)
		}
	}

	return b, nil
}

func compileSlot(name string, obj ir.Value, barrierTTL int64, lim Limits) (*SlotConfig, error) {
	if err := rejectUnknownKeys(obj, fmt.Sprintf("slot %q", name),
		"required", "cardinality", "min_items", "max_items", "on_conflict", "inbound_auth", "match", "key_expr", "ready_when", "sla_after"); err != nil {
		return nil, err
	}
	sc := &SlotConfig{
		Name:        name,
		Required:    true,
		Cardinality: "one",
		MinItems:    1,
		MaxItems:    1,
		OnConflict:  "replace",
	}
	if rv, ok := obj.Get("required"); ok {
		if rv.Kind != ir.KindBool {
			return nil, fmt.Errorf("%w: slot %q required must be boolean", ErrInvalidBarrier, name)
		}
		sc.Required = rv.Bool
	}
	if cv, ok := obj.Get("cardinality"); ok {
		if cv.Kind != ir.KindString || (cv.Str != "one" && cv.Str != "many") {
			return nil, fmt.Errorf("%w: slot %q cardinality must be one or many", ErrInvalidBarrier, name)
		}
		sc.Cardinality = cv.Str
	}
	if sc.Cardinality == "many" {
		if !lim.AllowMany {
			return nil, fmt.Errorf("%w: slot %q cardinality=many requires Pro or Scale plan", ErrInvalidBarrier, name)
		}
		sc.MaxItems = 16
		if lim.MaxItemsPerSlot > 0 && sc.MaxItems > lim.MaxItemsPerSlot {
			sc.MaxItems = lim.MaxItemsPerSlot
		}
		if mv, ok := obj.Get("max_items"); ok {
			n, err := asInt64(mv)
			if err != nil || n < 1 || n > MaxAbsoluteItems {
				return nil, fmt.Errorf("%w: slot %q max_items must be 1..%d", ErrInvalidBarrier, name, MaxAbsoluteItems)
			}
			if lim.MaxItemsPerSlot > 0 && int(n) > lim.MaxItemsPerSlot {
				return nil, fmt.Errorf("%w: slot %q max_items=%d exceeds plan limit %d", ErrInvalidBarrier, name, n, lim.MaxItemsPerSlot)
			}
			sc.MaxItems = int(n)
		}
		if mnV, ok := obj.Get("min_items"); ok {
			n, err := asInt64(mnV)
			if err != nil || n < 1 || int(n) > sc.MaxItems {
				return nil, fmt.Errorf("%w: slot %q min_items must be 1..max_items(%d)", ErrInvalidBarrier, name, sc.MaxItems)
			}
			sc.MinItems = int(n)
		}
	} else {
		if mv, hasMax := obj.Get("max_items"); hasMax {
			n, err := asInt64(mv)
			if err != nil || n != 1 {
				return nil, fmt.Errorf("%w: slot %q max_items must be 1 for cardinality=one (got %v)", ErrInvalidBarrier, name, mv.Num)
			}
		}
		if ocv, ok := obj.Get("on_conflict"); ok {
			if ocv.Kind != ir.KindString || (ocv.Str != "replace" && ocv.Str != "keep_first" && ocv.Str != "reject_409") {
				return nil, fmt.Errorf("%w: slot %q on_conflict must be replace, keep_first, or reject_409", ErrInvalidBarrier, name)
			}
			sc.OnConflict = ocv.Str
		}
	}
	if av, ok := obj.Get("inbound_auth"); ok {
		if av.Kind != ir.KindString {
			return nil, fmt.Errorf("%w: slot %q inbound_auth must be a string", ErrInvalidBarrier, name)
		}
		switch av.Str {
		case "", "none", "bearer", "hmac_hook", "hmac_stripe", "hmac_github", "hmac_shopify":
			sc.InboundAuth = av.Str
		default:
			return nil, fmt.Errorf("%w: slot %q unsupported inbound_auth %q", ErrInvalidBarrier, name, av.Str)
		}
	}
	if mv, ok := obj.Get("match"); ok {
		if mv.Kind != ir.KindString || strings.TrimSpace(mv.Str) == "" {
			return nil, fmt.Errorf("%w: slot %q match must be an expression string", ErrInvalidBarrier, name)
		}
		p, err := expr.Compile(mv.Str)
		if err != nil {
			return nil, fmt.Errorf("%w: slot %q match: %v", ErrInvalidBarrier, name, err)
		}
		if err := validateSingleEventExpr(p, fmt.Sprintf("slot %q match", name)); err != nil {
			return nil, err
		}
		sc.MatchSrc = strings.TrimSpace(mv.Str)
		sc.MatchProg = p
	}
	if kv, ok := obj.Get("key_expr"); ok {
		if kv.Kind != ir.KindString || strings.TrimSpace(kv.Str) == "" {
			return nil, fmt.Errorf("%w: slot %q key_expr must be an expression string", ErrInvalidBarrier, name)
		}
		p, err := expr.Compile(kv.Str)
		if err != nil {
			return nil, fmt.Errorf("%w: slot %q key_expr: %v", ErrInvalidBarrier, name, err)
		}
		if err := validateSingleEventExpr(p, fmt.Sprintf("slot %q key_expr", name)); err != nil {
			return nil, err
		}
		sc.KeyExprSrc = strings.TrimSpace(kv.Str)
		sc.KeyProg = p
	}
	if rv, ok := obj.Get("ready_when"); ok {
		if rv.Kind != ir.KindString || strings.TrimSpace(rv.Str) == "" {
			return nil, fmt.Errorf("%w: slot %q ready_when must be an expression string", ErrInvalidBarrier, name)
		}
		p, err := expr.Compile(rv.Str)
		if err != nil {
			return nil, fmt.Errorf("%w: slot %q ready_when: %v", ErrInvalidBarrier, name, err)
		}
		sc.ReadySrc = strings.TrimSpace(rv.Str)
		sc.ReadyProg = p
	}
	if sv, ok := obj.Get("sla_after"); ok {
		if sv.Kind != ir.KindObject {
			return nil, fmt.Errorf("%w: slot %q sla_after must be an object", ErrInvalidBarrier, name)
		}
		if err := rejectUnknownKeys(sv, fmt.Sprintf("slot %q sla_after", name), "anchor", "timeout", "timeout_sec", "action"); err != nil {
			return nil, err
		}
		if _, hasT := sv.Get("timeout"); hasT {
			if _, hasTS := sv.Get("timeout_sec"); hasTS {
				return nil, fmt.Errorf("%w: slot %q sla_after specify either timeout or timeout_sec, not both", ErrInvalidBarrier, name)
			}
		}
		sla := &SLAConfig{
			Anchor: "first_seen",
			Action: "emit_alert",
		}
		if anc, ok := sv.Get("anchor"); ok {
			if anc.Kind != ir.KindString || strings.TrimSpace(anc.Str) == "" {
				return nil, fmt.Errorf("%w: slot %q sla_after.anchor must be string", ErrInvalidBarrier, name)
			}
			sla.Anchor = strings.TrimSpace(anc.Str)
		}
		if act, ok := sv.Get("action"); ok {
			if act.Kind != ir.KindString || (act.Str != "emit_alert" && act.Str != "close_barrier") {
				return nil, fmt.Errorf("%w: slot %q sla_after.action must be emit_alert or close_barrier", ErrInvalidBarrier, name)
			}
			sla.Action = act.Str
		}
		if tsv, ok := sv.Get("timeout_sec"); ok {
			n, err := asInt64(tsv)
			if err != nil || n < 1 {
				return nil, fmt.Errorf("%w: slot %q sla_after.timeout_sec must be >= 1", ErrInvalidBarrier, name)
			}
			sla.TimeoutSec = n
		} else if tv, ok := sv.Get("timeout"); ok {
			n, err := parseDurationIR(tv)
			if err != nil || n < 1 {
				return nil, fmt.Errorf("%w: slot %q sla_after.timeout: %v", ErrInvalidBarrier, name, err)
			}
			sla.TimeoutSec = n
		} else {
			return nil, fmt.Errorf("%w: slot %q sla_after requires timeout or timeout_sec", ErrInvalidBarrier, name)
		}
		if sla.TimeoutSec > barrierTTL {
			return nil, fmt.Errorf("%w: slot %q sla_after.timeout (%ds) exceeds barrier ttl (%ds)", ErrInvalidBarrier, name, sla.TimeoutSec, barrierTTL)
		}
		sc.SLA = sla
	}
	return sc, nil
}

// ExtractRawKey resolves the raw correlation key from headers first, then slot.key_expr.
// Raw values from headers and body expressions follow identical normalization rules (no pre-trim asymmetry).
func (b *CompiledBarrier) ExtractRawKey(hdrs http.Header, body ir.Value, slot *SlotConfig) (string, error) {
	if hdrs != nil {
		if v := hdrs.Get(b.KeyHeader); strings.TrimSpace(v) != "" {
			return v, nil
		}
	}
	if slot != nil && slot.KeyProg != nil {
		ec := expr.EvalContext{
			Scope: jsonpath.Scope{
				Current: body,
				Root:    body,
				Headers: HeadersToIR(hdrs),
			},
			Budget: &expr.EvalBudget{MaxNodes: 2000},
		}
		val, err := slot.KeyProg.Evaluate(ec)
		if err != nil {
			return "", fmt.Errorf("%w: key_expr evaluation failed: %v", ErrNoKey, err)
		}
		if val.Kind == ir.KindBool {
			return "", fmt.Errorf("%w: key_expr cannot evaluate to boolean", ErrNoKey)
		}
		if val.Kind != ir.KindNull && val.Kind != ir.KindArray && val.Kind != ir.KindObject {
			s, err := val.ScalarString()
			if err == nil && strings.TrimSpace(s) != "" {
				return s, nil
			}
		}
	}
	return "", ErrNoKey
}

// MatchSlot resolves the target slot either from explicit slotName, X-Hook-Slot header, or slot match predicates.
func (b *CompiledBarrier) MatchSlot(explicitSlot string, hdrs http.Header, body ir.Value) (*SlotConfig, error) {
	if explicitSlot != "" {
		sc, ok := b.SlotMap[explicitSlot]
		if !ok {
			return nil, fmt.Errorf("%w: unknown slot %q", ErrSlotNotFound, explicitSlot)
		}
		return sc, nil
	}
	if hdrs != nil {
		if hSlot := strings.TrimSpace(hdrs.Get(DefaultSlotHeader)); hSlot != "" {
			sc, ok := b.SlotMap[hSlot]
			if !ok {
				return nil, fmt.Errorf("%w: %s=%q is not a declared slot", ErrSlotNotFound, DefaultSlotHeader, hSlot)
			}
			return sc, nil
		}
	}
	ec := expr.EvalContext{
		Scope: jsonpath.Scope{
			Current: body,
			Root:    body,
			Headers: HeadersToIR(hdrs),
		},
		Budget: &expr.EvalBudget{MaxNodes: 4000},
	}
	for _, sc := range b.Slots {
		if sc.MatchProg == nil {
			continue
		}
		ok, err := sc.MatchProg.EvaluateBool(ec)
		if err != nil {
			return nil, fmt.Errorf("%w: match on %q failed: %v", ErrSlotNotFound, sc.Name, err)
		}
		if ok {
			return sc, nil
		}
	}
	return nil, ErrSlotNotFound
}

func (b *CompiledBarrier) NormalizeKey(raw string) (string, error) {
	return b.Normalizer.Normalize(raw)
}

func HeadersToIR(h http.Header) ir.Value {
	if len(h) == 0 {
		return ir.Object(nil)
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fields := make([]ir.Field, 0, len(keys))
	for _, k := range keys {
		vals := h[k]
		if len(vals) > 0 {
			fields = append(fields, ir.Field{Key: strings.ToLower(k), Val: ir.String(vals[0])})
		}
	}
	return ir.Object(fields)
}

func asInt64(v ir.Value) (int64, error) {
	if v.Kind != ir.KindNumber {
		return 0, errors.New("expected integer")
	}
	return strconv.ParseInt(v.Num.String(), 10, 64)
}

func parseDurationIR(v ir.Value) (int64, error) {
	if v.Kind == ir.KindNumber {
		return asInt64(v)
	}
	if v.Kind == ir.KindString {
		return ParseDurationSec(v.Str)
	}
	return 0, errors.New("duration must be string or integer")
}

func irArrayToAny(v ir.Value) ([]any, error) {
	out := make([]any, 0, len(v.Arr))
	for _, item := range v.Arr {
		switch item.Kind {
		case ir.KindString:
			out = append(out, item.Str)
		case ir.KindObject:
			m := make(map[string]any, len(item.Fields))
			for _, f := range item.Fields {
				if f.Val.Kind != ir.KindString {
					return nil, fmt.Errorf("object normalize arg %q must be string", f.Key)
				}
				m[f.Key] = f.Val.Str
			}
			out = append(out, m)
		default:
			return nil, fmt.Errorf("unsupported normalize entry kind %s", item.Kind)
		}
	}
	return out, nil
}

func textHeaderCanonical(raw string) string {
	return http.CanonicalHeaderKey(strings.TrimSpace(raw))
}

func validateTargetURL(raw string, allowPrivate bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("invalid URL")
	}
	if allowPrivate {
		if u.Scheme != "https" && u.Scheme != "http" {
			return errors.New("must use https:// or http://")
		}
		return nil
	}
	if u.Scheme != "https" {
		return errors.New("must use https://")
	}
	return nil
}

func rejectUnknownKeys(obj ir.Value, scope string, allowed ...string) error {
	allowSet := make(map[string]bool, len(allowed))
	for _, k := range allowed {
		allowSet[k] = true
	}
	for _, f := range obj.Fields {
		if !allowSet[f.Key] {
			return fmt.Errorf("%w: unknown field %q in %s", ErrInvalidBarrier, f.Key, scope)
		}
	}
	return nil
}

func validateSingleEventExpr(prog *expr.Program, scopeLabel string) error {
	if idents := prog.Idents(); len(idents) > 0 {
		return fmt.Errorf("%w: %s cannot reference bare identifier %q", ErrInvalidBarrier, scopeLabel, idents[0])
	}
	for _, p := range prog.Paths() {
		switch p.RootName {
		case "", "root", "headers":
		default:
			return fmt.Errorf("%w: %s references unsupported variable $%s (allowed: $, $root, $headers)", ErrInvalidBarrier, scopeLabel, p.RootName)
		}
	}
	return nil
}

func validateCrossSlotExpr(prog *expr.Program, slotMap map[string]*SlotConfig, scopeLabel string, allowPayloadPaths bool) error {
	for _, id := range prog.Idents() {
		if slotMap[id] == nil {
			return fmt.Errorf("%w: %s references unknown slot %q", ErrInvalidBarrier, scopeLabel, id)
		}
	}
	for _, p := range prog.Paths() {
		switch p.RootName {
		case "meta":
			if len(p.Steps) != 2 || p.Steps[0].Kind != jsonpath.StepField || p.Steps[1].Kind != jsonpath.StepField {
				return fmt.Errorf("%w: %s invalid $meta path %q (expected $meta.<slot>.<count|ready|first_at|last_at>)", ErrInvalidBarrier, scopeLabel, p.Raw)
			}
			slotName := p.Steps[0].Field
			if slotMap[slotName] == nil {
				return fmt.Errorf("%w: %s references unknown slot %q in %q", ErrInvalidBarrier, scopeLabel, slotName, p.Raw)
			}
			switch p.Steps[1].Field {
			case "count", "ready", "first_at", "last_at":
			default:
				return fmt.Errorf("%w: %s invalid $meta field %q in %q", ErrInvalidBarrier, scopeLabel, p.Steps[1].Field, p.Raw)
			}
		case "", "root", "slots":
			if !allowPayloadPaths {
				return fmt.Errorf("%w: %s must reference slot names or $meta.<slot>.*, not payload path %q", ErrInvalidBarrier, scopeLabel, p.Raw)
			}
			if len(p.Steps) < 1 || p.Steps[0].Kind != jsonpath.StepField {
				return fmt.Errorf("%w: %s path %q must start with a declared slot name", ErrInvalidBarrier, scopeLabel, p.Raw)
			}
			slotName := p.Steps[0].Field
			if slotMap[slotName] == nil {
				return fmt.Errorf("%w: %s references unknown slot %q in %q", ErrInvalidBarrier, scopeLabel, slotName, p.Raw)
			}
		default:
			return fmt.Errorf("%w: %s references unsupported variable $%s", ErrInvalidBarrier, scopeLabel, p.RootName)
		}
	}
	return nil
}
