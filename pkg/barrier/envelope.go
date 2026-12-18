package barrier

import (
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"

	"github.com/dnoe/joinlint/pkg/expr"
	"github.com/dnoe/joinlint/pkg/ir"
	"github.com/dnoe/joinlint/pkg/jsonpath"
)

type SlotMeta struct {
	Count   int   `json:"count"`
	Ready   bool  `json:"ready"`
	FirstAt int64 `json:"first_at,omitempty"`
	LastAt  int64 `json:"last_at,omitempty"`
}

type StoredSlotItem struct {
	Slot       string            `json:"slot"`
	ItemIndex  int               `json:"item_index"`
	ReceivedAt int64             `json:"received_at"`
	HopCount   int               `json:"hop_count"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       ir.Value          `json:"-"`
}

type ReconcileCheckResult struct {
	ID          string `json:"id"`
	Severity    string `json:"severity"`
	Passed      bool   `json:"passed"`
	Description string `json:"description,omitempty"`
	Error       string `json:"error,omitempty"`
}

type ReconcileReport struct {
	Passed           bool                   `json:"passed"`
	DiscrepancyCount int                    `json:"discrepancy_count"`
	WarningCount     int                    `json:"warning_count"`
	Checks           []ReconcileCheckResult `json:"checks,omitempty"`
}

var allowlistedProvenanceHeaders = map[string]bool{
	"x-hook-event":              true,
	"x-webhook-event":           true,
	"x-hook-dedupe-key":         true,
	"x-webhook-idempotency-key": true,
	"x-hook-ordering-key":       true,
	"x-hook-source":             true,
	"x-github-event":            true,
	"x-shopify-topic":           true,
}

// SanitizeProvenanceHeaders extracts only safe non-secret provenance headers for downstream emission.
func SanitizeProvenanceHeaders(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string)
	for k, vals := range h {
		if len(vals) == 0 {
			continue
		}
		lk := strings.ToLower(k)
		if !allowlistedProvenanceHeaders[lk] {
			continue
		}
		val := strings.TrimSpace(vals[0])
		if val == "" || len(val) > 512 || strings.ContainsAny(val, "\r\n\x00") {
			continue
		}
		out[http.CanonicalHeaderKey(k)] = val
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// BuildEvalScope builds the deterministic cross-slot $ / $slots / $meta IR scope.
func (b *CompiledBarrier) BuildEvalScope(itemsBySlot map[string][]StoredSlotItem, meta map[string]SlotMeta) expr.EvalContext {
	slotFields := make([]ir.Field, 0, len(b.Slots))
	metaFields := make([]ir.Field, 0, len(b.Slots))
	readyMap := make(map[string]bool, len(b.Slots))

	for _, sc := range b.Slots {
		items := itemsBySlot[sc.Name]
		if sc.Cardinality == "many" {
			arr := make([]ir.Value, 0, len(items))
			for _, it := range items {
				arr = append(arr, it.Body)
			}
			slotFields = append(slotFields, ir.Field{Key: sc.Name, Val: ir.Array(arr)})
		} else {
			if len(items) > 0 {
				slotFields = append(slotFields, ir.Field{Key: sc.Name, Val: items[len(items)-1].Body})
			} else {
				slotFields = append(slotFields, ir.Field{Key: sc.Name, Val: ir.Null()})
			}
		}
		m := meta[sc.Name]
		readyMap[sc.Name] = m.Ready
		metaFields = append(metaFields, ir.Field{
			Key: sc.Name,
			Val: ir.Object([]ir.Field{
				{Key: "count", Val: ir.MustInt64(int64(m.Count))},
				{Key: "ready", Val: ir.Bool(m.Ready)},
				{Key: "first_at", Val: ir.MustInt64(m.FirstAt)},
				{Key: "last_at", Val: ir.MustInt64(m.LastAt)},
			}),
		})
	}
	slotsObj := ir.Object(slotFields)
	metaObj := ir.Object(metaFields)
	return expr.EvalContext{
		Scope: jsonpath.Scope{
			Current: slotsObj,
			Root:    slotsObj,
			Vars: map[string]ir.Value{
				"slots": slotsObj,
				"meta":  metaObj,
			},
		},
		SlotReady: readyMap,
		Budget:    &expr.EvalBudget{MaxNodes: 10000},
	}
}

// ComputeSlotReady evaluates whether sc satisfies min_items and optional ready_when expression.
func (b *CompiledBarrier) ComputeSlotReady(sc *SlotConfig, count int, ec expr.EvalContext) (bool, error) {
	if count < sc.MinItems {
		return false, nil
	}
	if sc.ReadyProg == nil {
		return true, nil
	}
	return sc.ReadyProg.EvaluateBool(ec)
}

// EvaluateQuorum checks whether the barrier's quorum condition is satisfied.
func (b *CompiledBarrier) EvaluateQuorum(readyMap map[string]bool, ec expr.EvalContext) (bool, error) {
	if b.QuorumMode == "expr" && b.QuorumProg != nil {
		ec.SlotReady = readyMap
		return b.QuorumProg.EvaluateBool(ec)
	}
	for _, sc := range b.Slots {
		if sc.Required && !readyMap[sc.Name] {
			return false, nil
		}
	}
	return true, nil
}

// EvaluateReconcile runs all cross-slot zero-float assertions and produces a deterministic report.
func (b *CompiledBarrier) EvaluateReconcile(ec expr.EvalContext) ReconcileReport {
	rep := ReconcileReport{Passed: true}
	if len(b.Reconcile) == 0 {
		return rep
	}
	rep.Checks = make([]ReconcileCheckResult, 0, len(b.Reconcile))
	for _, rule := range b.Reconcile {
		ok, err := rule.CheckProg.EvaluateBool(ec)
		res := ReconcileCheckResult{
			ID:          rule.ID,
			Severity:    rule.Severity,
			Passed:      err == nil && ok,
			Description: rule.Description,
		}
		if err != nil {
			res.Passed = false
			res.Error = err.Error()
		}
		if !res.Passed {
			if rule.Severity == "warning" {
				rep.WarningCount++
			} else {
				rep.DiscrepancyCount++
				rep.Passed = false
			}
		}
		rep.Checks = append(rep.Checks, res)
	}
	return rep
}

// BuildReconciledEnvelope serializes the joinhook.reconciled/v1 JSON payload deterministically without float64.
func (b *CompiledBarrier) BuildReconciledEnvelope(barrierID, corrKey, outcome string, firstSeenAt, emittedAt int64, rep ReconcileReport, itemsBySlot map[string][]StoredSlotItem, meta map[string]SlotMeta) ([]byte, error) {
	if outcome == "" {
		if rep.Passed {
			outcome = "matched"
		} else {
			outcome = "discrepancy"
		}
	}
	checkVals := make([]ir.Value, 0, len(rep.Checks))
	for _, ch := range rep.Checks {
		cf := []ir.Field{
			{Key: "id", Val: ir.String(ch.ID)},
			{Key: "severity", Val: ir.String(ch.Severity)},
			{Key: "passed", Val: ir.Bool(ch.Passed)},
		}
		if ch.Description != "" {
			cf = append(cf, ir.Field{Key: "description", Val: ir.String(ch.Description)})
		}
		if ch.Error != "" {
			cf = append(cf, ir.Field{Key: "error", Val: ir.String(ch.Error)})
		}
		checkVals = append(checkVals, ir.Object(cf))
	}
	recObj := ir.Object([]ir.Field{
		{Key: "passed", Val: ir.Bool(rep.Passed)},
		{Key: "discrepancy_count", Val: ir.MustInt64(int64(rep.DiscrepancyCount))},
		{Key: "warning_count", Val: ir.MustInt64(int64(rep.WarningCount))},
		{Key: "checks", Val: ir.Array(checkVals)},
	})

	slotFields := make([]ir.Field, 0, len(b.Slots))
	var missing []ir.Value
	for _, sc := range b.Slots {
		items := itemsBySlot[sc.Name]
		if len(items) == 0 {
			missing = append(missing, ir.String(sc.Name))
			continue
		}
		if sc.Cardinality == "many" {
			arr := make([]ir.Value, 0, len(items))
			for _, it := range items {
				arr = append(arr, storedItemToIR(it))
			}
			slotFields = append(slotFields, ir.Field{Key: sc.Name, Val: ir.Array(arr)})
		} else {
			slotFields = append(slotFields, ir.Field{Key: sc.Name, Val: storedItemToIR(items[len(items)-1])})
		}
	}
	if missing == nil {
		missing = []ir.Value{}
	}

	waited := emittedAt - firstSeenAt
	if waited < 0 {
		waited = 0
	}
	env := ir.Object([]ir.Field{
		{Key: "schema", Val: ir.String("joinhook.reconciled/v1")},
		{Key: "barrier_id", Val: ir.String(barrierID)},
		{Key: "barrier_name", Val: ir.String(b.Name)},
		{Key: "correlation_key", Val: ir.String(corrKey)},
		{Key: "outcome", Val: ir.String(outcome)},
		{Key: "first_seen_at", Val: ir.MustInt64(firstSeenAt)},
		{Key: "emitted_at", Val: ir.MustInt64(emittedAt)},
		{Key: "waited_sec", Val: ir.MustInt64(waited)},
		{Key: "reconciliation", Val: recObj},
		{Key: "slots", Val: ir.Object(slotFields)},
		{Key: "missing_slots", Val: ir.Array(missing)},
	})
	return ir.EncodeJSON(env, false)
}

// BuildTimeoutEnvelope serializes joinhook.timeout/v1 without float64.
func (b *CompiledBarrier) BuildTimeoutEnvelope(barrierID, corrKey, reason, slaSlot, action string, barrierClosed bool, firstSeenAt, emittedAt int64, meta map[string]SlotMeta) ([]byte, error) {
	haveFields := make([]ir.Field, 0, len(b.Slots))
	var missing []ir.Value
	for _, sc := range b.Slots {
		m := meta[sc.Name]
		if m.Count == 0 {
			missing = append(missing, ir.String(sc.Name))
			continue
		}
		haveFields = append(haveFields, ir.Field{
			Key: sc.Name,
			Val: ir.Object([]ir.Field{
				{Key: "count", Val: ir.MustInt64(int64(m.Count))},
				{Key: "ready", Val: ir.Bool(m.Ready)},
				{Key: "first_at", Val: ir.MustInt64(m.FirstAt)},
				{Key: "last_at", Val: ir.MustInt64(m.LastAt)},
			}),
		})
	}
	if missing == nil {
		missing = []ir.Value{}
	}
	waited := emittedAt - firstSeenAt
	if waited < 0 {
		waited = 0
	}
	fields := []ir.Field{
		{Key: "schema", Val: ir.String("joinhook.timeout/v1")},
		{Key: "barrier_id", Val: ir.String(barrierID)},
		{Key: "barrier_name", Val: ir.String(b.Name)},
		{Key: "correlation_key", Val: ir.String(corrKey)},
		{Key: "outcome", Val: ir.String("timeout")},
		{Key: "reason", Val: ir.String(reason)},
	}
	if slaSlot != "" {
		fields = append(fields, ir.Field{Key: "sla_slot", Val: ir.String(slaSlot)})
	}
	if action != "" {
		fields = append(fields, ir.Field{Key: "action", Val: ir.String(action)})
	}
	fields = append(fields,
		ir.Field{Key: "barrier_closed", Val: ir.Bool(barrierClosed)},
		ir.Field{Key: "first_seen_at", Val: ir.MustInt64(firstSeenAt)},
		ir.Field{Key: "emitted_at", Val: ir.MustInt64(emittedAt)},
		ir.Field{Key: "waited_sec", Val: ir.MustInt64(waited)},
		ir.Field{Key: "have_slots", Val: ir.Object(haveFields)},
		ir.Field{Key: "missing_slots", Val: ir.Array(missing)},
	)
	return ir.EncodeJSON(ir.Object(fields), false)
}

// BuildLateArrivalEnvelope serializes joinhook.late_arrival/v1 for post-tombstone events.
func (b *CompiledBarrier) BuildLateArrivalEnvelope(barrierID, corrKey, priorOutcome, slotName string, emittedAt int64, body ir.Value, headers map[string]string) ([]byte, error) {
	fields := []ir.Field{
		{Key: "schema", Val: ir.String("joinhook.late_arrival/v1")},
		{Key: "barrier_id", Val: ir.String(barrierID)},
		{Key: "barrier_name", Val: ir.String(b.Name)},
		{Key: "correlation_key", Val: ir.String(corrKey)},
		{Key: "outcome", Val: ir.String("late_arrival")},
		{Key: "prior_outcome", Val: ir.String(priorOutcome)},
		{Key: "slot", Val: ir.String(slotName)},
		{Key: "emitted_at", Val: ir.MustInt64(emittedAt)},
	}
	if len(headers) > 0 {
		fields = append(fields, ir.Field{Key: "headers", Val: headerMapToIR(headers)})
	}
	fields = append(fields, ir.Field{Key: "body", Val: body})
	return ir.EncodeJSON(ir.Object(fields), false)
}

func storedItemToIR(it StoredSlotItem) ir.Value {
	fields := []ir.Field{
		{Key: "received_at", Val: ir.MustInt64(it.ReceivedAt)},
	}
	if len(it.Headers) > 0 {
		fields = append(fields, ir.Field{Key: "headers", Val: headerMapToIR(it.Headers)})
	}
	fields = append(fields, ir.Field{Key: "body", Val: it.Body})
	return ir.Object(fields)
}

func headerMapToIR(m map[string]string) ir.Value {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fields := make([]ir.Field, 0, len(keys))
	for _, k := range keys {
		fields = append(fields, ir.Field{Key: k, Val: ir.String(m[k])})
	}
	return ir.Object(fields)
}

func MaxItemHop(itemsBySlot map[string][]StoredSlotItem) int {
	mx := 0
	for _, list := range itemsBySlot {
		for _, it := range list {
			if it.HopCount > mx {
				mx = it.HopCount
			}
		}
	}
	return mx
}

func TargetEndpointForOutcome(b *CompiledBarrier, outcome string) string {
	switch outcome {
	case "discrepancy", "timeout", "late_arrival":
		if b.Emit.ExceptionURL != "" {
			return b.Emit.ExceptionURL
		}
		return b.Emit.TargetURL
	default:
		return b.Emit.TargetURL
	}
}

func safeAddInt64(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	if b < 0 && a < math.MinInt64-b {
		return math.MinInt64
	}
	return a + b
}

func ComputeSLADeadlines(b *CompiledBarrier, firstSeenAt int64, meta map[string]SlotMeta, slaFired map[string]bool) map[string]int64 {
	var deadlines map[string]int64
	for _, sc := range b.Slots {
		if sc.SLA == nil {
			continue
		}
		if m, ok := meta[sc.Name]; ok && m.Ready {
			continue
		}
		if slaFired != nil && slaFired[sc.Name] {
			continue
		}
		var anchorTS int64
		if sc.SLA.Anchor == "first_seen" {
			anchorTS = firstSeenAt
		} else if am, ok := meta[sc.SLA.Anchor]; ok && am.FirstAt > 0 {
			anchorTS = am.FirstAt
		}
		if anchorTS > 0 {
			if deadlines == nil {
				deadlines = make(map[string]int64)
			}
			deadlines[sc.Name] = safeAddInt64(anchorTS, sc.SLA.TimeoutSec)
		}
	}
	return deadlines
}

func NextDeadlineAt(expiresAt int64, slaDeadlines map[string]int64) int64 {
	best := expiresAt
	for _, d := range slaDeadlines {
		if best == 0 || d < best {
			best = d
		}
	}
	return best
}

func FormatMetaSummaryErr(slot string, err error) string {
	return fmt.Sprintf("slot %s: %v", slot, err)
}
