package barrier

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/dnoe/joinlint/pkg/ir"
	"github.com/dnoe/joinlint/pkg/spec"
)

const BaseSimEpoch int64 = 1797000000

type SimEmission struct {
	Schema    string            `json:"schema"`
	TargetURL string            `json:"target_url"`
	Outcome   string            `json:"outcome"`
	EmittedAt int64             `json:"emitted_at"`
	Headers   map[string]string `json:"headers"`
	Payload   json.RawMessage   `json:"payload"`
}

type SimStepTrace struct {
	StepIndex      int           `json:"step_index"`
	OffsetSec      int64         `json:"offset_sec"`
	SimTime        int64         `json:"sim_time"`
	Op             string        `json:"op"`
	Slot           string        `json:"slot,omitempty"`
	RawKey         string        `json:"raw_key,omitempty"`
	NormalizedKey  string        `json:"normalized_key,omitempty"`
	Status         string        `json:"status"`
	Deduplicated   bool          `json:"deduplicated,omitempty"`
	State          string        `json:"state,omitempty"`
	Outcome        string        `json:"outcome,omitempty"`
	HaveSlots      []string      `json:"have_slots,omitempty"`
	MissingSlots   []string      `json:"missing_slots,omitempty"`
	Emissions      []SimEmission `json:"emissions,omitempty"`
	AssertionError string        `json:"assertion_error,omitempty"`
}

type SimReport struct {
	BarrierName  string         `json:"barrier_name"`
	Passed       bool           `json:"passed"`
	FailureCount int            `json:"failure_count"`
	StepCount    int            `json:"step_count"`
	TotalEmitted int            `json:"total_emitted"`
	Steps        []SimStepTrace `json:"steps"`
}

type simCorrelation struct {
	Key         string
	State       string // "open" | "closed"
	Outcome     string
	FirstSeenAt int64
	ExpiresAt   int64
	TombstoneTo int64
	CompletedAt int64
	ItemsBySlot map[string][]StoredSlotItem
	Meta        map[string]SlotMeta
	SLAFired    map[string]bool
	SeenDedupe  map[string]bool
}

type MemoryEngine struct {
	Barrier   *CompiledBarrier
	BarrierID string
	instances map[string]*simCorrelation
}

func NewMemoryEngine(b *CompiledBarrier, barrierID string) *MemoryEngine {
	if barrierID == "" {
		barrierID = "bar_sim_01"
	}
	return &MemoryEngine{
		Barrier:   b,
		BarrierID: barrierID,
		instances: make(map[string]*simCorrelation),
	}
}

func (m *MemoryEngine) purgeExpiredTombstones(now int64) {
	for k, c := range m.instances {
		if c.State == "closed" && c.TombstoneTo > 0 && c.TombstoneTo <= now {
			delete(m.instances, k)
		}
	}
}

func (m *MemoryEngine) AdvanceTime(now int64) []SimEmission {
	m.purgeExpiredTombstones(now)
	keys := make([]string, 0, len(m.instances))
	for k := range m.instances {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var emitted []SimEmission
	for _, k := range keys {
		c := m.instances[k]
		if c == nil || c.State == "closed" {
			continue
		}
		for c.State == "open" {
			deadlines := ComputeSLADeadlines(m.Barrier, c.FirstSeenAt, c.Meta, c.SLAFired)
			type timerCand struct {
				deadline int64
				isTTL    bool
				slotIdx  int
				slot     *SlotConfig
			}
			var due []timerCand
			for idx, sc := range m.Barrier.Slots {
				if dl, ok := deadlines[sc.Name]; ok && dl <= now {
					due = append(due, timerCand{deadline: dl, slotIdx: idx, slot: sc})
				}
			}
			if c.ExpiresAt <= now {
				due = append(due, timerCand{deadline: c.ExpiresAt, isTTL: true, slotIdx: len(m.Barrier.Slots)})
			}
			if len(due) == 0 {
				break
			}
			// Earliest deadline wins; on equal timestamp, ttl_expired closes before SLA alerts.
			sort.Slice(due, func(i, j int) bool {
				if due[i].deadline != due[j].deadline {
					return due[i].deadline < due[j].deadline
				}
				if due[i].isTTL != due[j].isTTL {
					return due[i].isTTL
				}
				return due[i].slotIdx < due[j].slotIdx
			})
			ev := due[0]
			if ev.isTTL {
				payload, err := m.Barrier.BuildTimeoutEnvelope(
					m.BarrierID, c.Key, "ttl_expired", "", "close_barrier",
					true, c.FirstSeenAt, c.ExpiresAt, c.Meta,
				)
				if err == nil {
					emitted = append(emitted, SimEmission{
						Schema:    "joinhook.timeout/v1",
						TargetURL: TargetEndpointForOutcome(m.Barrier, "timeout"),
						Outcome:   "timeout",
						EmittedAt: c.ExpiresAt,
						Headers: map[string]string{
							"X-Hook-Correlation-Key": c.Key,
							"X-JoinHook-Outcome":     "timeout",
							"X-Hook-Hop-Count":       strconv.Itoa(MaxItemHop(c.ItemsBySlot) + 1),
							"X-Hook-Dedupe-Key":      fmt.Sprintf("%s:%s:ttl", m.BarrierID, c.Key),
							"X-Hook-Ordering-Key":    c.Key,
						},
						Payload: json.RawMessage(payload),
					})
				}
				c.State = "closed"
				c.Outcome = "timeout"
				c.CompletedAt = c.ExpiresAt
				c.TombstoneTo = c.ExpiresAt + m.Barrier.Emit.TombstoneSec
				break
			}
			sc := ev.slot
			dl := ev.deadline
			c.SLAFired[sc.Name] = true
			closeNow := sc.SLA.Action == "close_barrier"
			payload, err := m.Barrier.BuildTimeoutEnvelope(
				m.BarrierID, c.Key, "sla_timeout", sc.Name, sc.SLA.Action,
				closeNow, c.FirstSeenAt, dl, c.Meta,
			)
			if err == nil {
				emitted = append(emitted, SimEmission{
					Schema:    "joinhook.timeout/v1",
					TargetURL: TargetEndpointForOutcome(m.Barrier, "timeout"),
					Outcome:   "timeout",
					EmittedAt: dl,
					Headers: map[string]string{
						"X-Hook-Correlation-Key": c.Key,
						"X-JoinHook-Outcome":     "timeout",
						"X-Hook-Hop-Count":       strconv.Itoa(MaxItemHop(c.ItemsBySlot) + 1),
						"X-Hook-Dedupe-Key":      fmt.Sprintf("%s:%s:sla:%s", m.BarrierID, c.Key, sc.Name),
						"X-Hook-Ordering-Key":    c.Key,
					},
					Payload: json.RawMessage(payload),
				})
			}
			if closeNow {
				c.State = "closed"
				c.Outcome = "timeout"
				c.CompletedAt = dl
				c.TombstoneTo = dl + m.Barrier.Emit.TombstoneSec
				break
			}
		}
	}
	return emitted
}

func (m *MemoryEngine) Ingest(now int64, explicitSlot string, hdrs http.Header, rawBody []byte) (status string, corrKey string, deduped bool, state string, outcome string, emissions []SimEmission, err error) {
	// Purge expired tombstones and advance virtual clock deterministically.
	emissions = append(emissions, m.AdvanceTime(now)...)

	bodyVal, err := ir.DecodeJSON(rawBody)
	if err != nil {
		return "bad_json", "", false, "", "", emissions, err
	}
	slot, err := m.Barrier.MatchSlot(explicitSlot, hdrs, bodyVal)
	if err != nil {
		return "slot_not_found", "", false, "", "", emissions, err
	}
	rawKey, err := m.Barrier.ExtractRawKey(hdrs, bodyVal, slot)
	if err != nil {
		return "missing_key", "", false, "", "", emissions, err
	}
	normKey, err := m.Barrier.NormalizeKey(rawKey)
	if err != nil {
		return "invalid_key", "", false, "", "", emissions, err
	}

	dedupeKey := ""
	if hdrs != nil {
		dedupeKey = strings.TrimSpace(hdrs.Get("X-Hook-Dedupe-Key"))
		if dedupeKey == "" {
			dedupeKey = strings.TrimSpace(hdrs.Get("X-Webhook-Idempotency-Key"))
		}
		if dedupeKey == "" {
			dedupeKey = strings.TrimSpace(hdrs.Get("Idempotency-Key"))
		}
	}
	if dedupeKey == "" {
		sum := sha256.Sum256(rawBody)
		dedupeKey = "sha256:" + hex.EncodeToString(sum[:])
	}
	dedupeToken := slot.Name + "|" + dedupeKey

	hop := 0
	if hdrs != nil {
		if hRaw := strings.TrimSpace(hdrs.Get("X-Hook-Hop-Count")); hRaw != "" {
			if n, convErr := strconv.Atoi(hRaw); convErr == nil && n >= 0 {
				hop = n
			}
		}
	}

	c, exists := m.instances[normKey]
	if exists && c.SeenDedupe[dedupeToken] {
		return "deduped", normKey, true, c.State, c.Outcome, emissions, nil
	}
	if exists && c.State == "closed" {
		if m.Barrier.Emit.OnLateArrival == "emit_exception" {
			payload, buildErr := m.Barrier.BuildLateArrivalEnvelope(
				m.BarrierID, normKey, c.Outcome, slot.Name, now, bodyVal, SanitizeProvenanceHeaders(hdrs),
			)
			if buildErr == nil {
				emissions = append(emissions, SimEmission{
					Schema:    "joinhook.late_arrival/v1",
					TargetURL: TargetEndpointForOutcome(m.Barrier, "late_arrival"),
					Outcome:   "late_arrival",
					EmittedAt: now,
					Headers: map[string]string{
						"X-Hook-Correlation-Key": normKey,
						"X-JoinHook-Outcome":     "late_arrival",
						"X-Hook-Hop-Count":       strconv.Itoa(hop + 1),
						"X-Hook-Dedupe-Key":      fmt.Sprintf("%s:%s:late:%d", m.BarrierID, normKey, now),
						"X-Hook-Ordering-Key":    normKey,
					},
					Payload: json.RawMessage(payload),
				})
			}
		}
		return "late_arrival", normKey, false, c.State, c.Outcome, emissions, nil
	}

	if !exists {
		c = &simCorrelation{
			Key:         normKey,
			State:       "open",
			FirstSeenAt: now,
			ExpiresAt:   now + m.Barrier.TTLSec,
			ItemsBySlot: make(map[string][]StoredSlotItem),
			Meta:        make(map[string]SlotMeta),
			SLAFired:    make(map[string]bool),
			SeenDedupe:  make(map[string]bool),
		}
	}

	// Stage candidate mutations on cloned maps so eval errors do not mutate stored state.
	candItemsBySlot := make(map[string][]StoredSlotItem, len(c.ItemsBySlot)+1)
	for k, v := range c.ItemsBySlot {
		cp := make([]StoredSlotItem, len(v))
		copy(cp, v)
		candItemsBySlot[k] = cp
	}
	candMeta := make(map[string]SlotMeta, len(c.Meta)+1)
	for k, v := range c.Meta {
		candMeta[k] = v
	}

	curItems := candItemsBySlot[slot.Name]
	item := StoredSlotItem{
		Slot:       slot.Name,
		ReceivedAt: now,
		HopCount:   hop,
		Headers:    SanitizeProvenanceHeaders(hdrs),
		Body:       bodyVal,
	}
	if slot.Cardinality == "one" {
		if len(curItems) > 0 {
			switch slot.OnConflict {
			case "reject_409":
				return "conflict_409", normKey, false, c.State, c.Outcome, emissions, fmt.Errorf("conflict on slot %q", slot.Name)
			case "keep_first":
				c.SeenDedupe[dedupeToken] = true
				return "kept_first", normKey, true, c.State, c.Outcome, emissions, nil
			default: // replace
				item.ItemIndex = 0
				candItemsBySlot[slot.Name] = []StoredSlotItem{item}
			}
		} else {
			item.ItemIndex = 0
			candItemsBySlot[slot.Name] = []StoredSlotItem{item}
		}
	} else {
		if len(curItems) >= slot.MaxItems {
			return "slot_full_409", normKey, false, c.State, c.Outcome, emissions, fmt.Errorf("slot %q reached max_items %d", slot.Name, slot.MaxItems)
		}
		item.ItemIndex = len(curItems)
		candItemsBySlot[slot.Name] = append(curItems, item)
	}

	// Recompute metadata & readiness across all slots (re-evaluating ready_when after arrival).
	readyMap := make(map[string]bool, len(m.Barrier.Slots))
	for _, sc := range m.Barrier.Slots {
		list := candItemsBySlot[sc.Name]
		meta := candMeta[sc.Name]
		meta.Count = len(list)
		if len(list) > 0 {
			if meta.FirstAt == 0 {
				meta.FirstAt = list[0].ReceivedAt
			}
			meta.LastAt = list[len(list)-1].ReceivedAt
		}
		candMeta[sc.Name] = meta
	}
	// Evaluate ready_when in two passes so sibling $meta.<slot>.ready references stay consistent.
	ec := m.Barrier.BuildEvalScope(candItemsBySlot, candMeta)
	for _, sc := range m.Barrier.Slots {
		ready, rErr := m.Barrier.ComputeSlotReady(sc, len(candItemsBySlot[sc.Name]), ec)
		if rErr != nil {
			return "eval_error", normKey, false, c.State, c.Outcome, emissions, rErr
		}
		meta := candMeta[sc.Name]
		meta.Ready = ready
		candMeta[sc.Name] = meta
		readyMap[sc.Name] = ready
	}

	ec = m.Barrier.BuildEvalScope(candItemsBySlot, candMeta)
	quorumMet, qErr := m.Barrier.EvaluateQuorum(readyMap, ec)
	if qErr != nil {
		return "quorum_error", normKey, false, c.State, c.Outcome, emissions, qErr
	}

	c.ItemsBySlot = candItemsBySlot
	c.Meta = candMeta
	c.SeenDedupe[dedupeToken] = true
	if !exists {
		m.instances[normKey] = c
	}

	if !quorumMet {
		return "accepted", normKey, false, c.State, c.Outcome, emissions, nil
	}

	rep := m.Barrier.EvaluateReconcile(ec)
	finalOutcome := "matched"
	if !rep.Passed {
		finalOutcome = "discrepancy"
	}
	payload, bErr := m.Barrier.BuildReconciledEnvelope(m.BarrierID, normKey, finalOutcome, c.FirstSeenAt, now, rep, c.ItemsBySlot, c.Meta)
	if bErr != nil {
		return "emit_error", normKey, false, c.State, c.Outcome, emissions, bErr
	}
	emissions = append(emissions, SimEmission{
		Schema:    "joinhook.reconciled/v1",
		TargetURL: TargetEndpointForOutcome(m.Barrier, finalOutcome),
		Outcome:   finalOutcome,
		EmittedAt: now,
		Headers: map[string]string{
			"X-Hook-Correlation-Key": normKey,
			"X-JoinHook-Outcome":     finalOutcome,
			"X-Hook-Hop-Count":       strconv.Itoa(MaxItemHop(c.ItemsBySlot) + 1),
			"X-Hook-Dedupe-Key":      fmt.Sprintf("%s:%s:1", m.BarrierID, normKey),
			"X-Hook-Ordering-Key":    normKey,
		},
		Payload: json.RawMessage(payload),
	})
	c.State = "closed"
	c.Outcome = finalOutcome
	c.CompletedAt = now
	c.TombstoneTo = now + m.Barrier.Emit.TombstoneSec
	return "quorum_emitted", normKey, false, c.State, c.Outcome, emissions, nil
}

func (m *MemoryEngine) Status(rawKey string) (normKey string, have []string, missing []string, state string, outcome string, found bool) {
	nk, err := m.Barrier.NormalizeKey(rawKey)
	if err != nil {
		return "", nil, nil, "", "", false
	}
	c, ok := m.instances[nk]
	if !ok {
		return nk, nil, nil, "", "", false
	}
	for _, sc := range m.Barrier.Slots {
		if c.Meta[sc.Name].Count > 0 {
			have = append(have, sc.Name)
		} else {
			missing = append(missing, sc.Name)
		}
	}
	return nk, have, missing, c.State, c.Outcome, true
}

// SimulateTimeline runs a virtual-clock timeline YAML/JSON script against barrierSpecBytes.
func SimulateTimeline(barrierSpecBytes []byte, timelineBytes []byte, lim Limits) (SimReport, error) {
	cb, err := Compile(barrierSpecBytes, lim)
	if err != nil {
		return SimReport{}, err
	}
	tlCanon, err := spec.NormalizeToJSON(timelineBytes)
	if err != nil {
		return SimReport{}, fmt.Errorf("invalid timeline spec: %w", err)
	}
	tlVal, err := ir.DecodeJSON(tlCanon)
	if err != nil {
		return SimReport{}, fmt.Errorf("invalid timeline spec: %w", err)
	}
	stepsVal, ok := tlVal.Get("steps")
	if !ok || stepsVal.Kind != ir.KindArray {
		return SimReport{}, errors.New("timeline requires steps array")
	}

	eng := NewMemoryEngine(cb, "bar_sim_01")
	rep := SimReport{
		BarrierName: cb.Name,
		Passed:      true,
		StepCount:   len(stepsVal.Arr),
	}

	var curOffset int64
	for i, stepV := range stepsVal.Arr {
		if stepV.Kind != ir.KindObject {
			return SimReport{}, fmt.Errorf("step %d must be an object", i)
		}
		off := curOffset
		if atV, ok := stepV.Get("at"); ok {
			if atV.Kind == ir.KindString {
				sAt := strings.ToLower(strings.TrimSpace(atV.Str))
				if sAt == "0" || sAt == "0s" || sAt == "0m" || sAt == "0h" || sAt == "0d" {
					off = 0
				} else {
					parsed, err := parseDurationIR(atV)
					if err != nil {
						return SimReport{}, fmt.Errorf("step %d invalid at: %w", i, err)
					}
					off = parsed
				}
			} else if atV.Kind == ir.KindNumber && atV.Num.String() == "0" {
				off = 0
			} else {
				parsed, err := parseDurationIR(atV)
				if err != nil {
					return SimReport{}, fmt.Errorf("step %d invalid at: %w", i, err)
				}
				off = parsed
			}
		}
		if off < curOffset {
			return SimReport{}, fmt.Errorf("step %d time (%ds) moved backwards from %ds", i, off, curOffset)
		}
		curOffset = off
		simNow := BaseSimEpoch + off

		op := "ingest"
		if opV, ok := stepV.Get("op"); ok && opV.Kind == ir.KindString {
			op = strings.TrimSpace(opV.Str)
		}
		slotName := ""
		if sv, ok := stepV.Get("slot"); ok && sv.Kind == ir.KindString {
			slotName = strings.TrimSpace(sv.Str)
		}
		rawKey := ""
		if kv, ok := stepV.Get("key"); ok {
			if kv.Kind != ir.KindString {
				return SimReport{}, fmt.Errorf("step %d key must be a string", i)
			}
			rawKey = kv.Str
		}

		hdrs := http.Header{}
		if rawKey != "" {
			hdrs.Set(cb.KeyHeader, rawKey)
		}
		if hv, ok := stepV.Get("headers"); ok && hv.Kind == ir.KindObject {
			for _, f := range hv.Fields {
				s, sErr := f.Val.ScalarString()
				if sErr == nil {
					hdrs.Set(f.Key, s)
				}
			}
		}

		trace := SimStepTrace{
			StepIndex: i,
			OffsetSec: off,
			SimTime:   simNow,
			Op:        op,
			Slot:      slotName,
			RawKey:    rawKey,
		}

		switch op {
		case "tick":
			ems := eng.AdvanceTime(simNow)
			trace.Status = "tick"
			trace.Emissions = ems
		case "status":
			nk, have, missing, st, outc, found := eng.Status(rawKey)
			trace.NormalizedKey = nk
			trace.HaveSlots = have
			trace.MissingSlots = missing
			trace.State = st
			trace.Outcome = outc
			if found {
				trace.Status = "ok"
			} else {
				trace.Status = "not_found"
			}
		case "ingest":
			bodyVal, hasBody := stepV.Get("body")
			if !hasBody {
				bodyVal = ir.Object(nil)
			}
			bodyBytes, err := ir.EncodeJSON(bodyVal, false)
			if err != nil {
				return SimReport{}, fmt.Errorf("step %d body encode: %w", i, err)
			}
			st, nk, ded, cstate, outc, ems, err := eng.Ingest(simNow, slotName, hdrs, bodyBytes)
			trace.Status = st
			trace.NormalizedKey = nk
			trace.Deduplicated = ded
			trace.State = cstate
			trace.Outcome = outc
			trace.Emissions = ems
			if err != nil {
				expectedErrStatus := false
				if expV, ok := stepV.Get("expect"); ok && expV.Kind == ir.KindObject {
					if sv, hasS := expV.Get("status"); hasS && sv.Kind == ir.KindString && sv.Str == st {
						expectedErrStatus = true
					}
				}
				if !expectedErrStatus {
					trace.AssertionError = err.Error()
				}
			}
			if nk != "" {
				_, have, missing, _, _, _ := eng.Status(nk)
				trace.HaveSlots = have
				trace.MissingSlots = missing
			}
		default:
			return SimReport{}, fmt.Errorf("step %d unsupported op %q", i, op)
		}

		if expV, ok := stepV.Get("expect"); ok {
			if expV.Kind != ir.KindObject {
				return SimReport{}, fmt.Errorf("step %d expect must be an object", i)
			}
			if assertErr := checkStepExpectation(expV, trace); assertErr != "" {
				trace.AssertionError = assertErr
			}
		}
		if trace.AssertionError != "" {
			rep.Passed = false
			rep.FailureCount++
		}
		rep.TotalEmitted += len(trace.Emissions)
		rep.Steps = append(rep.Steps, trace)
	}
	return rep, nil
}

func checkStepExpectation(expV ir.Value, trace SimStepTrace) string {
	for _, f := range expV.Fields {
		switch f.Key {
		case "status":
			if f.Val.Kind != ir.KindString {
				return "expect.status must be a string"
			}
			if trace.Status != f.Val.Str {
				return fmt.Sprintf("expected status %q, got %q", f.Val.Str, trace.Status)
			}
		case "outcome":
			if f.Val.Kind != ir.KindString {
				return "expect.outcome must be a string"
			}
			if trace.Outcome != f.Val.Str && (len(trace.Emissions) == 0 || trace.Emissions[len(trace.Emissions)-1].Outcome != f.Val.Str) {
				return fmt.Sprintf("expected outcome %q, got %q", f.Val.Str, trace.Outcome)
			}
		case "emitted":
			wantN, err := asInt64(f.Val)
			if err != nil {
				return "expect.emitted must be an integer"
			}
			if int64(len(trace.Emissions)) != wantN {
				return fmt.Sprintf("expected %d emitted event(s), got %d", wantN, len(trace.Emissions))
			}
		case "emit_outcome":
			if f.Val.Kind != ir.KindString {
				return "expect.emit_outcome must be a string"
			}
			matched := false
			for _, e := range trace.Emissions {
				if e.Outcome == f.Val.Str {
					matched = true
					break
				}
			}
			if !matched {
				return fmt.Sprintf("expected emitted outcome %q", f.Val.Str)
			}
		case "missing_slot":
			if f.Val.Kind != ir.KindString {
				return "expect.missing_slot must be a string"
			}
			found := false
			for _, m := range trace.MissingSlots {
				if m == f.Val.Str {
					found = true
					break
				}
			}
			if !found {
				return fmt.Sprintf("expected missing slot %q, got %v", f.Val.Str, trace.MissingSlots)
			}
		default:
			return fmt.Sprintf("unknown expectation key %q", f.Key)
		}
	}
	return ""
}
