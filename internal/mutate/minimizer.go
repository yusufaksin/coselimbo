package mutate

import (
	"context"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/yusufaksin/coselimbo/internal/cbor"
	"github.com/yusufaksin/coselimbo/internal/cose"
	"github.com/yusufaksin/coselimbo/internal/harness"
	"github.com/yusufaksin/coselimbo/internal/oracle"
)

// HasCrash returns true and the sorted crashing adapter names when any adapter
// returned StatusError (unhandled Go panic, JS TypeError/RangeError/OOB, etc.).
func HasCrash(results map[string]harness.Response) (bool, []string) {
	var crashed []string
	for n, r := range results {
		if r.Status == harness.StatusError {
			crashed = append(crashed, n)
		}
	}
	sort.Strings(crashed)
	return len(crashed) > 0, crashed
}

// DivergenceSignature builds a canonical deduplication key for a divergence or
// crash/DoS finding so fuzzing groups findings by exact behavioral split.
func DivergenceSignature(kind string, results map[string]harness.Response) string {
	if crashed, crashAdapters := HasCrash(results); crashed {
		parts := make([]string, 0, len(crashAdapters))
		for _, n := range crashAdapters {
			msg := truncateRunes(results[n].Error, 48)
			parts = append(parts, fmt.Sprintf("%s=CRASH(%s)", n, msg))
		}
		return fmt.Sprintf("CRASH|%s|%s", kind, strings.Join(parts, ";"))
	}

	verdict, divKinds, _ := oracle.EvaluateResults(results)
	if verdict != oracle.VerdictDivergence {
		return ""
	}

	names := make([]string, 0, len(results))
	for n, r := range results {
		if r.Status == harness.StatusUnsupported {
			continue
		}
		names = append(names, n)
	}
	sort.Strings(names)

	parts := make([]string, 0, len(names))
	for _, n := range names {
		r := results[n]
		if r.Status == harness.StatusAccept {
			parts = append(parts, fmt.Sprintf("%s=%s(%s|%s|%s)", n, r.Status, r.ParsedAlg, r.ParsedKid, r.CredentialID))
		} else {
			parts = append(parts, fmt.Sprintf("%s=%s", n, r.Status))
		}
	}

	return fmt.Sprintf("%s|%s|%s", kind, strings.Join(divKinds, ","), strings.Join(parts, ";"))
}

type evalItem struct {
	Kind                   string
	Input                  []byte
	KeyJWK                 *cose.KeyJWK
	WebAuthnInput          *cose.WebAuthnInput
	WebAuthnAssertionInput *cose.WebAuthnAssertionInput
}

const maxBatchChunk = 300

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}

// evalItemsParallel evaluates mixed CBOR/COSE/WebAuthn items across all matching
// adapters in bounded chunks (max 300 requests per batch), running adapters
// concurrently and recording missing responses as StatusError.
func evalItemsParallel(ctx context.Context, items []evalItem, adapters []harness.Adapter) ([]map[string]harness.Response, error) {
	out := make([]map[string]harness.Response, len(items))
	for i := range out {
		out[i] = make(map[string]harness.Response)
	}
	if len(items) == 0 {
		return out, nil
	}

	type adapterResult struct {
		name  string
		kind  string
		byID  map[string]harness.Response
		err   error
	}

	resCh := make(chan adapterResult, len(adapters))
	var wg sync.WaitGroup

	for _, ad := range adapters {
		var reqs []harness.Request
		for i, it := range items {
			if it.Kind != ad.SupportedKind() {
				continue
			}
			reqs = append(reqs, harness.Request{
				ID:                     fmt.Sprintf("p%d", i),
				Kind:                   it.Kind,
				InputHex:               hex.EncodeToString(it.Input),
				KeyJWK:                 it.KeyJWK,
				WebAuthnInput:          it.WebAuthnInput,
				WebAuthnAssertionInput: it.WebAuthnAssertionInput,
			})
		}
		if len(reqs) == 0 {
			continue
		}

		wg.Add(1)
		go func(adapter harness.Adapter, batch []harness.Request) {
			defer wg.Done()
			byID := make(map[string]harness.Response, len(batch))
			for start := 0; start < len(batch); start += maxBatchChunk {
				end := start + maxBatchChunk
				if end > len(batch) {
					end = len(batch)
				}
				resps, err := adapter.RunBatch(ctx, batch[start:end])
				if err != nil {
					resCh <- adapterResult{name: adapter.Name(), kind: adapter.SupportedKind(), err: fmt.Errorf("adapter %s: %w", adapter.Name(), err)}
					return
				}
				for _, r := range resps {
					byID[r.ID] = r
				}
			}
			resCh <- adapterResult{name: adapter.Name(), kind: adapter.SupportedKind(), byID: byID}
		}(ad, reqs)
	}

	wg.Wait()
	close(resCh)

	for ar := range resCh {
		if ar.err != nil {
			return nil, ar.err
		}
		for i, it := range items {
			if it.Kind != ar.kind {
				continue
			}
			id := fmt.Sprintf("p%d", i)
			if r, ok := ar.byID[id]; ok {
				out[i][ar.name] = r
			} else {
				out[i][ar.name] = harness.Response{
					ID:     id,
					Status: harness.StatusError,
					Error:  "missing response from harness",
				}
			}
		}
	}

	return out, nil
}

// evalBatch evaluates a homogeneous batch of raw inputs against matching adapters.
func evalBatch(ctx context.Context, kind string, inputs [][]byte, jwk *cose.KeyJWK, adapters []harness.Adapter) ([]map[string]harness.Response, error) {
	items := make([]evalItem, len(inputs))
	for i, in := range inputs {
		items[i] = evalItem{Kind: kind, Input: in, KeyJWK: jwk}
	}
	return evalItemsParallel(ctx, items, adapters)
}

// MinimizeTask pairs a divergent candidate with its target DivergenceSignature.
type MinimizeTask struct {
	Candidate Candidate
	TargetSig string
}

// MinimizeResult holds the minimized PoC and its live verified adapter verdicts.
type MinimizeResult struct {
	Input             []byte
	WebAuthn          *cose.WebAuthnInput
	WebAuthnAssertion *cose.WebAuthnAssertionInput
	Steps             int
	Results           map[string]harness.Response
}

// Minimize shrinks a single divergent candidate into its smallest preserving PoC.
func Minimize(ctx context.Context, cand Candidate, targetSig string, keys *cose.TestKeys, adapters []harness.Adapter) (MinimizeResult, error) {
	res, err := MinimizeBatch(ctx, []MinimizeTask{{Candidate: cand, TargetSig: targetSig}}, keys, adapters)
	if err != nil {
		return MinimizeResult{}, err
	}
	return res[0], nil
}

// MinimizeBatch runs lockstep grammar-level shrinking followed by byte-level
// delta debugging across all tasks simultaneously so every round spawns each
// subprocess adapter at most once.
func MinimizeBatch(ctx context.Context, tasks []MinimizeTask, keys *cose.TestKeys, adapters []harness.Adapter) ([]MinimizeResult, error) {
	if len(tasks) == 0 {
		return nil, nil
	}

	type taskState struct {
		cand         Candidate
		targetSig    string
		best         []byte
		bestWA       *cose.WebAuthnInput
		bestWAAssert *cose.WebAuthnAssertionInput
		steps        int
		cborSpec     *cborMutSpec
		coseSpec     *coseMutSpec
		webauthnSpec *webauthnMutSpec
		waAssertSpec *webauthnAssertionMutSpec
		grammarOn    bool
		ddminOn      bool
		ddminN       int
	}

	states := make([]*taskState, len(tasks))
	for i, t := range tasks {
		st := &taskState{
			cand:         t.Candidate,
			targetSig:    t.TargetSig,
			best:         append([]byte(nil), t.Candidate.Input...),
			bestWA:       t.Candidate.WebAuthn,
			bestWAAssert: t.Candidate.WebAuthnAssertion,
			grammarOn: t.Candidate.cborSpec != nil ||
				(t.Candidate.coseSpec != nil && keys != nil) ||
				(t.Candidate.webauthnSpec != nil && keys != nil) ||
				(t.Candidate.waAssertSpec != nil && keys != nil),
			ddminOn: t.Candidate.Kind == cose.KindCBOR,
			ddminN:  2,
		}
		if t.Candidate.cborSpec != nil {
			st.cborSpec = t.Candidate.cborSpec.clone()
		}
		if t.Candidate.coseSpec != nil {
			st.coseSpec = t.Candidate.coseSpec.clone()
		}
		if t.Candidate.webauthnSpec != nil {
			st.webauthnSpec = t.Candidate.webauthnSpec.clone()
		}
		if t.Candidate.waAssertSpec != nil {
			st.waAssertSpec = t.Candidate.waAssertSpec.clone()
		}
		states[i] = st
	}

	// Phase 1: Lockstep grammar-level shrinking (up to 8 batched rounds).
	for round := 0; round < 8; round++ {
		type probeRef struct {
			taskIdx      int
			raw          []byte
			waIn         *cose.WebAuthnInput
			waAssertIn   *cose.WebAuthnAssertionInput
			size         int
			cborProp     *cborMutSpec
			coseProp     *coseMutSpec
			waProp       *webauthnMutSpec
			waAssertProp *webauthnAssertionMutSpec
		}
		var refs []probeRef
		var items []evalItem

		for ti, st := range states {
			if !st.grammarOn {
				continue
			}
			added := 0
			if st.cborSpec != nil {
				for _, p := range proposeCBORShrinks(st.cborSpec) {
					b := p.build()
					if len(b) > 0 && len(b) < len(st.best) {
						refs = append(refs, probeRef{taskIdx: ti, raw: b, size: len(b), cborProp: p})
						items = append(items, evalItem{Kind: st.cand.Kind, Input: b})
						added++
					}
				}
			}
			if st.coseSpec != nil && keys != nil {
				for _, p := range proposeCOSEShrinks(st.coseSpec) {
					b, _, err := p.build(keys)
					if err == nil && len(b) > 0 && len(b) < len(st.best) {
						refs = append(refs, probeRef{taskIdx: ti, raw: b, size: len(b), coseProp: p})
						items = append(items, evalItem{Kind: st.cand.Kind, Input: b, KeyJWK: st.cand.KeyJWK})
						added++
					}
				}
			}
			if st.webauthnSpec != nil && keys != nil {
				curSize := len(st.best)
				if st.bestWA != nil {
					curSize += len(st.bestWA.ClientDataJSONB64)
				}
				for _, p := range proposeWebAuthnShrinks(st.webauthnSpec) {
					b, waIn, err := p.build(keys)
					if err != nil || len(b) == 0 {
						continue
					}
					propSize := len(b) + len(waIn.ClientDataJSONB64)
					if propSize < curSize {
						refs = append(refs, probeRef{taskIdx: ti, raw: b, waIn: waIn, size: propSize, waProp: p})
						items = append(items, evalItem{Kind: st.cand.Kind, Input: b, WebAuthnInput: waIn})
						added++
					}
				}
			}
			if st.waAssertSpec != nil && keys != nil {
				curSize := len(st.best)
				if st.bestWAAssert != nil {
					curSize += len(st.bestWAAssert.ClientDataJSONB64) + len(st.bestWAAssert.SignatureB64)
				}
				for _, p := range proposeWebAuthnAssertionShrinks(st.waAssertSpec) {
					b, waA, err := p.build(keys)
					if err != nil || len(b) == 0 {
						continue
					}
					propSize := len(b) + len(waA.ClientDataJSONB64) + len(waA.SignatureB64)
					if propSize < curSize {
						refs = append(refs, probeRef{taskIdx: ti, raw: b, waAssertIn: waA, size: propSize, waAssertProp: p})
						items = append(items, evalItem{Kind: st.cand.Kind, Input: b, WebAuthnAssertionInput: waA})
						added++
					}
				}
			}
			if added == 0 {
				st.grammarOn = false
			}
		}

		if len(items) == 0 {
			break
		}

		batchRes, err := evalItemsParallel(ctx, items, adapters)
		if err != nil {
			return nil, err
		}

		bestPerTask := make(map[int]int)
		for pi, ref := range refs {
			st := states[ref.taskIdx]
			st.steps++
			if DivergenceSignature(st.cand.Kind, batchRes[pi]) == st.targetSig {
				prev, ok := bestPerTask[ref.taskIdx]
				if !ok || ref.size < refs[prev].size {
					bestPerTask[ref.taskIdx] = pi
				}
			}
		}

		for ti, st := range states {
			if !st.grammarOn {
				continue
			}
			pi, improved := bestPerTask[ti]
			if !improved {
				st.grammarOn = false
				continue
			}
			ref := refs[pi]
			st.best = ref.raw
			if ref.waIn != nil {
				st.bestWA = ref.waIn
			}
			if ref.waAssertIn != nil {
				st.bestWAAssert = ref.waAssertIn
			}
			if ref.cborProp != nil {
				st.cborSpec = ref.cborProp
			}
			if ref.coseProp != nil {
				st.coseSpec = ref.coseProp
			}
			if ref.waProp != nil {
				st.webauthnSpec = ref.waProp
			}
			if ref.waAssertProp != nil {
				st.waAssertSpec = ref.waAssertProp
			}
		}
	}

	// Phase 2: Lockstep byte-level delta debugging (ddmin) for CBOR findings.
	for round := 0; round < 6; round++ {
		type ddRef struct {
			taskIdx int
			raw     []byte
		}
		var refs []ddRef
		var items []evalItem

		for ti, st := range states {
			if !st.ddminOn || len(st.best) <= 1 {
				st.ddminOn = false
				continue
			}
			n := st.ddminN
			if n > len(st.best) {
				n = len(st.best)
			}
			chunkSize := (len(st.best) + n - 1) / n
			if chunkSize == 0 {
				st.ddminOn = false
				continue
			}

			seen := make(map[string]bool)
			added := 0
			addProbe := func(b []byte) {
				if len(b) == 0 || len(b) >= len(st.best) {
					return
				}
				k := string(b)
				if !seen[k] {
					seen[k] = true
					refs = append(refs, ddRef{taskIdx: ti, raw: b})
					items = append(items, evalItem{Kind: st.cand.Kind, Input: b, KeyJWK: st.cand.KeyJWK})
					added++
				}
			}

			for i := 0; i < len(st.best); i += chunkSize {
				end := i + chunkSize
				if end > len(st.best) {
					end = len(st.best)
				}
				addProbe(append([]byte(nil), st.best[i:end]...))
				comp := make([]byte, 0, len(st.best)-(end-i))
				comp = append(comp, st.best[:i]...)
				comp = append(comp, st.best[end:]...)
				addProbe(comp)
			}

			if added == 0 {
				st.ddminOn = false
			}
		}

		if len(items) == 0 {
			break
		}

		batchRes, err := evalItemsParallel(ctx, items, adapters)
		if err != nil {
			return nil, err
		}

		bestPerTask := make(map[int]int)
		for pi, ref := range refs {
			st := states[ref.taskIdx]
			st.steps++
			if DivergenceSignature(st.cand.Kind, batchRes[pi]) == st.targetSig {
				prev, ok := bestPerTask[ref.taskIdx]
				if !ok || len(ref.raw) < len(refs[prev].raw) {
					bestPerTask[ref.taskIdx] = pi
				}
			}
		}

		for ti, st := range states {
			if !st.ddminOn {
				continue
			}
			if pi, improved := bestPerTask[ti]; improved {
				st.best = refs[pi].raw
				if st.ddminN > 2 {
					st.ddminN--
				}
			} else if st.ddminN < len(st.best) {
				st.ddminN *= 2
				if st.ddminN > len(st.best) {
					st.ddminN = len(st.best)
				}
			} else {
				st.ddminOn = false
			}
		}
	}

	// Final single batched verification of all minimized PoCs.
	finalItems := make([]evalItem, len(states))
	for i, st := range states {
		finalItems[i] = evalItem{
			Kind:                   st.cand.Kind,
			Input:                  st.best,
			KeyJWK:                 st.cand.KeyJWK,
			WebAuthnInput:          st.bestWA,
			WebAuthnAssertionInput: st.bestWAAssert,
		}
	}
	finalRes, err := evalItemsParallel(ctx, finalItems, adapters)
	if err != nil {
		return nil, err
	}

	out := make([]MinimizeResult, len(states))
	for i, st := range states {
		out[i] = MinimizeResult{
			Input:             st.best,
			WebAuthn:          st.bestWA,
			WebAuthnAssertion: st.bestWAAssert,
			Steps:             st.steps,
			Results:           finalRes[i],
		}
	}
	return out, nil
}

func proposeCBORShrinks(s *cborMutSpec) []*cborMutSpec {
	var out []*cborMutSpec
	if len(s.trailing) > 0 {
		c := s.clone()
		c.trailing = nil
		out = append(out, c)
		if len(s.trailing) > 1 {
			c2 := s.clone()
			c2.trailing = s.trailing[:1]
			out = append(out, c2)
		}
	}
	if s.truncate > 0 {
		c := s.clone()
		c.truncate = 0
		out = append(out, c)
	}
	if len(s.tags) > 0 {
		c := s.clone()
		c.tags = nil
		out = append(out, c)
		if len(s.tags) > 1 {
			c2 := s.clone()
			c2.tags = s.tags[:len(s.tags)-1]
			out = append(out, c2)
		}
		if s.tags[0].width != cbor.WidthShortest {
			c3 := s.clone()
			c3.tags[0].width = cbor.WidthShortest
			out = append(out, c3)
		}
	}
	if s.nestDepth > 0 {
		for _, nd := range []int{0, 1, 16, 33, s.nestDepth / 2} {
			if nd < s.nestDepth {
				c := s.clone()
				c.nestDepth = nd
				out = append(out, c)
			}
		}
	}
	if s.indefMap {
		c := s.clone()
		c.indefMap = false
		out = append(out, c)
	}
	if len(s.entries) > 1 {
		for i := range s.entries {
			c := s.clone()
			c.entries = append(append([]cbor.MapEntry(nil), s.entries[:i]...), s.entries[i+1:]...)
			out = append(out, c)
		}
	}
	return out
}

func proposeCOSEShrinks(s *coseMutSpec) []*coseMutSpec {
	var out []*coseMutSpec
	if len(s.payload) > 0 {
		c := s.clone()
		c.payload = []byte{}
		out = append(out, c)
	}
	if len(s.outerTrailing) > 0 {
		c := s.clone()
		c.outerTrailing = nil
		out = append(out, c)
		if len(s.outerTrailing) > 1 {
			c2 := s.clone()
			c2.outerTrailing = s.outerTrailing[:1]
			out = append(out, c2)
		}
	}
	if len(s.protTrailing) > 0 {
		c := s.clone()
		c.protTrailing = nil
		out = append(out, c)
		if len(s.protTrailing) > 1 {
			c2 := s.clone()
			c2.protTrailing = s.protTrailing[:1]
			out = append(out, c2)
		}
	}
	if s.truncateOuter > 0 {
		c := s.clone()
		c.truncateOuter = 0
		out = append(out, c)
	}
	if s.tagMode != "untagged" {
		c := s.clone()
		c.tagMode = "untagged"
		out = append(out, c)
	}
	if s.tagMode != "tag18" && s.tagMode != "untagged" {
		c := s.clone()
		c.tagMode = "tag18"
		out = append(out, c)
	}
	if s.outerIndef {
		c := s.clone()
		c.outerIndef = false
		out = append(out, c)
	}
	if s.protMode != "normal" {
		c := s.clone()
		c.protMode = "normal"
		out = append(out, c)
	}
	if len(s.unprotEntries) > 0 {
		c := s.clone()
		c.unprotEntries = nil
		out = append(out, c)
		for i := range s.unprotEntries {
			c2 := s.clone()
			c2.unprotEntries = append(append([]cbor.MapEntry(nil), s.unprotEntries[:i]...), s.unprotEntries[i+1:]...)
			out = append(out, c2)
		}
	}
	if len(s.protEntries) > 1 {
		for i := range s.protEntries {
			c := s.clone()
			c.protEntries = append(append([]cbor.MapEntry(nil), s.protEntries[:i]...), s.protEntries[i+1:]...)
			out = append(out, c)
		}
	}
	return out
}
