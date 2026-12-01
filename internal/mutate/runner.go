package mutate

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/DelaxSS/coselimbo/internal/cose"
	"github.com/DelaxSS/coselimbo/internal/harness"
	"github.com/DelaxSS/coselimbo/internal/oracle"
)

// FuzzFinding represents a unique, delta-minimized divergence discovered by the fuzzer.
type FuzzFinding struct {
	ID                string                      `json:"id"`
	Kind              string                      `json:"kind"`
	Iter              int                         `json:"iter"`
	Signature         string                      `json:"signature"`
	Mutations         []string                    `json:"mutations"`
	DivergenceKinds   []string                    `json:"divergence_kinds"`
	DivergenceReasons []string                    `json:"divergence_reasons"`
	OriginalLen       int                         `json:"original_len"`
	MinimizedLen      int                         `json:"minimized_len"`
	ReductionPct      float64                     `json:"reduction_pct"`
	MinimizeSteps     int                         `json:"minimize_steps"`
	OriginalHex       string                      `json:"original_hex"`
	MinimizedHex      string                      `json:"minimized_hex"`
	KeyJWK            *cose.KeyJWK                `json:"key_jwk,omitempty"`
	WebAuthnInput     *cose.WebAuthnInput         `json:"webauthn_input,omitempty"`
	Results           map[string]harness.Response `json:"results"`
}

// FuzzReport summarizes a deterministic grammar-guided differential fuzzing campaign.
type FuzzReport struct {
	GeneratedAt              string        `json:"generated_at"`
	Seed                     int64         `json:"seed"`
	Iterations               int           `json:"iterations"`
	TotalDivergentCandidates int           `json:"total_divergent_candidates"`
	UniqueFindings           int           `json:"unique_findings"`
	DurationMs               int64         `json:"duration_ms"`
	Findings                 []FuzzFinding `json:"findings"`
}

// RunFuzz generates `iters` deterministic candidates, executes them in batch
// across all adapters, deduplicates divergences, and delta-minimizes each unique finding.
func RunFuzz(ctx context.Context, seed int64, iters int, adapters []harness.Adapter) (*FuzzReport, error) {
	start := time.Now()
	keys, err := cose.DefaultTestKeys()
	if err != nil {
		return nil, fmt.Errorf("init fuzz keys: %w", err)
	}

	cands, err := GenerateCandidates(seed, iters, keys)
	if err != nil {
		return nil, err
	}

	// Execute all candidates in one parallel batch across all adapters.
	evalItems := make([]evalItem, len(cands))
	for i, c := range cands {
		evalItems[i] = evalItem{Kind: c.Kind, Input: c.Input, KeyJWK: c.KeyJWK, WebAuthnInput: c.WebAuthn}
	}
	allRes, err := evalItemsParallel(ctx, evalItems, adapters)
	if err != nil {
		return nil, fmt.Errorf("fuzz batch: %w", err)
	}

	// Collect unique divergence classes, keeping the shortest original candidate per class.
	type uniqueHit struct {
		cand    Candidate
		sig     string
		results map[string]harness.Response
	}
	seenSigs := make(map[string]int)
	var hits []uniqueHit
	totalDivCands := 0

	for i, c := range cands {
		res := allRes[i]
		sig := DivergenceSignature(c.Kind, res)
		if sig == "" {
			continue
		}
		totalDivCands++

		if idx, exists := seenSigs[sig]; exists {
			if len(c.Input) < len(hits[idx].cand.Input) {
				hits[idx].cand = c
				hits[idx].results = res
			}
			continue
		}
		seenSigs[sig] = len(hits)
		hits = append(hits, uniqueHit{cand: c, sig: sig, results: res})
	}

	// Delta-minimize all unique findings in lockstep batches.
	minTasks := make([]MinimizeTask, len(hits))
	for idx, h := range hits {
		minTasks[idx] = MinimizeTask{Candidate: h.cand, TargetSig: h.sig}
	}
	minResults, err := MinimizeBatch(ctx, minTasks, keys, adapters)
	if err != nil {
		return nil, fmt.Errorf("minimize findings: %w", err)
	}

	findings := make([]FuzzFinding, 0, len(hits))
	for idx, h := range hits {
		minRes := minResults[idx]

		_, divKinds, divReasons := oracle.EvaluateResults(minRes.Results)
		origLen := len(h.cand.Input)
		minLen := len(minRes.Input)
		redPct := 0.0
		if origLen > 0 {
			redPct = math.Round(float64(origLen-minLen)*1000.0/float64(origLen)) / 10.0
		}

		findings = append(findings, FuzzFinding{
			ID:                fmt.Sprintf("finding-%02d", idx+1),
			Kind:              h.cand.Kind,
			Iter:              h.cand.Iter,
			Signature:         h.sig,
			Mutations:         h.cand.Mutations,
			DivergenceKinds:   divKinds,
			DivergenceReasons: divReasons,
			OriginalLen:       origLen,
			MinimizedLen:      minLen,
			ReductionPct:      redPct,
			MinimizeSteps:     minRes.Steps,
			OriginalHex:       hex.EncodeToString(h.cand.Input),
			MinimizedHex:      hex.EncodeToString(minRes.Input),
			KeyJWK:            h.cand.KeyJWK,
			WebAuthnInput:     minRes.WebAuthn,
			Results:           minRes.Results,
		})
	}

	return &FuzzReport{
		GeneratedAt:              time.Now().UTC().Format(time.RFC3339),
		Seed:                     seed,
		Iterations:               iters,
		TotalDivergentCandidates: totalDivCands,
		UniqueFindings:           len(findings),
		DurationMs:               time.Since(start).Milliseconds(),
		Findings:                 findings,
	}, nil
}

// WriteFuzzFindingsJSON writes the minimized fuzz findings to disk as JSON.
func WriteFuzzFindingsJSON(path string, r *FuzzReport) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}

// RenderFuzzSummary prints a crisp terminal summary of fuzz findings and minimal PoCs.
func RenderFuzzSummary(w io.Writer, r *FuzzReport) {
	fmt.Fprintf(w, "=== CoseLimbo Grammar-Guided Differential Fuzzer ===\n")
	fmt.Fprintf(w, "Seed: %d | Iterations: %d | Divergent candidates: %d | Unique findings: %d | Time: %dms\n\n",
		r.Seed, r.Iterations, r.TotalDivergentCandidates, r.UniqueFindings, r.DurationMs)

	for _, f := range r.Findings {
		fmt.Fprintf(w, "  [%s] %-10s | %dB -> %dB (-%.1f%%, %d probes) | muts=%s\n",
			f.ID, f.Kind, f.OriginalLen, f.MinimizedLen, f.ReductionPct, f.MinimizeSteps, strings.Join(f.Mutations, "+"))
		for _, reason := range f.DivergenceReasons {
			fmt.Fprintf(w, "      -> %s\n", reason)
		}
		pocPreview := f.MinimizedHex
		if len(pocPreview) > 72 {
			pocPreview = pocPreview[:72] + "..."
		}
		fmt.Fprintf(w, "      PoC hex: %s\n", pocPreview)
	}
}
