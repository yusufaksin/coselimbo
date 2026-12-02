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

	"github.com/yusufaksin/coselimbo/internal/cose"
	"github.com/yusufaksin/coselimbo/internal/harness"
	"github.com/yusufaksin/coselimbo/internal/oracle"
)

// FuzzFinding represents a unique, delta-minimized divergence or crash/DoS CVE finding.
type FuzzFinding struct {
	ID                     string                       `json:"id"`
	Kind                   string                       `json:"kind"`
	Iter                   int                          `json:"iter"`
	IsCrash                bool                         `json:"is_crash"`
	Severity               string                       `json:"severity"` // "CRASH / POTENTIAL DoS CVE" | "DIVERGENCE"
	CrashAdapters          []string                     `json:"crash_adapters,omitempty"`
	Signature              string                       `json:"signature"`
	Mutations              []string                     `json:"mutations"`
	DivergenceKinds        []string                     `json:"divergence_kinds,omitempty"`
	DivergenceReasons      []string                     `json:"divergence_reasons,omitempty"`
	OriginalLen            int                          `json:"original_len"`
	MinimizedLen           int                          `json:"minimized_len"`
	ReductionPct           float64                      `json:"reduction_pct"`
	MinimizeSteps          int                          `json:"minimize_steps"`
	OriginalHex            string                       `json:"original_hex"`
	MinimizedHex           string                       `json:"minimized_hex"`
	KeyJWK                 *cose.KeyJWK                 `json:"key_jwk,omitempty"`
	WebAuthnInput          *cose.WebAuthnInput          `json:"webauthn_input,omitempty"`
	WebAuthnAssertionInput *cose.WebAuthnAssertionInput `json:"webauthn_assertion_input,omitempty"`
	Results                map[string]harness.Response  `json:"results"`
}

// FuzzReport summarizes a deterministic grammar-guided differential fuzzing campaign.
type FuzzReport struct {
	GeneratedAt              string        `json:"generated_at"`
	Seed                     int64         `json:"seed"`
	Iterations               int           `json:"iterations"`
	TotalDivergentCandidates int           `json:"total_divergent_candidates"`
	UniqueFindings           int           `json:"unique_findings"`
	CrashFindings            int           `json:"crash_findings"`
	DurationMs               int64         `json:"duration_ms"`
	Findings                 []FuzzFinding `json:"findings"`
}

// RunFuzz generates `iters` deterministic candidates across all 4 protocol layers,
// executes them in parallel batches, deduplicates divergences & crashes, and
// delta-minimizes each unique finding.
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

	evalItems := make([]evalItem, len(cands))
	for i, c := range cands {
		evalItems[i] = evalItem{
			Kind:                   c.Kind,
			Input:                  c.Input,
			KeyJWK:                 c.KeyJWK,
			WebAuthnInput:          c.WebAuthn,
			WebAuthnAssertionInput: c.WebAuthnAssertion,
		}
	}
	allRes, err := evalItemsParallel(ctx, evalItems, adapters)
	if err != nil {
		return nil, fmt.Errorf("fuzz batch: %w", err)
	}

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

	minTasks := make([]MinimizeTask, len(hits))
	for idx, h := range hits {
		minTasks[idx] = MinimizeTask{Candidate: h.cand, TargetSig: h.sig}
	}
	minResults, err := MinimizeBatch(ctx, minTasks, keys, adapters)
	if err != nil {
		return nil, fmt.Errorf("minimize findings: %w", err)
	}

	var crashFindings []FuzzFinding
	var divFindings []FuzzFinding

	for idx, h := range hits {
		minRes := minResults[idx]
		_, divKinds, divReasons := oracle.EvaluateResults(minRes.Results)
		isCrash, crashAdapters := HasCrash(minRes.Results)

		severity := "DIVERGENCE"
		if isCrash {
			severity = "CRASH / POTENTIAL DoS CVE"
		}

		origLen := len(h.cand.Input)
		minLen := len(minRes.Input)
		redPct := 0.0
		if origLen > 0 && minLen <= origLen {
			redPct = math.Round(float64(origLen-minLen)*1000.0/float64(origLen)) / 10.0
		}

		f := FuzzFinding{
			Kind:                   h.cand.Kind,
			Iter:                   h.cand.Iter,
			IsCrash:                isCrash,
			Severity:               severity,
			CrashAdapters:          crashAdapters,
			Signature:              h.sig,
			Mutations:              h.cand.Mutations,
			DivergenceKinds:        divKinds,
			DivergenceReasons:      divReasons,
			OriginalLen:            origLen,
			MinimizedLen:           minLen,
			ReductionPct:           redPct,
			MinimizeSteps:          minRes.Steps,
			OriginalHex:            hex.EncodeToString(h.cand.Input),
			MinimizedHex:           hex.EncodeToString(minRes.Input),
			KeyJWK:                 h.cand.KeyJWK,
			WebAuthnInput:          minRes.WebAuthn,
			WebAuthnAssertionInput: minRes.WebAuthnAssertion,
			Results:                minRes.Results,
		}
		if isCrash {
			crashFindings = append(crashFindings, f)
		} else {
			divFindings = append(divFindings, f)
		}
	}

	// Place CRASH / POTENTIAL DoS CVE findings first with sequential IDs.
	findings := make([]FuzzFinding, 0, len(crashFindings)+len(divFindings))
	findings = append(findings, crashFindings...)
	findings = append(findings, divFindings...)
	for i := range findings {
		if findings[i].IsCrash {
			findings[i].ID = fmt.Sprintf("crash-%02d", i+1)
		} else {
			findings[i].ID = fmt.Sprintf("finding-%02d", i+1)
		}
	}

	return &FuzzReport{
		GeneratedAt:              time.Now().UTC().Format(time.RFC3339),
		Seed:                     seed,
		Iterations:               iters,
		TotalDivergentCandidates: totalDivCands,
		UniqueFindings:           len(findings),
		CrashFindings:            len(crashFindings),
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

// RenderFuzzSummary prints a crisp terminal summary prioritizing CRASH/DoS CVEs.
func RenderFuzzSummary(w io.Writer, r *FuzzReport) {
	fmt.Fprintf(w, "=== CoseLimbo Grammar-Guided Differential Fuzzer ===\n")
	fmt.Fprintf(w, "Seed: %d | Iterations: %d | Divergent/Crash candidates: %d | Unique findings: %d (CRASH/DoS: %d) | Time: %dms\n\n",
		r.Seed, r.Iterations, r.TotalDivergentCandidates, r.UniqueFindings, r.CrashFindings, r.DurationMs)

	if r.CrashFindings > 0 {
		fmt.Fprintf(w, "!!! CRASH / POTENTIAL DoS CVE FINDINGS (%d) !!!\n", r.CrashFindings)
		for _, f := range r.Findings {
			if !f.IsCrash {
				continue
			}
			fmt.Fprintf(w, "  [%s] %-20s | %dB -> %dB (-%.1f%%) | muts=%s\n",
				f.ID, f.Kind, f.OriginalLen, f.MinimizedLen, f.ReductionPct, strings.Join(f.Mutations, "+"))
			for _, ad := range f.CrashAdapters {
				fmt.Fprintf(w, "      !! %s: %s\n", ad, f.Results[ad].Error)
			}
		}
		fmt.Fprintln(w)
	}

	for _, f := range r.Findings {
		if f.IsCrash {
			continue
		}
		fmt.Fprintf(w, "  [%s] %-20s | %dB -> %dB (-%.1f%%, %d probes) | muts=%s\n",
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
