// Package oracle runs test corpora across multiple CBOR/COSE adapters and
// detects status divergences, semantic field divergences, and RFC spec violations.
package oracle

import (
	"context"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/yusufaksin/coselimbo/internal/cose"
	"github.com/yusufaksin/coselimbo/internal/harness"
)

const (
	VerdictAgree      = "AGREE"
	VerdictDivergence = "DIVERGENCE"
)

// AdapterMeta captures metadata about an adapter included in a differential run.
type AdapterMeta struct {
	Name          string `json:"name"`
	Language      string `json:"language"`
	Library       string `json:"library"`
	SupportedKind string `json:"supported_kind"`
}

// CaseResult stores all adapter responses, differential verdict, spec
// violation, and crash/panic findings for a single test case.
type CaseResult struct {
	ID                string                      `json:"id"`
	Kind              string                      `json:"kind"`
	Category          string                      `json:"category"`
	Title             string                      `json:"title"`
	RFCRef            string                      `json:"rfc_ref"`
	Expected          string                      `json:"expected"`
	Description       string                      `json:"description"`
	InputHex          string                      `json:"input_hex"`
	Verdict           string                      `json:"verdict"` // AGREE | DIVERGENCE
	CrashDetected     bool                        `json:"crash_detected"`
	CrashAdapters     []string                    `json:"crash_adapters,omitempty"`
	SpecViolation     bool                        `json:"spec_violation"`
	SpecViolators     []string                    `json:"spec_violators,omitempty"`
	SpecViolationNote string                      `json:"spec_violation_note,omitempty"`
	DivergenceKinds   []string                    `json:"divergence_kinds,omitempty"`
	DivergenceReasons []string                    `json:"divergence_reasons,omitempty"`
	Results           map[string]harness.Response `json:"results"`
}

// AdapterSummary counts outcomes and RFC compliance metrics for one adapter.
type AdapterSummary struct {
	Name          string  `json:"name"`
	Total         int     `json:"total"`
	Accept        int     `json:"accept"`
	Reject        int     `json:"reject"`
	Unsupported   int     `json:"unsupported"`
	Error         int     `json:"error"`
	SpecExpected  int     `json:"spec_expected"`
	SpecCompliant int     `json:"spec_compliant"`
	CompliancePct float64 `json:"compliance_pct"`
}

// Summary aggregates overall differential run statistics.
type Summary struct {
	TotalCases                 int                       `json:"total_cases"`
	COSESign1Cases             int                       `json:"cose_sign1_cases"`
	CBORCases                  int                       `json:"cbor_cases"`
	WebAuthnCases              int                       `json:"webauthn_cases"`
	WebAuthnAssertionCases     int                       `json:"webauthn_assertion_cases"`
	TotalDivergences           int                       `json:"total_divergences"`
	COSESign1Divergent         int                       `json:"cose_sign1_divergences"`
	CBORDivergent              int                       `json:"cbor_divergences"`
	WebAuthnDivergent          int                       `json:"webauthn_divergences"`
	WebAuthnAssertionDivergent int                       `json:"webauthn_assertion_divergences"`
	StatusDivergences          int                       `json:"status_divergences"`
	FieldDivergences           int                       `json:"field_divergences"`
	CrashCases                 int                       `json:"crash_cases"`
	SpecViolations             int                       `json:"spec_violations"`
	SilentSpecViolations       int                       `json:"silent_spec_violations"`
	PerAdapter                 map[string]AdapterSummary `json:"per_adapter"`
}

// Report is the complete output of a differential oracle run.
type Report struct {
	GeneratedAt string        `json:"generated_at"`
	Adapters    []AdapterMeta `json:"adapters"`
	Summary     Summary       `json:"summary"`
	Cases       []CaseResult  `json:"cases"`
}

// Run executes all test cases across matching adapters and classifies
// divergences and spec violations.
func Run(ctx context.Context, cases []cose.TestCase, adapters []harness.Adapter) (*Report, error) {
	metas := make([]AdapterMeta, 0, len(adapters))
	respByAdapter := make(map[string]map[string]harness.Response, len(adapters))

	for _, ad := range adapters {
		metas = append(metas, AdapterMeta{
			Name:          ad.Name(),
			Language:      ad.Language(),
			Library:       ad.Library(),
			SupportedKind: ad.SupportedKind(),
		})

		var reqs []harness.Request
		for _, tc := range cases {
			if tc.Kind != ad.SupportedKind() {
				continue
			}
			reqs = append(reqs, harness.Request{
				ID:                     tc.ID,
				Kind:                   tc.Kind,
				InputHex:               hex.EncodeToString(tc.Input),
				KeyJWK:                 tc.KeyJWK,
				WebAuthnInput:          tc.WebAuthn,
				WebAuthnAssertionInput: tc.WebAuthnAssertion,
			})
		}

		resps, err := ad.RunBatch(ctx, reqs)
		if err != nil {
			return nil, fmt.Errorf("adapter %s batch failed: %w", ad.Name(), err)
		}

		byID := make(map[string]harness.Response, len(resps))
		for _, r := range resps {
			byID[r.ID] = r
		}
		respByAdapter[ad.Name()] = byID
	}

	perAdapter := make(map[string]AdapterSummary, len(adapters))
	for _, ad := range adapters {
		perAdapter[ad.Name()] = AdapterSummary{Name: ad.Name()}
	}

	summary := Summary{
		TotalCases: len(cases),
		PerAdapter: perAdapter,
	}

	caseResults := make([]CaseResult, 0, len(cases))
	for _, tc := range cases {
		switch tc.Kind {
		case cose.KindCOSESign1:
			summary.COSESign1Cases++
		case cose.KindCBOR:
			summary.CBORCases++
		case cose.KindWebAuthnAttestation:
			summary.WebAuthnCases++
		case cose.KindWebAuthnAssertion:
			summary.WebAuthnAssertionCases++
		}

		results := make(map[string]harness.Response)
		for _, ad := range adapters {
			if ad.SupportedKind() != tc.Kind {
				continue
			}
			r, ok := respByAdapter[ad.Name()][tc.ID]
			if !ok {
				r = harness.Response{
					ID:     tc.ID,
					Status: harness.StatusError,
					Error:  "missing response from harness",
				}
			}
			results[ad.Name()] = r

			as := summary.PerAdapter[ad.Name()]
			as.Total++
			switch r.Status {
			case harness.StatusAccept:
				as.Accept++
			case harness.StatusReject:
				as.Reject++
			case harness.StatusUnsupported:
				as.Unsupported++
			default:
				as.Error++
			}
			if (tc.Expected == harness.StatusAccept || tc.Expected == harness.StatusReject) &&
				r.Status != harness.StatusUnsupported {
				as.SpecExpected++
				if r.Status == tc.Expected {
					as.SpecCompliant++
				}
			}
			summary.PerAdapter[ad.Name()] = as
		}

		verdict, divKinds, divReasons := EvaluateResults(results)
		specViol, violators, violNote := EvaluateSpecViolation(tc.Expected, results)

		var crashAdapters []string
		for name, r := range results {
			if r.Status == harness.StatusError {
				crashAdapters = append(crashAdapters, name)
			}
		}
		sort.Strings(crashAdapters)
		crashDetected := len(crashAdapters) > 0
		if crashDetected {
			summary.CrashCases++
		}

		if verdict == VerdictDivergence {
			summary.TotalDivergences++
			switch tc.Kind {
			case cose.KindCOSESign1:
				summary.COSESign1Divergent++
			case cose.KindCBOR:
				summary.CBORDivergent++
			case cose.KindWebAuthnAttestation:
				summary.WebAuthnDivergent++
			case cose.KindWebAuthnAssertion:
				summary.WebAuthnAssertionDivergent++
			}
			hasStatus := false
			hasField := false
			for _, k := range divKinds {
				if k == "status" {
					hasStatus = true
				} else {
					hasField = true
				}
			}
			if hasStatus {
				summary.StatusDivergences++
			}
			if hasField {
				summary.FieldDivergences++
			}
		}

		if specViol {
			summary.SpecViolations++
			if verdict == VerdictAgree {
				summary.SilentSpecViolations++
			}
		}

		caseResults = append(caseResults, CaseResult{
			ID:                tc.ID,
			Kind:              tc.Kind,
			Category:          tc.Category,
			Title:             tc.Title,
			RFCRef:            tc.RFCRef,
			Expected:          tc.Expected,
			Description:       tc.Description,
			InputHex:          hex.EncodeToString(tc.Input),
			Verdict:           verdict,
			CrashDetected:     crashDetected,
			CrashAdapters:     crashAdapters,
			SpecViolation:     specViol,
			SpecViolators:     violators,
			SpecViolationNote: violNote,
			DivergenceKinds:   divKinds,
			DivergenceReasons: divReasons,
			Results:           results,
		})
	}

	for name, as := range summary.PerAdapter {
		if as.SpecExpected > 0 {
			as.CompliancePct = math.Round(float64(as.SpecCompliant)*1000.0/float64(as.SpecExpected)) / 10.0
		}
		summary.PerAdapter[name] = as
	}

	return &Report{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Adapters:    metas,
		Summary:     summary,
		Cases:       caseResults,
	}, nil
}

// EvaluateResults compares responses from multiple adapters for a single test case.
// Adapters returning UNSUPPORTED are excluded so missing feature support (e.g.
// EdDSA in cose-js) does not produce false divergences.
// Any status mismatch or parsed field mismatch among remaining adapters triggers DIVERGENCE.
func EvaluateResults(results map[string]harness.Response) (verdict string, kinds []string, reasons []string) {
	names := make([]string, 0, len(results))
	for n, r := range results {
		if r.Status == harness.StatusUnsupported {
			continue
		}
		names = append(names, n)
	}
	if len(names) < 2 {
		return VerdictAgree, nil, nil
	}
	sort.Strings(names)

	byStatus := make(map[string][]string)
	var acceptedNames []string
	for _, n := range names {
		r := results[n]
		byStatus[r.Status] = append(byStatus[r.Status], n)
		if r.Status == harness.StatusAccept {
			acceptedNames = append(acceptedNames, n)
		}
	}

	if len(byStatus) > 1 {
		kinds = append(kinds, "status")
		reasons = append(reasons, formatGroupMismatch("status", byStatus))
	}

	if len(acceptedNames) >= 2 {
		checkField := func(fieldName string, extract func(harness.Response) string) {
			groups := make(map[string][]string)
			for _, n := range acceptedNames {
				val := extract(results[n])
				groups[val] = append(groups[val], n)
			}
			if len(groups) > 1 {
				kinds = append(kinds, fieldName)
				reasons = append(reasons, formatGroupMismatch(fieldName, groups))
			}
		}

		checkField("parsed_alg", func(r harness.Response) string { return r.ParsedAlg })
		checkField("parsed_kid", func(r harness.Response) string { return r.ParsedKid })
		checkField("credential_id", func(r harness.Response) string { return r.CredentialID })
		checkField("payload_hex", func(r harness.Response) string { return r.PayloadHex })
	}

	if len(kinds) > 0 {
		return VerdictDivergence, kinds, reasons
	}
	return VerdictAgree, nil, nil
}

// EvaluateSpecViolation flags cases where Expected == "REJECT" yet one or more
// adapters returned ACCEPT (including unanimous silent spec violations).
func EvaluateSpecViolation(expected string, results map[string]harness.Response) (bool, []string, string) {
	if expected != harness.StatusReject {
		return false, nil, ""
	}

	var participating int
	var violators []string
	for name, r := range results {
		if r.Status == harness.StatusUnsupported {
			continue
		}
		participating++
		if r.Status == harness.StatusAccept {
			violators = append(violators, name)
		}
	}
	if len(violators) == 0 {
		return false, nil, ""
	}
	sort.Strings(violators)

	var note string
	if len(violators) == participating && participating > 0 {
		note = fmt.Sprintf("ALL %d participating libraries accepted Expected=REJECT: [%s]",
			participating, strings.Join(violators, ", "))
	} else {
		note = fmt.Sprintf("Unexpected ACCEPT on Expected=REJECT: [%s]",
			strings.Join(violators, ", "))
	}
	return true, violators, note
}

func formatGroupMismatch(label string, groups map[string][]string) string {
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		display := k
		if display == "" {
			display = "<empty>"
		}
		parts = append(parts, fmt.Sprintf("%s [%s]", display, strings.Join(groups[k], ", ")))
	}
	return fmt.Sprintf("%s mismatch: %s", label, strings.Join(parts, " vs "))
}
