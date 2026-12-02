// Package report formats CoseLimbo differential oracle results into
// machine-readable JSON, Markdown reports, interactive HTML scorecards,
// and terminal summaries.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/yusufaksin/coselimbo/internal/cose"
	"github.com/yusufaksin/coselimbo/internal/harness"
	"github.com/yusufaksin/coselimbo/internal/oracle"
)

// WriteMatrixJSON writes the full differential matrix as indented JSON.
func WriteMatrixJSON(path string, r *oracle.Report) error {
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

// WriteMarkdownReport generates a detailed Markdown differential report.
func WriteMarkdownReport(path string, r *oracle.Report) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}

	var b strings.Builder
	b.WriteString("# CoseLimbo Differential Oracle Report\n\n")
	fmt.Fprintf(&b, "- **Generated At (UTC):** `%s`\n", r.GeneratedAt)
	fmt.Fprintf(&b, "- **Total Cases:** %d (`COSE_Sign1`: %d, `CBOR / COSE_Key`: %d, `WebAuthn Attestation`: %d, `WebAuthn Assertion`: %d)\n",
		r.Summary.TotalCases, r.Summary.COSESign1Cases, r.Summary.CBORCases, r.Summary.WebAuthnCases, r.Summary.WebAuthnAssertionCases)
	fmt.Fprintf(&b, "- **Total Divergences:** **%d** (`COSE_Sign1`: %d, `CBOR / COSE_Key`: %d, `WebAuthn Attestation`: %d, `WebAuthn Assertion`: %d)\n",
		r.Summary.TotalDivergences, r.Summary.COSESign1Divergent, r.Summary.CBORDivergent, r.Summary.WebAuthnDivergent, r.Summary.WebAuthnAssertionDivergent)
	fmt.Fprintf(&b, "- **Divergence Breakdown:** Status mismatches: %d | Parsed-field mismatches: %d\n",
		r.Summary.StatusDivergences, r.Summary.FieldDivergences)
	fmt.Fprintf(&b, "- **CRASH / Potential DoS CVE Cases:** **%d**\n", r.Summary.CrashCases)
	fmt.Fprintf(&b, "- **Spec Violations:** **%d** (including **%d** unanimous silent violations hidden under `AGREE`)\n\n",
		r.Summary.SpecViolations, r.Summary.SilentSpecViolations)

	// Adapter inventory table
	b.WriteString("## Adapters\n\n")
	b.WriteString("| Adapter | Language | Library | Kind | Total | ACCEPT | REJECT | UNSUP | ERROR | RFC Compliance |\n")
	b.WriteString("|---|---|---|---|---:|---:|---:|---:|---:|---:|\n")
	for _, ad := range r.Adapters {
		s := r.Summary.PerAdapter[ad.Name]
		fmt.Fprintf(&b, "| `%s` | %s | `%s` | `%s` | %d | %d | %d | %d | %d | **%.1f%%** (%d/%d) |\n",
			ad.Name, ad.Language, ad.Library, ad.SupportedKind,
			s.Total, s.Accept, s.Reject, s.Unsupported, s.Error,
			s.CompliancePct, s.SpecCompliant, s.SpecExpected)
	}
	b.WriteString("\n")

	coseAdapters := adapterNamesForKind(r.Adapters, cose.KindCOSESign1)
	cborAdapters := adapterNamesForKind(r.Adapters, cose.KindCBOR)
	waAdapters := adapterNamesForKind(r.Adapters, cose.KindWebAuthnAttestation)
	waAssertAdapters := adapterNamesForKind(r.Adapters, cose.KindWebAuthnAssertion)

	// Highlighted Crash / Potential DoS CVE section
	if r.Summary.CrashCases > 0 {
		b.WriteString("## CRASH / Potential DoS CVE Findings\n\n")
		b.WriteString("| Case ID | Kind | Crashing Adapters | Error Details |\n")
		b.WriteString("|---|---|---|---|\n")
		for _, c := range r.Cases {
			if !c.CrashDetected {
				continue
			}
			var errs []string
			for _, ad := range c.CrashAdapters {
				errs = append(errs, fmt.Sprintf("%s: %s", ad, c.Results[ad].Error))
			}
			fmt.Fprintf(&b, "| `%s` | `%s` | %s | %s |\n",
				c.ID, c.Kind, escapePipes(strings.Join(c.CrashAdapters, ", ")),
				escapePipes(strings.Join(errs, "; ")))
		}
		b.WriteString("\n")
	}

	// Highlighted Spec Violations (especially silent unanimous ones!)
	b.WriteString("## Spec Violations (Expected=REJECT Accepted)\n\n")
	var viols []oracle.CaseResult
	for _, c := range r.Cases {
		if c.SpecViolation {
			viols = append(viols, c)
		}
	}
	if len(viols) == 0 {
		b.WriteString("_No spec violations detected._\n\n")
	} else {
		b.WriteString("| Case ID | Kind | RFC | Verdict | Violating Adapters | Note |\n")
		b.WriteString("|---|---|---|---|---|---|\n")
		for _, c := range viols {
			fmt.Fprintf(&b, "| `%s` | `%s` | %s | `%s` | %s | %s |\n",
				c.ID, c.Kind, c.RFCRef, c.Verdict,
				escapePipes(strings.Join(c.SpecViolators, ", ")),
				escapePipes(c.SpecViolationNote))
		}
		b.WriteString("\n")
	}

	// Highlighted divergences section
	b.WriteString("## Detected Divergences\n\n")
	writeDivergenceSection(&b, "COSE_Sign1 Divergences", cose.KindCOSESign1, coseAdapters, r.Cases)
	writeDivergenceSection(&b, "CBOR & COSE_Key Divergences", cose.KindCBOR, cborAdapters, r.Cases)
	if len(waAdapters) > 0 {
		writeDivergenceSection(&b, "WebAuthn Attestation Divergences", cose.KindWebAuthnAttestation, waAdapters, r.Cases)
	}
	if len(waAssertAdapters) > 0 {
		writeDivergenceSection(&b, "WebAuthn Login / Assertion Divergences", cose.KindWebAuthnAssertion, waAssertAdapters, r.Cases)
	}

	// Full Matrix section
	b.WriteString("## Full Differential Matrix\n\n")
	writeMatrixTable(&b, "COSE_Sign1 Corpus", cose.KindCOSESign1, coseAdapters, r.Cases)
	writeMatrixTable(&b, "CBOR & COSE_Key Corpus", cose.KindCBOR, cborAdapters, r.Cases)
	if len(waAdapters) > 0 {
		writeMatrixTable(&b, "WebAuthn Attestation Corpus", cose.KindWebAuthnAttestation, waAdapters, r.Cases)
	}
	if len(waAssertAdapters) > 0 {
		writeMatrixTable(&b, "WebAuthn Login / Assertion Corpus", cose.KindWebAuthnAssertion, waAssertAdapters, r.Cases)
	}

	return os.WriteFile(path, []byte(b.String()), 0o644)
}

func writeDivergenceSection(b *strings.Builder, heading, kind string, adapters []string, cases []oracle.CaseResult) {
	var divs []oracle.CaseResult
	for _, c := range cases {
		if c.Kind == kind && c.Verdict == oracle.VerdictDivergence {
			divs = append(divs, c)
		}
	}

	fmt.Fprintf(b, "### %s (%d)\n\n", heading, len(divs))
	if len(divs) == 0 {
		b.WriteString("_No divergences detected._\n\n")
		return
	}

	b.WriteString("| Case ID | RFC | Expected |")
	for _, ad := range adapters {
		fmt.Fprintf(b, " `%s` |", ad)
	}
	b.WriteString(" Divergence Reason |\n")

	b.WriteString("|---|---|---|")
	for range adapters {
		b.WriteString("---|")
	}
	b.WriteString("---|\n")

	for _, c := range divs {
		fmt.Fprintf(b, "| `%s` | %s | `%s` |", c.ID, c.RFCRef, c.Expected)
		for _, ad := range adapters {
			fmt.Fprintf(b, " %s |", formatCell(c.Results[ad]))
		}
		fmt.Fprintf(b, " %s |\n", escapePipes(strings.Join(c.DivergenceReasons, "; ")))
	}
	b.WriteString("\n")
}

func writeMatrixTable(b *strings.Builder, heading, kind string, adapters []string, cases []oracle.CaseResult) {
	fmt.Fprintf(b, "### %s\n\n", heading)
	b.WriteString("| Case ID | Category | RFC | Verdict |")
	for _, ad := range adapters {
		fmt.Fprintf(b, " `%s` |", ad)
	}
	b.WriteString("\n")

	b.WriteString("|---|---|---|---|")
	for range adapters {
		b.WriteString("---|")
	}
	b.WriteString("\n")

	for _, c := range cases {
		if c.Kind != kind {
			continue
		}
		verdictBadge := c.Verdict
		if c.Verdict == oracle.VerdictDivergence {
			verdictBadge = "**DIVERGENCE**"
		}
		if c.SpecViolation {
			verdictBadge += " / **SPEC_VIOLATION**"
		}
		fmt.Fprintf(b, "| `%s` | `%s` | %s | %s |", c.ID, c.Category, c.RFCRef, verdictBadge)
		for _, ad := range adapters {
			fmt.Fprintf(b, " %s |", formatCell(c.Results[ad]))
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")
}

func formatCell(resp harness.Response) string {
	switch resp.Status {
	case harness.StatusAccept:
		var extra []string
		if resp.ParsedAlg != "" {
			extra = append(extra, "alg="+resp.ParsedAlg)
		}
		if resp.ParsedKid != "" {
			extra = append(extra, "kid="+resp.ParsedKid)
		}
		if resp.CredentialID != "" {
			extra = append(extra, "cred="+truncate(resp.CredentialID, 12))
		}
		if len(extra) > 0 {
			return fmt.Sprintf("`ACCEPT` (%s)", escapePipes(strings.Join(extra, ", ")))
		}
		return "`ACCEPT`"
	case harness.StatusReject:
		msg := truncate(resp.Error, 56)
		if msg != "" {
			return fmt.Sprintf("`REJECT` (%s)", escapePipes(msg))
		}
		return "`REJECT`"
	case harness.StatusUnsupported:
		return "`UNSUPPORTED`"
	default:
		return fmt.Sprintf("`%s` (%s)", resp.Status, escapePipes(truncate(resp.Error, 48)))
	}
}

// RenderTerminalSummary writes a clean, concise differential summary to w.
func RenderTerminalSummary(w io.Writer, r *oracle.Report) {
	fmt.Fprintf(w, "=== CoseLimbo Differential Oracle ===\n")
	fmt.Fprintf(w, "Cases: %d total (%d COSE_Sign1, %d CBOR/COSE_Key, %d WebAuthn Attestation, %d WebAuthn Assertion)\n",
		r.Summary.TotalCases, r.Summary.COSESign1Cases, r.Summary.CBORCases, r.Summary.WebAuthnCases, r.Summary.WebAuthnAssertionCases)
	fmt.Fprintf(w, "Divergences: %d total (%d COSE_Sign1, %d CBOR, %d Attestation, %d Assertion | %d status, %d field)\n",
		r.Summary.TotalDivergences, r.Summary.COSESign1Divergent, r.Summary.CBORDivergent, r.Summary.WebAuthnDivergent, r.Summary.WebAuthnAssertionDivergent,
		r.Summary.StatusDivergences, r.Summary.FieldDivergences)
	fmt.Fprintf(w, "CRASH / Potential DoS CVE: %d | Spec Violations: %d (%d silent unanimous under AGREE)\n\n",
		r.Summary.CrashCases, r.Summary.SpecViolations, r.Summary.SilentSpecViolations)

	fmt.Fprintf(w, "Adapters:\n")
	for _, ad := range r.Adapters {
		s := r.Summary.PerAdapter[ad.Name]
		fmt.Fprintf(w, "  - %-26s [%-7s | %-20s] acc=%-2d rej=%-2d uns=%-2d err=%d | RFC=%5.1f%% (%d/%d)\n",
			ad.Name, ad.Language, ad.SupportedKind,
			s.Accept, s.Reject, s.Unsupported, s.Error,
			s.CompliancePct, s.SpecCompliant, s.SpecExpected)
	}

	if r.Summary.CrashCases > 0 {
		fmt.Fprintf(w, "\n!!! CRASH / POTENTIAL DoS CVE FINDINGS !!!\n")
		for _, c := range r.Cases {
			if !c.CrashDetected {
				continue
			}
			fmt.Fprintf(w, "  [CRASH/DoS] %-38s (%s) adapters=%v\n", c.ID, c.Kind, c.CrashAdapters)
			for _, ad := range c.CrashAdapters {
				fmt.Fprintf(w, "      -> %s: %s\n", ad, c.Results[ad].Error)
			}
		}
	}

	fmt.Fprintf(w, "\nDivergences:\n")
	if r.Summary.TotalDivergences == 0 {
		fmt.Fprintf(w, "  (none)\n")
	} else {
		for _, c := range r.Cases {
			if c.Verdict != oracle.VerdictDivergence {
				continue
			}
			tag := "[DIVERGENCE]"
			if c.SpecViolation {
				tag = "[DIVERGENCE+SPEC_VIOL]"
			}
			fmt.Fprintf(w, "  %-22s %-38s (%s | %s)\n", tag, c.ID, c.Kind, c.RFCRef)
			for _, reason := range c.DivergenceReasons {
				fmt.Fprintf(w, "      -> %s\n", reason)
			}
		}
	}

	fmt.Fprintf(w, "\nSilent Spec Violations (AGREE on ACCEPT for Expected=REJECT):\n")
	silentCount := 0
	for _, c := range r.Cases {
		if c.SpecViolation && c.Verdict == oracle.VerdictAgree {
			silentCount++
			fmt.Fprintf(w, "  [SPEC_VIOLATION]       %-38s (%s | %s)\n", c.ID, c.Kind, c.RFCRef)
			fmt.Fprintf(w, "      -> %s\n", c.SpecViolationNote)
		}
	}
	if silentCount == 0 {
		fmt.Fprintf(w, "  (none)\n")
	}
}

func adapterNamesForKind(adapters []oracle.AdapterMeta, kind string) []string {
	var out []string
	for _, ad := range adapters {
		if ad.SupportedKind == kind {
			out = append(out, ad.Name)
		}
	}
	return out
}

func truncate(s string, max int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max <= 3 {
		return string(r[:max])
	}
	return string(r[:max-3]) + "..."
}

func escapePipes(s string) string {
	return strings.ReplaceAll(s, "|", "\\|")
}
