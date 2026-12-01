package report

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DelaxSS/coselimbo/internal/cose"
	"github.com/DelaxSS/coselimbo/internal/harness"
	"github.com/DelaxSS/coselimbo/internal/oracle"
)

func sampleReport() *oracle.Report {
	return &oracle.Report{
		GeneratedAt: "2026-12-01T16:00:00Z",
		Adapters: []oracle.AdapterMeta{
			{Name: "go-cose", Language: "Go", Library: "veraison/go-cose", SupportedKind: cose.KindCOSESign1},
			{Name: "node-cose-js", Language: "Node.js", Library: "cose-js", SupportedKind: cose.KindCOSESign1},
		},
		Summary: oracle.Summary{
			TotalCases:           2,
			COSESign1Cases:       2,
			TotalDivergences:     1,
			COSESign1Divergent:   1,
			StatusDivergences:    1,
			SpecViolations:       2,
			SilentSpecViolations: 1,
			PerAdapter: map[string]oracle.AdapterSummary{
				"go-cose":      {Name: "go-cose", Total: 2, Accept: 1, Reject: 1, SpecExpected: 2, SpecCompliant: 1, CompliancePct: 50.0},
				"node-cose-js": {Name: "node-cose-js", Total: 2, Accept: 1, Unsupported: 1, SpecExpected: 1, SpecCompliant: 0, CompliancePct: 0.0},
			},
		},
		Cases: []oracle.CaseResult{
			{
				ID:                "cose-crit-unknown-label",
				Kind:              cose.KindCOSESign1,
				Category:          "crit",
				Title:             "Unknown crit </script> test",
				RFCRef:            "RFC 9052 §3.1",
				Expected:          "REJECT",
				Description:       "Both libraries silently accept.",
				InputHex:          "d28443a10126a04040",
				Verdict:           oracle.VerdictAgree,
				SpecViolation:     true,
				SpecViolators:     []string{"go-cose", "node-cose-js"},
				SpecViolationNote: "ALL 2 participating libraries accepted Expected=REJECT",
				Results: map[string]harness.Response{
					"go-cose":      {Status: harness.StatusAccept, ParsedAlg: "-7"},
					"node-cose-js": {Status: harness.StatusAccept, ParsedAlg: "-7"},
				},
			},
			{
				ID:                "cose-alg-only-unprotected",
				Kind:              cose.KindCOSESign1,
				Category:          "header-confusion",
				Title:             "Alg only unprotected",
				RFCRef:            "RFC 9052 §3.1",
				Expected:          "REJECT",
				Description:       "Divergence + violation",
				InputHex:          "d28440a101264040",
				Verdict:           oracle.VerdictDivergence,
				SpecViolation:     true,
				SpecViolators:     []string{"node-cose-js"},
				SpecViolationNote: "Unexpected ACCEPT on Expected=REJECT: [node-cose-js]",
				DivergenceKinds:   []string{"status"},
				DivergenceReasons: []string{"status mismatch: ACCEPT [node-cose-js] vs REJECT [go-cose]"},
				Results: map[string]harness.Response{
					"go-cose":      {Status: harness.StatusReject, Error: "algorithm not found"},
					"node-cose-js": {Status: harness.StatusAccept, ParsedAlg: "-7"},
				},
			},
		},
	}
}

func TestWriteHTMLScorecardSelfContainedAndEscaped(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scorecard.html")
	rep := sampleReport()

	if err := WriteHTMLScorecard(path, rep); err != nil {
		t.Fatalf("WriteHTMLScorecard: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	html := string(raw)

	// Must not contain external CDN script/link tags.
	if strings.Contains(html, "https://cdn") || strings.Contains(html, "http://") {
		t.Fatalf("scorecard HTML must be zero-CDN self-contained")
	}
	// Must safely escape </script> inside embedded JSON (Go json.Marshal uses \u003c/\u003e).
	if strings.Contains(html, "Unknown crit </script>") {
		t.Fatalf("embedded JSON failed to escape </script>")
	}
	if !strings.Contains(html, `Unknown crit \u003c/script\u003e`) {
		t.Fatalf("expected HTML-escaped script tag inside embedded JSON")
	}
	// Must include key UI markers.
	for _, marker := range []string{"CoseLimbo", "Spec Violations", "SPEC_VIOLATION", "cose-crit-unknown-label"} {
		if !strings.Contains(html, marker) {
			t.Fatalf("scorecard HTML missing expected marker %q", marker)
		}
	}
}

func TestWriteMarkdownJSONAndTerminalSummary(t *testing.T) {
	dir := t.TempDir()
	rep := sampleReport()

	mdPath := filepath.Join(dir, "report.md")
	if err := WriteMarkdownReport(mdPath, rep); err != nil {
		t.Fatalf("WriteMarkdownReport: %v", err)
	}
	mdBytes, err := os.ReadFile(mdPath)
	if err != nil {
		t.Fatalf("ReadFile md: %v", err)
	}
	md := string(mdBytes)
	if !strings.Contains(md, "Spec Violations") || !strings.Contains(md, "SPEC_VIOLATION") {
		t.Fatalf("markdown report missing SPEC_VIOLATION section")
	}

	jsonPath := filepath.Join(dir, "matrix.json")
	if err := WriteMatrixJSON(jsonPath, rep); err != nil {
		t.Fatalf("WriteMatrixJSON: %v", err)
	}

	var buf bytes.Buffer
	RenderTerminalSummary(&buf, rep)
	out := buf.String()
	if !strings.Contains(out, "Silent Spec Violations") || !strings.Contains(out, "cose-crit-unknown-label") {
		t.Fatalf("terminal summary missing silent spec violation output:\n%s", out)
	}
}
