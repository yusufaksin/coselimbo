package oracle

import (
	"context"
	"testing"

	"github.com/yusufaksin/coselimbo/internal/cose"
	"github.com/yusufaksin/coselimbo/internal/harness"
)

type stubAdapter struct {
	name  string
	kind  string
	resps map[string]harness.Response
}

func (s *stubAdapter) Name() string          { return s.name }
func (s *stubAdapter) Language() string      { return "Test" }
func (s *stubAdapter) Library() string       { return "stub" }
func (s *stubAdapter) SupportedKind() string { return s.kind }
func (s *stubAdapter) RunBatch(_ context.Context, reqs []harness.Request) ([]harness.Response, error) {
	out := make([]harness.Response, 0, len(reqs))
	for _, r := range reqs {
		resp := s.resps[r.ID]
		resp.ID = r.ID
		out = append(out, resp)
	}
	return out, nil
}

func TestEvaluateResults(t *testing.T) {
	t.Run("all accept identical fields -> AGREE", func(t *testing.T) {
		verdict, kinds, _ := EvaluateResults(map[string]harness.Response{
			"a": {Status: harness.StatusAccept, ParsedAlg: "-7", ParsedKid: "6b31", PayloadHex: "dead"},
			"b": {Status: harness.StatusAccept, ParsedAlg: "-7", ParsedKid: "6b31", PayloadHex: "dead"},
		})
		if verdict != VerdictAgree || len(kinds) != 0 {
			t.Fatalf("expected AGREE, got %s (%v)", verdict, kinds)
		}
	})

	t.Run("all reject -> AGREE", func(t *testing.T) {
		verdict, kinds, _ := EvaluateResults(map[string]harness.Response{
			"a": {Status: harness.StatusReject, Error: "bad tag"},
			"b": {Status: harness.StatusReject, Error: "unexpected tag"},
		})
		if verdict != VerdictAgree || len(kinds) != 0 {
			t.Fatalf("expected AGREE, got %s (%v)", verdict, kinds)
		}
	})

	t.Run("UNSUPPORTED is excluded and does not create false DIVERGENCE", func(t *testing.T) {
		verdict, kinds, _ := EvaluateResults(map[string]harness.Response{
			"go-cose":         {Status: harness.StatusAccept, ParsedAlg: "-8", PayloadHex: "aa"},
			"go-ldclabs-cose": {Status: harness.StatusAccept, ParsedAlg: "-8", PayloadHex: "aa"},
			"node-cose-js":    {Status: harness.StatusUnsupported, Error: "EdDSA not supported"},
		})
		if verdict != VerdictAgree || len(kinds) != 0 {
			t.Fatalf("expected AGREE when UNSUPPORTED is ignored, got %s (%v)", verdict, kinds)
		}
	})

	t.Run("single participating adapter plus UNSUPPORTED -> AGREE", func(t *testing.T) {
		verdict, kinds, _ := EvaluateResults(map[string]harness.Response{
			"go-cose":      {Status: harness.StatusAccept, ParsedAlg: "-8"},
			"node-cose-js": {Status: harness.StatusUnsupported},
		})
		if verdict != VerdictAgree || len(kinds) != 0 {
			t.Fatalf("expected AGREE with 1 participating adapter, got %s (%v)", verdict, kinds)
		}
	})

	t.Run("accept vs reject -> status DIVERGENCE", func(t *testing.T) {
		verdict, kinds, reasons := EvaluateResults(map[string]harness.Response{
			"a": {Status: harness.StatusAccept, ParsedAlg: "-7"},
			"b": {Status: harness.StatusReject, Error: "unknown crit"},
		})
		if verdict != VerdictDivergence || len(kinds) != 1 || kinds[0] != "status" || len(reasons) == 0 {
			t.Fatalf("expected status DIVERGENCE, got %s kinds=%v reasons=%v", verdict, kinds, reasons)
		}
	})

	t.Run("both accept different parsed_alg -> field DIVERGENCE", func(t *testing.T) {
		verdict, kinds, reasons := EvaluateResults(map[string]harness.Response{
			"first-wins": {Status: harness.StatusAccept, ParsedAlg: "i1=-7"},
			"last-wins":  {Status: harness.StatusAccept, ParsedAlg: "i1=-8"},
		})
		if verdict != VerdictDivergence || len(kinds) != 1 || kinds[0] != "parsed_alg" || len(reasons) == 0 {
			t.Fatalf("expected parsed_alg DIVERGENCE, got %s kinds=%v reasons=%v", verdict, kinds, reasons)
		}
	})

	t.Run("both accept different parsed_kid and payload -> multi-field DIVERGENCE", func(t *testing.T) {
		verdict, kinds, _ := EvaluateResults(map[string]harness.Response{
			"a": {Status: harness.StatusAccept, ParsedAlg: "-7", ParsedKid: "01", PayloadHex: "aa"},
			"b": {Status: harness.StatusAccept, ParsedAlg: "-7", ParsedKid: "02", PayloadHex: "bb"},
		})
		if verdict != VerdictDivergence || len(kinds) != 2 {
			t.Fatalf("expected 2 field divergences, got %s kinds=%v", verdict, kinds)
		}
	})
}

func TestEvaluateSpecViolation(t *testing.T) {
	t.Run("unanimous silent spec violation on Expected=REJECT", func(t *testing.T) {
		viol, violators, note := EvaluateSpecViolation(harness.StatusReject, map[string]harness.Response{
			"a": {Status: harness.StatusAccept},
			"b": {Status: harness.StatusAccept},
		})
		if !viol || len(violators) != 2 || note == "" {
			t.Fatalf("expected unanimous SPEC_VIOLATION, got viol=%v violators=%v note=%q", viol, violators, note)
		}
	})

	t.Run("partial spec violation on Expected=REJECT", func(t *testing.T) {
		viol, violators, _ := EvaluateSpecViolation(harness.StatusReject, map[string]harness.Response{
			"a": {Status: harness.StatusReject},
			"b": {Status: harness.StatusAccept},
		})
		if !viol || len(violators) != 1 || violators[0] != "b" {
			t.Fatalf("expected violator [b], got viol=%v violators=%v", viol, violators)
		}
	})

	t.Run("no spec violation when all reject", func(t *testing.T) {
		viol, _, _ := EvaluateSpecViolation(harness.StatusReject, map[string]harness.Response{
			"a": {Status: harness.StatusReject},
			"b": {Status: harness.StatusReject},
		})
		if viol {
			t.Fatalf("expected no SPEC_VIOLATION")
		}
	})

	t.Run("no spec violation on SPEC_AMBIGUOUS", func(t *testing.T) {
		viol, _, _ := EvaluateSpecViolation("SPEC_AMBIGUOUS", map[string]harness.Response{
			"a": {Status: harness.StatusAccept},
		})
		if viol {
			t.Fatalf("expected no SPEC_VIOLATION on SPEC_AMBIGUOUS")
		}
	})
}

func TestOracleRunAggregatesSummaryAndCompliance(t *testing.T) {
	cases := []cose.TestCase{
		{ID: "c1", Kind: cose.KindCOSESign1, Expected: "ACCEPT", Input: []byte{0xd2}},
		{ID: "c2", Kind: cose.KindCOSESign1, Expected: "REJECT", Input: []byte{0xd2}},
		{ID: "c3", Kind: cose.KindCOSESign1, Expected: "REJECT", Input: []byte{0xd2}}, // silent unanimous spec violation!
		{ID: "b1", Kind: cose.KindCBOR, Expected: "SPEC_AMBIGUOUS", Input: []byte{0xa0}},
	}

	adapters := []harness.Adapter{
		&stubAdapter{
			name: "cose-a", kind: cose.KindCOSESign1,
			resps: map[string]harness.Response{
				"c1": {Status: harness.StatusAccept, ParsedAlg: "-8", PayloadHex: "aa"},
				"c2": {Status: harness.StatusReject, Error: "crit rejected"},
				"c3": {Status: harness.StatusAccept, ParsedAlg: "-7", PayloadHex: "aa"},
			},
		},
		&stubAdapter{
			name: "cose-b", kind: cose.KindCOSESign1,
			resps: map[string]harness.Response{
				"c1": {Status: harness.StatusUnsupported, Error: "no EdDSA"},
				"c2": {Status: harness.StatusAccept, ParsedAlg: "-7", PayloadHex: "aa"},
				"c3": {Status: harness.StatusAccept, ParsedAlg: "-7", PayloadHex: "aa"},
			},
		},
		&stubAdapter{
			name: "cbor-a", kind: cose.KindCBOR,
			resps: map[string]harness.Response{
				"b1": {Status: harness.StatusAccept, ParsedAlg: "i1=-7,s1=-8"},
			},
		},
		&stubAdapter{
			name: "cbor-b", kind: cose.KindCBOR,
			resps: map[string]harness.Response{
				"b1": {Status: harness.StatusAccept, ParsedAlg: "s1=-8"},
			},
		},
	}

	rep, err := Run(context.Background(), cases, adapters)
	if err != nil {
		t.Fatalf("oracle.Run: %v", err)
	}
	if rep.Summary.TotalCases != 4 {
		t.Fatalf("TotalCases=%d, want 4", rep.Summary.TotalCases)
	}
	// c1 is ACCEPT vs UNSUPPORTED -> NOT a divergence!
	// c2 is REJECT vs ACCEPT -> divergence + spec violation
	// c3 is ACCEPT vs ACCEPT (Expected=REJECT) -> AGREE + silent spec violation
	// b1 is field divergence
	if rep.Summary.TotalDivergences != 2 {
		t.Fatalf("TotalDivergences=%d, want 2", rep.Summary.TotalDivergences)
	}
	if rep.Summary.SpecViolations != 2 {
		t.Fatalf("SpecViolations=%d, want 2", rep.Summary.SpecViolations)
	}
	if rep.Summary.SilentSpecViolations != 1 {
		t.Fatalf("SilentSpecViolations=%d, want 1", rep.Summary.SilentSpecViolations)
	}
	if rep.Summary.PerAdapter["cose-b"].Unsupported != 1 {
		t.Fatalf("cose-b Unsupported=%d, want 1", rep.Summary.PerAdapter["cose-b"].Unsupported)
	}
	if rep.Summary.PerAdapter["cose-a"].SpecCompliant != 2 || rep.Summary.PerAdapter["cose-a"].SpecExpected != 3 {
		t.Fatalf("unexpected cose-a compliance: %+v", rep.Summary.PerAdapter["cose-a"])
	}
}
