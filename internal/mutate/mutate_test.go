package mutate

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/yusufaksin/coselimbo/internal/cbor"
	"github.com/yusufaksin/coselimbo/internal/cose"
	"github.com/yusufaksin/coselimbo/internal/harness"
	"github.com/yusufaksin/coselimbo/internal/webauthn"
)

func TestGenerateCandidatesDeterministicAndBalanced(t *testing.T) {
	keys, err := cose.DefaultTestKeys()
	if err != nil {
		t.Fatalf("DefaultTestKeys: %v", err)
	}

	c1, err := GenerateCandidates(42, 48, keys)
	if err != nil {
		t.Fatalf("GenerateCandidates #1: %v", err)
	}
	c2, err := GenerateCandidates(42, 48, keys)
	if err != nil {
		t.Fatalf("GenerateCandidates #2: %v", err)
	}

	if len(c1) != 48 {
		t.Fatalf("len=%d, want 48", len(c1))
	}

	var coseCnt, cborCnt, waCnt, waAssertCnt int
	for i := range c1 {
		if c1[i].ID != c2[i].ID || c1[i].Kind != c2[i].Kind {
			t.Fatalf("iter %d metadata nondeterministic", i)
		}
		if len(c1[i].Mutations) == 0 || len(c1[i].Input) == 0 {
			t.Fatalf("iter %d missing mutations or bytes", i)
		}
		if !bytes.Equal(c1[i].Input, c2[i].Input) {
			t.Fatalf("iter %d (%s) wire bytes nondeterministic", i, c1[i].Kind)
		}
		switch c1[i].Kind {
		case cose.KindCBOR:
			cborCnt++
		case cose.KindCOSESign1:
			coseCnt++
		case cose.KindWebAuthnAttestation:
			waCnt++
			if c1[i].WebAuthn == nil || c1[i].WebAuthn.AttestationObjectB64 == "" || c1[i].WebAuthn.ClientDataJSONB64 == "" {
				t.Fatalf("iter %d missing WebAuthnInput payload", i)
			}
			if *c1[i].WebAuthn != *c2[i].WebAuthn {
				t.Fatalf("iter %d WebAuthnInput nondeterministic", i)
			}
		case cose.KindWebAuthnAssertion:
			waAssertCnt++
			if c1[i].WebAuthnAssertion == nil || c1[i].WebAuthnAssertion.AuthDataB64 == "" || c1[i].WebAuthnAssertion.ClientDataJSONB64 == "" {
				t.Fatalf("iter %d missing WebAuthnAssertionInput payload", i)
			}
			if *c1[i].WebAuthnAssertion != *c2[i].WebAuthnAssertion {
				t.Fatalf("iter %d WebAuthnAssertionInput nondeterministic", i)
			}
		default:
			t.Fatalf("iter %d unexpected kind %q", i, c1[i].Kind)
		}
	}
	if coseCnt != 12 || cborCnt != 12 || waCnt != 12 || waAssertCnt != 12 {
		t.Fatalf("expected 12/12/12/12 split, got cose=%d cbor=%d att=%d assert=%d", coseCnt, cborCnt, waCnt, waAssertCnt)
	}
}

func TestCrashSignaturePrioritizedEvenOnUnanimousError(t *testing.T) {
	sig := DivergenceSignature(cose.KindWebAuthnAttestation, map[string]harness.Response{
		"go-webauthn":         {Status: harness.StatusError, Error: "PANIC: slice bounds out of range"},
		"node-simplewebauthn": {Status: harness.StatusReject, Error: "invalid tpm"},
	})
	if !strings.HasPrefix(sig, "CRASH|webauthn_attestation|") {
		t.Fatalf("expected CRASH signature prefix, got %q", sig)
	}
}

type ruleStubAdapter struct {
	name   string
	kind   string
	reject func(req harness.Request) bool
}

func (a *ruleStubAdapter) Name() string          { return a.name }
func (a *ruleStubAdapter) Language() string      { return "Test" }
func (a *ruleStubAdapter) Library() string       { return "stub" }
func (a *ruleStubAdapter) SupportedKind() string { return a.kind }
func (a *ruleStubAdapter) RunBatch(_ context.Context, reqs []harness.Request) ([]harness.Response, error) {
	out := make([]harness.Response, 0, len(reqs))
	for _, r := range reqs {
		if a.reject(r) {
			out = append(out, harness.Response{ID: r.ID, Status: harness.StatusReject, Error: "rejected"})
		} else {
			out = append(out, harness.Response{ID: r.ID, Status: harness.StatusAccept})
		}
	}
	return out, nil
}

func TestMinimizeShrinksBloatedCBORInput(t *testing.T) {
	adapters := []harness.Adapter{
		&ruleStubAdapter{
			name: "strict", kind: cose.KindCBOR,
			reject: func(r harness.Request) bool {
				raw, _ := hex.DecodeString(r.InputHex)
				return bytes.Contains(raw, []byte{0xbf})
			},
		},
		&ruleStubAdapter{
			name: "permissive", kind: cose.KindCBOR,
			reject: func(harness.Request) bool { return false },
		},
	}

	spec := &cborMutSpec{
		indefMap: true,
		entries: []cbor.MapEntry{
			{Key: cbor.Int(1), Val: cbor.Int(-7)},
			{Key: cbor.Int(2), Val: cbor.Text("extra-noise-payload-to-remove")},
			{Key: cbor.Int(3), Val: cbor.Text("more-redundant-fields")},
		},
		tags:     []tagWrapSpec{{num: 999, width: cbor.Width4Bytes}},
		trailing: []byte{0xde, 0xad, 0xbe, 0xef},
	}
	orig := spec.build()

	cand := Candidate{
		ID:       "test-min",
		Kind:     cose.KindCBOR,
		Input:    orig,
		cborSpec: spec,
	}

	initRes, err := evalBatch(context.Background(), cose.KindCBOR, [][]byte{orig}, nil, adapters)
	if err != nil {
		t.Fatalf("evalBatch: %v", err)
	}
	sig := DivergenceSignature(cose.KindCBOR, initRes[0])
	if sig == "" {
		t.Fatalf("expected non-empty divergence signature")
	}

	minRes, err := Minimize(context.Background(), cand, sig, nil, adapters)
	if err != nil {
		t.Fatalf("Minimize: %v", err)
	}

	if len(minRes.Input) >= len(orig) {
		t.Fatalf("expected minimized input < %d bytes, got %d bytes", len(orig), len(minRes.Input))
	}
	if gotSig := DivergenceSignature(cose.KindCBOR, minRes.Results); gotSig != sig {
		t.Fatalf("minimized PoC changed signature: got %q, want %q", gotSig, sig)
	}
	if len(minRes.Input) != 1 || minRes.Input[0] != 0xbf {
		t.Fatalf("expected minimal 1-byte PoC [0xbf], got %x (%d bytes)", minRes.Input, len(minRes.Input))
	}
}

func TestMinimizeShrinksBloatedWebAuthnInput(t *testing.T) {
	keys, err := cose.DefaultTestKeys()
	if err != nil {
		t.Fatalf("DefaultTestKeys: %v", err)
	}

	// Strict adapter rejects origin trailing slash; permissive accepts everything.
	adapters := []harness.Adapter{
		&ruleStubAdapter{
			name: "strict-wa", kind: cose.KindWebAuthnAttestation,
			reject: func(r harness.Request) bool {
				if r.WebAuthnInput == nil {
					return true
				}
				cd, _ := base64.RawURLEncoding.DecodeString(r.WebAuthnInput.ClientDataJSONB64)
				return strings.Contains(string(cd), "https://example.com/")
			},
		},
		&ruleStubAdapter{
			name: "permissive-wa", kind: cose.KindWebAuthnAttestation,
			reject: func(harness.Request) bool { return false },
		},
	}

	spec := &webauthnMutSpec{
		fmtName:      "none",
		flags:        webauthn.FlagUP | webauthn.FlagUV | webauthn.FlagAT,
		origin:       "https://example.com/",
		attTagNum:    999,
		attTrailing:  []byte{0xaa, 0xbb},
		authTrailing: []byte{0xde, 0xad},
		extraCDField: true,
		cdTrailing:   []byte("   "),
	}
	origRaw, origWA, err := spec.build(keys)
	if err != nil {
		t.Fatalf("spec.build: %v", err)
	}

	cand := Candidate{
		ID:           "test-wa-min",
		Kind:         cose.KindWebAuthnAttestation,
		Input:        origRaw,
		WebAuthn:     origWA,
		webauthnSpec: spec,
	}

	initRes, err := evalItemsParallel(context.Background(), []evalItem{
		{Kind: cose.KindWebAuthnAttestation, Input: origRaw, WebAuthnInput: origWA},
	}, adapters)
	if err != nil {
		t.Fatalf("evalItemsParallel: %v", err)
	}
	sig := DivergenceSignature(cose.KindWebAuthnAttestation, initRes[0])
	if sig == "" {
		t.Fatalf("expected non-empty webauthn divergence signature")
	}

	minRes, err := Minimize(context.Background(), cand, sig, keys, adapters)
	if err != nil {
		t.Fatalf("Minimize webauthn: %v", err)
	}

	origTotal := len(origRaw) + len(origWA.ClientDataJSONB64)
	minTotal := len(minRes.Input) + len(minRes.WebAuthn.ClientDataJSONB64)
	if minTotal >= origTotal {
		t.Fatalf("expected webauthn minimization (%d -> %d)", origTotal, minTotal)
	}
	if gotSig := DivergenceSignature(cose.KindWebAuthnAttestation, minRes.Results); gotSig != sig {
		t.Fatalf("minimized webauthn PoC changed signature: got %q, want %q", gotSig, sig)
	}
}
