package cose

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"math/big"
	"testing"

	"github.com/yusufaksin/coselimbo/internal/cbor"
)

func TestDefaultTestKeysDeterministicAndValid(t *testing.T) {
	k1, err := DefaultTestKeys()
	if err != nil {
		t.Fatalf("DefaultTestKeys #1: %v", err)
	}
	k2, err := DefaultTestKeys()
	if err != nil {
		t.Fatalf("DefaultTestKeys #2: %v", err)
	}
	if k1.ES256JWK != k2.ES256JWK {
		t.Fatalf("ES256 JWK is not deterministic")
	}
	if k1.EdDSAJWK != k2.EdDSAJWK {
		t.Fatalf("EdDSA JWK is not deterministic")
	}

	// Verify low-S and high-S signing produce mathematically valid ECDSA signatures.
	prot := cbor.CanonicalMap(cbor.MapEntry{Key: cbor.Int(HeaderAlg), Val: cbor.Int(AlgES256)})
	payload := []byte("test-payload")
	tbs := SigStructure(prot, nil, payload)
	digest := sha256.Sum256(tbs)

	n := k1.ES256Priv.Curve.Params().N
	halfN := new(big.Int).Rsh(n, 1)

	lowSig, err := SignES256Raw(k1.ES256Priv, prot, nil, payload, false)
	if err != nil {
		t.Fatalf("SignES256Raw low-S: %v", err)
	}
	rLow := new(big.Int).SetBytes(lowSig[:32])
	sLow := new(big.Int).SetBytes(lowSig[32:])
	if sLow.Cmp(halfN) > 0 {
		t.Fatalf("expected low-S (S <= N/2), got high-S")
	}
	if !ecdsa.Verify(&k1.ES256Priv.PublicKey, digest[:], rLow, sLow) {
		t.Fatalf("low-S signature failed ECDSA verification")
	}

	highSig, err := SignES256Raw(k1.ES256Priv, prot, nil, payload, true)
	if err != nil {
		t.Fatalf("SignES256Raw high-S: %v", err)
	}
	rHigh := new(big.Int).SetBytes(highSig[:32])
	sHigh := new(big.Int).SetBytes(highSig[32:])
	if sHigh.Cmp(halfN) <= 0 {
		t.Fatalf("expected high-S (S > N/2), got low-S")
	}
	if !ecdsa.Verify(&k1.ES256Priv.PublicKey, digest[:], rHigh, sHigh) {
		t.Fatalf("high-S signature failed ECDSA verification")
	}

	// Verify EdDSA signature.
	edSig := SignEdDSA(k1.EdDSAPriv, prot, nil, payload)
	if !ed25519.Verify(k1.EdDSAPub, tbs, edSig) {
		t.Fatalf("EdDSA signature failed verification")
	}
}

func TestGenerateCorpusCompleteness(t *testing.T) {
	cases, err := GenerateCorpus()
	if err != nil {
		t.Fatalf("GenerateCorpus: %v", err)
	}
	if len(cases) < 30 {
		t.Fatalf("expected at least 30 test cases, got %d", len(cases))
	}

	seen := make(map[string]bool, len(cases))
	var coseCount, cborCount int
	for _, tc := range cases {
		if tc.ID == "" {
			t.Fatalf("empty test case ID")
		}
		if seen[tc.ID] {
			t.Fatalf("duplicate test case ID %q", tc.ID)
		}
		seen[tc.ID] = true

		if tc.RFCRef == "" {
			t.Fatalf("case %q missing RFC reference", tc.ID)
		}
		if len(tc.Input) == 0 {
			t.Fatalf("case %q has empty wire input", tc.ID)
		}
		switch tc.Kind {
		case KindCOSESign1:
			coseCount++
			if tc.KeyJWK == nil {
				t.Fatalf("COSE_Sign1 case %q missing KeyJWK", tc.ID)
			}
		case KindCBOR:
			cborCount++
		default:
			t.Fatalf("case %q has unexpected kind %q", tc.ID, tc.Kind)
		}
	}

	if coseCount < 20 {
		t.Fatalf("expected at least 20 COSE_Sign1 cases, got %d", coseCount)
	}
	if cborCount < 10 {
		t.Fatalf("expected at least 10 CBOR/COSE_Key cases, got %d", cborCount)
	}
}
