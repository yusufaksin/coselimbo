package webauthn

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"testing"

	"github.com/yusufaksin/coselimbo/internal/cose"
)

func TestGenerateCorpusCompletenessAndStructure(t *testing.T) {
	cases, err := GenerateCorpus()
	if err != nil {
		t.Fatalf("GenerateCorpus: %v", err)
	}
	if len(cases) < 20 {
		t.Fatalf("expected at least 20 webauthn test cases, got %d", len(cases))
	}

	seen := make(map[string]bool, len(cases))
	for _, tc := range cases {
		if tc.ID == "" {
			t.Fatalf("empty test case ID")
		}
		if seen[tc.ID] {
			t.Fatalf("duplicate test case ID %q", tc.ID)
		}
		seen[tc.ID] = true

		if tc.Kind != cose.KindWebAuthnAttestation {
			t.Fatalf("case %q has kind %q, want %q", tc.ID, tc.Kind, cose.KindWebAuthnAttestation)
		}
		if tc.RFCRef == "" {
			t.Fatalf("case %q missing RFC/WebAuthn ref", tc.ID)
		}
		if len(tc.Input) == 0 {
			t.Fatalf("case %q missing raw attestationObject input", tc.ID)
		}
		if tc.WebAuthn == nil {
			t.Fatalf("case %q missing WebAuthnInput", tc.ID)
		}
		if tc.WebAuthn.RPID != DefaultRPID || tc.WebAuthn.Origin != DefaultOrigin {
			t.Fatalf("case %q unexpected RPID/Origin: %+v", tc.ID, tc.WebAuthn)
		}
		if _, err := base64.RawURLEncoding.DecodeString(tc.WebAuthn.ClientDataJSONB64); err != nil {
			t.Fatalf("case %q invalid clientDataJSON b64: %v", tc.ID, err)
		}
		attRaw, err := base64.RawURLEncoding.DecodeString(tc.WebAuthn.AttestationObjectB64)
		if err != nil {
			t.Fatalf("case %q invalid attestationObject b64: %v", tc.ID, err)
		}
		if len(attRaw) != len(tc.Input) {
			t.Fatalf("case %q Input len (%d) != decoded attestationObject len (%d)", tc.ID, len(tc.Input), len(attRaw))
		}
	}
}

func TestPackedLowSAndHighSDERSignaturesValid(t *testing.T) {
	keys, err := cose.DefaultTestKeys()
	if err != nil {
		t.Fatalf("DefaultTestKeys: %v", err)
	}

	authData := []byte("sample-authdata-bytes")
	cd := []byte(`{"type":"webauthn.create","challenge":"abc","origin":"https://example.com"}`)
	cdHash := sha256.Sum256(cd)
	signed := append(append([]byte(nil), authData...), cdHash[:]...)
	digest := sha256.Sum256(signed)

	n := keys.ES256Priv.Curve.Params().N
	halfN := new(big.Int).Rsh(n, 1)

	for _, wantHigh := range []bool{false, true} {
		derSig, err := signPackedES256DER(keys.ES256Priv, authData, cd, wantHigh)
		if err != nil {
			t.Fatalf("signPackedES256DER(highS=%v): %v", wantHigh, err)
		}
		if !ecdsa.VerifyASN1(&keys.ES256Priv.PublicKey, digest[:], derSig) {
			t.Fatalf("DER signature (highS=%v) failed ECDSA verification", wantHigh)
		}
		var parsed asn1ECDSASig
		if _, err := asn1.Unmarshal(derSig, &parsed); err != nil {
			t.Fatalf("asn1.Unmarshal: %v", err)
		}
		isHigh := parsed.S.Cmp(halfN) > 0
		if isHigh != wantHigh {
			t.Fatalf("highS=%v, got S>N/2=%v", wantHigh, isHigh)
		}
	}
}

func TestOffCurvePointIsActuallyOffCurve(t *testing.T) {
	keys, err := cose.DefaultTestKeys()
	if err != nil {
		t.Fatalf("DefaultTestKeys: %v", err)
	}
	yBytes := make([]byte, 32)
	keys.ES256Priv.Y.FillBytes(yBytes)
	yBytes[31] ^= 0x01
	badY := new(big.Int).SetBytes(yBytes)

	if keys.ES256Priv.Curve.IsOnCurve(keys.ES256Priv.X, badY) {
		t.Fatalf("expected perturbed (x, y^1) to be off-curve")
	}
}

func TestGenerateAssertionCorpusCompleteness(t *testing.T) {
	cases, err := GenerateAssertionCorpus()
	if err != nil {
		t.Fatalf("GenerateAssertionCorpus: %v", err)
	}
	if len(cases) < 20 {
		t.Fatalf("expected at least 20 assertion cases, got %d", len(cases))
	}
	seen := make(map[string]bool, len(cases))
	for _, tc := range cases {
		if seen[tc.ID] {
			t.Fatalf("duplicate assertion case ID %q", tc.ID)
		}
		seen[tc.ID] = true
		if tc.Kind != cose.KindWebAuthnAssertion {
			t.Fatalf("case %q kind=%q, want %q", tc.ID, tc.Kind, cose.KindWebAuthnAssertion)
		}
		if tc.WebAuthnAssertion == nil {
			t.Fatalf("case %q missing WebAuthnAssertionInput", tc.ID)
		}
		if tc.WebAuthnAssertion.PrevSignCount != DefaultPrevSignCount {
			t.Fatalf("case %q PrevSignCount=%d, want %d", tc.ID, tc.WebAuthnAssertion.PrevSignCount, DefaultPrevSignCount)
		}
		if tc.WebAuthnAssertion.PublicKeyPEM == "" || tc.WebAuthnAssertion.PublicKeyCOSEB64 == "" {
			t.Fatalf("case %q missing public key material", tc.ID)
		}
	}
}
