package webauthn

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"

	"github.com/yusufaksin/coselimbo/internal/cbor"
	"github.com/yusufaksin/coselimbo/internal/cose"
)

type asn1ECDSASig struct {
	R, S *big.Int
}

const DefaultPrevSignCount uint32 = 10

func buildAssertionAuthData(rpIdHash [32]byte, flags byte, signCount uint32, trailing []byte) []byte {
	out := make([]byte, 0, 32+1+4+len(trailing))
	out = append(out, rpIdHash[:]...)
	out = append(out, flags)
	var sc [4]byte
	binary.BigEndian.PutUint32(sc[:], signCount)
	out = append(out, sc[:]...)
	out = append(out, trailing...)
	return out
}

func buildAssertionClientDataJSON(typ, challengeB64, origin string) []byte {
	return []byte(fmt.Sprintf(
		`{"type":"%s","challenge":"%s","origin":"%s","crossOrigin":false}`,
		typ, challengeB64, origin,
	))
}

func signAssertionES256DER(priv *ecdsa.PrivateKey, authData, cdJSON []byte, highS bool) ([]byte, error) {
	return signPackedES256DER(priv, authData, cdJSON, highS)
}

func signAssertionES256Raw(priv *ecdsa.PrivateKey, authData, cdJSON []byte) ([]byte, error) {
	cdHash := sha256.Sum256(cdJSON)
	signed := make([]byte, len(authData)+len(cdHash))
	copy(signed, authData)
	copy(signed[len(authData):], cdHash[:])
	digest := sha256.Sum256(signed)

	r, s, err := cose.SignP256Deterministic(priv, digest[:], false)
	if err != nil {
		return nil, err
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[0:32])
	s.FillBytes(raw[32:64])
	return raw, nil
}

func signAssertionEd25519(priv ed25519.PrivateKey, authData, cdJSON []byte) []byte {
	cdHash := sha256.Sum256(cdJSON)
	signed := make([]byte, len(authData)+len(cdHash))
	copy(signed, authData)
	copy(signed[len(authData):], cdHash[:])
	return ed25519.Sign(priv, signed)
}

func publicKeyToPEM(pub any) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// GenerateAssertionCorpus builds 25 WebAuthn Level 2/3 Login/Assertion attack
// and conformance test cases targeting auth-bypass, signCount rollback,
// cross-ceremony replay, parser differentials, and signature validation flaws.
func GenerateAssertionCorpus() ([]cose.TestCase, error) {
	keys, err := cose.DefaultTestKeys()
	if err != nil {
		return nil, err
	}
	wrongKey, err := deriveSyntheticAttestationKey("coselimbo-wrong-login-key-v1")
	if err != nil {
		return nil, err
	}

	xBytes := make([]byte, 32)
	yBytes := make([]byte, 32)
	keys.ES256Priv.X.FillBytes(xBytes)
	keys.ES256Priv.Y.FillBytes(yBytes)

	esCOSE := canonicalES256COSEKey(xBytes, yBytes)
	edCOSE := canonicalEd25519COSEKey(keys.EdDSAPub)
	esCOSEB64 := base64.RawURLEncoding.EncodeToString(esCOSE)
	edCOSEB64 := base64.RawURLEncoding.EncodeToString(edCOSE)

	esPEM, err := publicKeyToPEM(&keys.ES256Priv.PublicKey)
	if err != nil {
		return nil, err
	}
	edPEM, err := publicKeyToPEM(keys.EdDSAPub)
	if err != nil {
		return nil, err
	}

	rpIdHash := sha256.Sum256([]byte(DefaultRPID))
	challengeRaw := sha256.Sum256([]byte("coselimbo-webauthn-login-challenge-v1"))
	challengeB64 := base64.RawURLEncoding.EncodeToString(challengeRaw[:])

	credHash := sha256.Sum256([]byte("coselimbo-webauthn-login-cred-v1"))
	credIDB64 := base64.RawURLEncoding.EncodeToString(credHash[:16])

	baseCD := buildAssertionClientDataJSON("webauthn.get", challengeB64, DefaultOrigin)
	baseFlags := FlagUP | FlagUV
	baseAuth := buildAssertionAuthData(rpIdHash, baseFlags, DefaultPrevSignCount+1, nil)

	var cases []cose.TestCase
	addES := func(id, cat, title, rfc, expected, desc string, authData, cd, sig []byte, requireUV bool) {
		cases = append(cases, cose.TestCase{
			ID:          id,
			Kind:        cose.KindWebAuthnAssertion,
			Category:    cat,
			Title:       title,
			RFCRef:      rfc,
			Expected:    expected,
			Description: desc,
			Input:       authData,
			WebAuthnAssertion: &cose.WebAuthnAssertionInput{
				RPID:              DefaultRPID,
				Origin:            DefaultOrigin,
				Challenge:         challengeB64,
				RequireUV:         requireUV,
				PrevSignCount:     DefaultPrevSignCount,
				CredentialID:      credIDB64,
				CredentialAlg:     cose.AlgES256,
				PublicKeyCOSEB64:  esCOSEB64,
				PublicKeyPEM:      esPEM,
				ClientDataJSONB64: base64.RawURLEncoding.EncodeToString(cd),
				AuthDataB64:       base64.RawURLEncoding.EncodeToString(authData),
				SignatureB64:      base64.RawURLEncoding.EncodeToString(sig),
			},
		})
	}

	// 1. Baseline valid ES256 login (signCount = 11 > prev 10)
	sigValidES, err := signAssertionES256DER(keys.ES256Priv, baseAuth, baseCD, false)
	if err != nil {
		return nil, err
	}
	addES("webauthn-login-valid-es256", "login-baseline",
		"Valid WebAuthn login assertion (ES256, signCount=11 > 10)",
		"WebAuthn L2/L3 §7.2", "ACCEPT",
		"Valid ES256 login assertion with incremented signCount (11 > 10), UP=1, UV=1, and low-S DER signature.",
		baseAuth, baseCD, sigValidES, true)

	// 2. Baseline valid Ed25519 login (signCount = 11 > prev 10)
	sigValidEd := signAssertionEd25519(keys.EdDSAPriv, baseAuth, baseCD)
	cases = append(cases, cose.TestCase{
		ID:          "webauthn-login-valid-ed25519",
		Kind:        cose.KindWebAuthnAssertion,
		Category:    "login-baseline",
		Title:       "Valid WebAuthn login assertion (Ed25519, signCount=11 > 10)",
		RFCRef:      "WebAuthn L2/L3 §7.2",
		Expected:    "ACCEPT",
		Description: "Valid Ed25519 login assertion with incremented signCount (11 > 10), UP=1, UV=1.",
		Input:       baseAuth,
		WebAuthnAssertion: &cose.WebAuthnAssertionInput{
			RPID:              DefaultRPID,
			Origin:            DefaultOrigin,
			Challenge:         challengeB64,
			RequireUV:         true,
			PrevSignCount:     DefaultPrevSignCount,
			CredentialID:      credIDB64,
			CredentialAlg:     cose.AlgEdDSA,
			PublicKeyCOSEB64:  edCOSEB64,
			PublicKeyPEM:      edPEM,
			ClientDataJSONB64: base64.RawURLEncoding.EncodeToString(baseCD),
			AuthDataB64:       base64.RawURLEncoding.EncodeToString(baseAuth),
			SignatureB64:      base64.RawURLEncoding.EncodeToString(sigValidEd),
		},
	})

	// 3. signCount rollback (5 < 10)
	authRollback := buildAssertionAuthData(rpIdHash, baseFlags, 5, nil)
	sigRollback, err := signAssertionES256DER(keys.ES256Priv, authRollback, baseCD, false)
	if err != nil {
		return nil, err
	}
	addES("webauthn-login-signcount-rollback", "login-signcount",
		"signCount rollback / cloned authenticator (5 < prev 10)",
		"WebAuthn L2/L3 §7.2 step 21", "SPEC_AMBIGUOUS",
		"Assertion signCount (5) is strictly less than stored prevSignCount (10); WebAuthn §7.2 leaves hard rejection vs RP warning policy-defined.",
		authRollback, baseCD, sigRollback, false)

	// 4. signCount stalled/equal (10 == 10)
	authEqual := buildAssertionAuthData(rpIdHash, baseFlags, DefaultPrevSignCount, nil)
	sigEqual, err := signAssertionES256DER(keys.ES256Priv, authEqual, baseCD, false)
	if err != nil {
		return nil, err
	}
	addES("webauthn-login-signcount-equal", "login-signcount",
		"signCount stalled/equal (10 == prev 10)",
		"WebAuthn L2/L3 §7.2 step 21", "SPEC_AMBIGUOUS",
		"Assertion signCount (10) did not advance past stored prevSignCount (10); WebAuthn §7.2 leaves policy to the RP.",
		authEqual, baseCD, sigEqual, false)

	// 5. signCount reset to 0 when prev = 10
	authZero := buildAssertionAuthData(rpIdHash, baseFlags, 0, nil)
	sigZero, err := signAssertionES256DER(keys.ES256Priv, authZero, baseCD, false)
	if err != nil {
		return nil, err
	}
	addES("webauthn-login-signcount-zero-from-nonzero", "login-signcount",
		"signCount reset to 0 when prevSignCount=10",
		"WebAuthn L2/L3 §7.2 step 21", "SPEC_AMBIGUOUS",
		"Assertion signCount is 0 while stored prevSignCount is 10; WebAuthn §7.2 leaves rejection vs CloneWarning to RP policy.",
		authZero, baseCD, sigZero, false)

	// 6. Cross-ceremony replay (type = "webauthn.create" sent to login!)
	cdCreate := buildAssertionClientDataJSON("webauthn.create", challengeB64, DefaultOrigin)
	sigCreate, err := signAssertionES256DER(keys.ES256Priv, baseAuth, cdCreate, false)
	if err != nil {
		return nil, err
	}
	addES("webauthn-login-cross-ceremony-create", "login-replay",
		"Cross-ceremony replay: clientDataJSON.type='webauthn.create' in login",
		"WebAuthn L2/L3 §7.2 step 11", "REJECT",
		"Registration-typed clientDataJSON ('webauthn.create') cryptographically signed and submitted to assertion endpoint.",
		baseAuth, cdCreate, sigCreate, false)

	// 7. UP = 0
	authUP0 := buildAssertionAuthData(rpIdHash, FlagUV, DefaultPrevSignCount+1, nil)
	sigUP0, err := signAssertionES256DER(keys.ES256Priv, authUP0, baseCD, false)
	if err != nil {
		return nil, err
	}
	addES("webauthn-login-up-zero", "login-flags",
		"Login authData flag violation: UP=0",
		"WebAuthn L2/L3 §7.2 step 16", "REJECT",
		"User Present (UP) flag is cleared in login authenticatorData; MUST reject.",
		authUP0, baseCD, sigUP0, false)

	// 8. UV = 0 while RequireUV = true
	authUV0 := buildAssertionAuthData(rpIdHash, FlagUP, DefaultPrevSignCount+1, nil)
	sigUV0, err := signAssertionES256DER(keys.ES256Priv, authUV0, baseCD, false)
	if err != nil {
		return nil, err
	}
	addES("webauthn-login-uv-zero-required", "login-flags",
		"Login authData flag violation: UV=0 while RP requires UV",
		"WebAuthn L2/L3 §7.2 step 17", "REJECT",
		"User Verified (UV) flag is 0 while Relying Party requires user verification.",
		authUV0, baseCD, sigUV0, true)

	// 9. rpIdHash 1-bit flip
	badRP := rpIdHash
	badRP[0] ^= 0x01
	authBadRP := buildAssertionAuthData(badRP, baseFlags, DefaultPrevSignCount+1, nil)
	sigBadRP, err := signAssertionES256DER(keys.ES256Priv, authBadRP, baseCD, false)
	if err != nil {
		return nil, err
	}
	addES("webauthn-login-rpidhash-bitflip", "login-flags",
		"Login authData rpIdHash 1-bit flip",
		"WebAuthn L2/L3 §7.2 step 15", "REJECT",
		"rpIdHash in assertion authData has 1 bit flipped; MUST reject.",
		authBadRP, baseCD, sigBadRP, false)

	// 10. Origin trailing slash
	cdSlash := buildAssertionClientDataJSON("webauthn.get", challengeB64, "https://example.com/")
	sigSlash, err := signAssertionES256DER(keys.ES256Priv, baseAuth, cdSlash, false)
	if err != nil {
		return nil, err
	}
	addES("webauthn-login-origin-trailing-slash", "login-origin",
		"Login origin with trailing slash https://example.com/",
		"WebAuthn §7.2 step 13, RFC 6454", "SPEC_AMBIGUOUS",
		"Tests strict serialized-origin string matching vs origin-tuple (scheme/host/port) matching on login.",
		baseAuth, cdSlash, sigSlash, false)

	// 11. Origin uppercase scheme
	cdUpperScheme := buildAssertionClientDataJSON("webauthn.get", challengeB64, "HTTPS://example.com")
	sigUpperScheme, err := signAssertionES256DER(keys.ES256Priv, baseAuth, cdUpperScheme, false)
	if err != nil {
		return nil, err
	}
	addES("webauthn-login-origin-uppercase-scheme", "login-origin",
		"Login origin with uppercase scheme HTTPS://example.com",
		"WebAuthn §7.2 step 13, RFC 6454", "SPEC_AMBIGUOUS",
		"Origin uses uppercase scheme HTTPS:// vs configured https://example.com.",
		baseAuth, cdUpperScheme, sigUpperScheme, false)

	// 12. Origin default port :443
	cdPort443 := buildAssertionClientDataJSON("webauthn.get", challengeB64, "https://example.com:443")
	sigPort443, err := signAssertionES256DER(keys.ES256Priv, baseAuth, cdPort443, false)
	if err != nil {
		return nil, err
	}
	addES("webauthn-login-origin-default-port-443", "login-origin",
		"Login origin with explicit default port :443",
		"WebAuthn §7.2 step 13, RFC 6454", "SPEC_AMBIGUOUS",
		"Origin includes explicit default HTTPS port :443.",
		baseAuth, cdPort443, sigPort443, false)

	// 13. clientDataJSON duplicate "challenge"
	cdDupCh := []byte(fmt.Sprintf(
		`{"type":"webauthn.get","challenge":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","challenge":"%s","origin":"%s","crossOrigin":false}`,
		challengeB64, DefaultOrigin,
	))
	sigDupCh, err := signAssertionES256DER(keys.ES256Priv, baseAuth, cdDupCh, false)
	if err != nil {
		return nil, err
	}
	addES("webauthn-login-cd-dup-challenge", "login-clientdata",
		"Duplicate 'challenge' JSON key in login clientDataJSON",
		"WebAuthn §5.8.1, RFC 8259 §4", "SPEC_AMBIGUOUS",
		"clientDataJSON repeats 'challenge' (bogus first, valid second); RFC 8259 §4 SHOULD unique names.",
		baseAuth, cdDupCh, sigDupCh, false)

	// 14. clientDataJSON duplicate "origin"
	cdDupOrig := []byte(fmt.Sprintf(
		`{"type":"webauthn.get","challenge":"%s","origin":"https://evil.example","origin":"%s","crossOrigin":false}`,
		challengeB64, DefaultOrigin,
	))
	sigDupOrig, err := signAssertionES256DER(keys.ES256Priv, baseAuth, cdDupOrig, false)
	if err != nil {
		return nil, err
	}
	addES("webauthn-login-cd-dup-origin", "login-clientdata",
		"Duplicate 'origin' JSON key in login clientDataJSON",
		"WebAuthn §5.8.1, RFC 8259 §4", "SPEC_AMBIGUOUS",
		"clientDataJSON repeats 'origin' (evil origin first, valid RP origin second); RFC 8259 §4 SHOULD unique names.",
		baseAuth, cdDupOrig, sigDupOrig, false)

	// 15. clientDataJSON duplicate "type" ("webauthn.create" then "webauthn.get")
	cdDupType := []byte(fmt.Sprintf(
		`{"type":"webauthn.create","type":"webauthn.get","challenge":"%s","origin":"%s","crossOrigin":false}`,
		challengeB64, DefaultOrigin,
	))
	sigDupType, err := signAssertionES256DER(keys.ES256Priv, baseAuth, cdDupType, false)
	if err != nil {
		return nil, err
	}
	addES("webauthn-login-cd-dup-type", "login-clientdata",
		"Duplicate 'type' JSON key ('webauthn.create' then 'webauthn.get')",
		"WebAuthn §5.8.1, RFC 8259 §4", "SPEC_AMBIGUOUS",
		"clientDataJSON repeats 'type' with 'webauthn.create' first and 'webauthn.get' second; RFC 8259 §4 SHOULD unique names.",
		baseAuth, cdDupType, sigDupType, false)

	// 16. clientDataJSON trailing garbage
	cdTrail := append(append([]byte(nil), baseCD...), []byte(" GARBAGE")...)
	sigTrailCD, err := signAssertionES256DER(keys.ES256Priv, baseAuth, cdTrail, false)
	if err != nil {
		return nil, err
	}
	addES("webauthn-login-cd-trailing-garbage", "login-clientdata",
		"Trailing garbage bytes after login clientDataJSON",
		"WebAuthn L2/L3 §7.2 step 10", "REJECT",
		"Valid login clientDataJSON followed by non-JSON trailing bytes.",
		baseAuth, cdTrail, sigTrailCD, false)

	// 17. authData trailing bytes with ED=0
	authTrail := buildAssertionAuthData(rpIdHash, baseFlags, DefaultPrevSignCount+1, []byte{0xde, 0xad, 0xbe, 0xef})
	sigTrailAuth, err := signAssertionES256DER(keys.ES256Priv, authTrail, baseCD, false)
	if err != nil {
		return nil, err
	}
	addES("webauthn-login-authdata-trailing-ed0", "login-authdata",
		"Trailing garbage bytes in login authData while ED=0",
		"WebAuthn L2/L3 §6.1", "REJECT",
		"ED=0 (no extensions) yet 4 trailing bytes (deadbeef) follow signCount in login authData.",
		authTrail, baseCD, sigTrailAuth, false)

	// 18. authData ED=1 with duplicate CBOR extension map keys
	dupExt := cbor.RawMap(
		cbor.MapEntry{Key: cbor.Text("uvm"), Val: cbor.Bool(true)},
		cbor.MapEntry{Key: cbor.Text("uvm"), Val: cbor.Bool(false)},
	)
	authDupExt := buildAssertionAuthData(rpIdHash, baseFlags|FlagED, DefaultPrevSignCount+1, dupExt)
	sigDupExt, err := signAssertionES256DER(keys.ES256Priv, authDupExt, baseCD, false)
	if err != nil {
		return nil, err
	}
	addES("webauthn-login-authdata-ed1-dup-ext", "login-authdata",
		"Login authData ED=1 with duplicate CBOR extension map keys",
		"WebAuthn L2/L3 §6.1, RFC 8949 §5.6", "REJECT",
		"ED=1 carries CBOR extension map with duplicate key 'uvm' (true then false).",
		authDupExt, baseCD, sigDupExt, false)

	// 19. authData ED=1 with malformed/truncated CBOR extension bytes
	authBadExt := buildAssertionAuthData(rpIdHash, baseFlags|FlagED, DefaultPrevSignCount+1, []byte{0xa3, 0x61, 0x61})
	sigBadExt, err := signAssertionES256DER(keys.ES256Priv, authBadExt, baseCD, false)
	if err != nil {
		return nil, err
	}
	addES("webauthn-login-authdata-ed1-malformed-cbor", "login-authdata",
		"Login authData ED=1 with malformed/truncated CBOR extension",
		"WebAuthn L2/L3 §6.1", "REJECT",
		"ED=1 declares extension data, but the CBOR extension payload is truncated mid-map (a3 61 61).",
		authBadExt, baseCD, sigBadExt, false)

	// 20. ECDSA high-S DER signature
	sigHighS, err := signAssertionES256DER(keys.ES256Priv, baseAuth, baseCD, true)
	if err != nil {
		return nil, err
	}
	addES("webauthn-login-sig-ecdsa-high-s", "login-signature",
		"Login ES256 high-S malleable DER signature (S > N/2)",
		"WebAuthn L2/L3 §7.2, SEC1", "SPEC_AMBIGUOUS",
		"Cryptographically valid DER ES256 login signature with S replaced by N - S.",
		baseAuth, baseCD, sigHighS, false)

	// 21. Raw IEEE P1363 r||s instead of ASN.1 DER
	sigRaw, err := signAssertionES256Raw(keys.ES256Priv, baseAuth, baseCD)
	if err != nil {
		return nil, err
	}
	addES("webauthn-login-sig-raw-p1363", "login-signature",
		"Login ES256 raw 64-byte r||s signature instead of ASN.1 DER",
		"WebAuthn L2/L3 §6.5.1.2", "REJECT",
		"WebAuthn requires ASN.1 DER signatures for ECDSA assertions; submits raw 64-byte r||s.",
		baseAuth, baseCD, sigRaw, false)

	// 22. Zero r=0, s=0 ASN.1 DER signature (Psychic Signatures / CVE-2022-21449 class!)
	sigZeroRS, err := asn1.Marshal(asn1ECDSASig{R: big.NewInt(0), S: big.NewInt(0)})
	if err != nil {
		return nil, err
	}
	addES("webauthn-login-sig-zero-rs", "login-signature",
		"Zero ECDSA signature DER SEQUENCE{0, 0} (CVE-2022-21449 class)",
		"WebAuthn L2/L3 §7.2, FIPS 186-4", "REJECT",
		"All-zero ECDSA (r=0, s=0) ASN.1 DER signature testing psychic-signature auth bypass.",
		baseAuth, baseCD, sigZeroRS, false)

	// 23. Empty signature
	addES("webauthn-login-sig-empty", "login-signature",
		"Empty login assertion signature (0 bytes)",
		"WebAuthn L2/L3 §7.2", "REJECT",
		"Zero-length signature buffer submitted to login assertion verification.",
		baseAuth, baseCD, []byte{}, false)

	// 24. Truncated DER signature (1 byte removed)
	sigTrunc := append([]byte(nil), sigValidES[:len(sigValidES)-1]...)
	addES("webauthn-login-sig-truncated-der", "login-signature",
		"1-byte truncated ES256 DER login signature",
		"WebAuthn L2/L3 §7.2", "REJECT",
		"Valid ES256 DER login signature truncated by 1 byte.",
		baseAuth, baseCD, sigTrunc, false)

	// 25. Signed by wrong P-256 key
	sigWrongKey, err := signAssertionES256DER(wrongKey, baseAuth, baseCD, false)
	if err != nil {
		return nil, err
	}
	addES("webauthn-login-sig-wrong-key", "login-signature",
		"Login assertion signed by wrong P-256 key",
		"WebAuthn L2/L3 §7.2 step 20", "REJECT",
		"Valid ES256 DER signature produced by an unauthorized P-256 key.",
		baseAuth, baseCD, sigWrongKey, false)

	if len(cases) < 20 {
		return nil, fmt.Errorf("expected at least 20 assertion cases, got %d", len(cases))
	}
	return cases, nil
}
