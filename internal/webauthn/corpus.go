// Package webauthn generates deterministic WebAuthn Level 2/3 registration
// ceremony fixtures and pathological Passkey attestation test vectors targeting
// real-world CBOR, COSE_Key, authData, clientDataJSON, and origin parser flaws.
package webauthn

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"

	"github.com/yusufaksin/coselimbo/internal/cbor"
	"github.com/yusufaksin/coselimbo/internal/cose"
)

const (
	DefaultRPID   = "example.com"
	DefaultOrigin = "https://example.com"

	FlagUP byte = 0x01 // User Present
	FlagUV byte = 0x04 // User Verified
	FlagAT byte = 0x40 // Attested Credential Data included
	FlagED byte = 0x80 // Extension Data included
)

// signPackedES256DER computes a deterministic WebAuthn §8.2 packed attestation
// signature (ASN.1 DER over SHA-256(authData || clientDataHash)).
func signPackedES256DER(priv *ecdsa.PrivateKey, authData, clientDataJSON []byte, highS bool) ([]byte, error) {
	cdHash := sha256.Sum256(clientDataJSON)
	signed := make([]byte, len(authData)+len(cdHash))
	copy(signed, authData)
	copy(signed[len(authData):], cdHash[:])
	digest := sha256.Sum256(signed)
	return cose.SignP256DERDeterministic(priv, digest[:], highS)
}

func buildAuthData(rpIdHash [32]byte, flags byte, signCount uint32, aaguid [16]byte, credID []byte, coseKeyBytes []byte, trailing []byte) []byte {
	out := make([]byte, 0, 32+1+4+16+2+len(credID)+len(coseKeyBytes)+len(trailing))
	out = append(out, rpIdHash[:]...)
	out = append(out, flags)
	var sc [4]byte
	binary.BigEndian.PutUint32(sc[:], signCount)
	out = append(out, sc[:]...)
	out = append(out, aaguid[:]...)
	var idLen [2]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(credID)))
	out = append(out, idLen[:]...)
	out = append(out, credID...)
	out = append(out, coseKeyBytes...)
	out = append(out, trailing...)
	return out
}

func buildClientDataJSON(challengeB64, origin string) []byte {
	return []byte(fmt.Sprintf(
		`{"type":"webauthn.create","challenge":"%s","origin":"%s","crossOrigin":false}`,
		challengeB64, origin,
	))
}

func canonicalES256COSEKey(xBytes, yBytes []byte) cbor.Raw {
	return cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Int(1), Val: cbor.Int(2)},          // kty: EC2
		cbor.MapEntry{Key: cbor.Int(3), Val: cbor.Int(-7)},         // alg: ES256
		cbor.MapEntry{Key: cbor.Int(-1), Val: cbor.Int(1)},         // crv: P-256
		cbor.MapEntry{Key: cbor.Int(-2), Val: cbor.Bytes(xBytes)},  // x
		cbor.MapEntry{Key: cbor.Int(-3), Val: cbor.Bytes(yBytes)},  // y
	)
}

func canonicalEd25519COSEKey(pubBytes []byte) cbor.Raw {
	return cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Int(1), Val: cbor.Int(1)},          // kty: OKP
		cbor.MapEntry{Key: cbor.Int(3), Val: cbor.Int(-8)},         // alg: EdDSA
		cbor.MapEntry{Key: cbor.Int(-1), Val: cbor.Int(6)},         // crv: Ed25519
		cbor.MapEntry{Key: cbor.Int(-2), Val: cbor.Bytes(pubBytes)},
	)
}

func buildAttestationObject(fmtName string, attStmt cbor.Raw, authData []byte) cbor.Raw {
	return cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Text("fmt"), Val: cbor.Text(fmtName)},
		cbor.MapEntry{Key: cbor.Text("attStmt"), Val: attStmt},
		cbor.MapEntry{Key: cbor.Text("authData"), Val: cbor.Bytes(authData)},
	)
}

// GenerateCorpus builds the 42-case WebAuthn Level 2/3 pathological attestation corpus.
func GenerateCorpus() ([]cose.TestCase, error) {
	keys, err := cose.DefaultTestKeys()
	if err != nil {
		return nil, err
	}

	xBytes := make([]byte, 32)
	yBytes := make([]byte, 32)
	keys.ES256Priv.X.FillBytes(xBytes)
	keys.ES256Priv.Y.FillBytes(yBytes)

	rpIdHash := sha256.Sum256([]byte(DefaultRPID))
	challengeRaw := sha256.Sum256([]byte("coselimbo-webauthn-challenge-v1"))
	challengeB64 := base64.RawURLEncoding.EncodeToString(challengeRaw[:])

	credHash := sha256.Sum256([]byte("coselimbo-webauthn-cred-id-v1"))
	credID := credHash[:16]
	credIDB64 := base64.RawURLEncoding.EncodeToString(credID)

	var zeroAAGUID [16]byte
	emptyMap := cbor.RawMap()

	esKey := canonicalES256COSEKey(xBytes, yBytes)
	edKey := canonicalEd25519COSEKey(keys.EdDSAPub)

	baseCD := buildClientDataJSON(challengeB64, DefaultOrigin)
	baseFlags := FlagUP | FlagUV | FlagAT
	baseAuthES := buildAuthData(rpIdHash, baseFlags, 0, zeroAAGUID, credID, esKey, nil)
	baseAuthEd := buildAuthData(rpIdHash, baseFlags, 0, zeroAAGUID, credID, edKey, nil)

	mkInput := func(cd, attObj []byte, requireUV bool) *cose.WebAuthnInput {
		return &cose.WebAuthnInput{
			RPID:                 DefaultRPID,
			Origin:               DefaultOrigin,
			Challenge:            challengeB64,
			RequireUV:            requireUV,
			CredentialID:         credIDB64,
			ClientDataJSONB64:    base64.RawURLEncoding.EncodeToString(cd),
			AttestationObjectB64: base64.RawURLEncoding.EncodeToString(attObj),
		}
	}

	var cases []cose.TestCase
	add := func(id, cat, title, rfc, expected, desc string, cd, attObj []byte, requireUV bool) {
		cases = append(cases, cose.TestCase{
			ID:          id,
			Kind:        cose.KindWebAuthnAttestation,
			Category:    cat,
			Title:       title,
			RFCRef:      rfc,
			Expected:    expected,
			Description: desc,
			Input:       attObj,
			WebAuthn:    mkInput(cd, attObj, requireUV),
		})
	}

	// =========================================================================
	// Group A: Valid Registration Ceremony Baselines (1-3)
	// =========================================================================

	// 1. Valid fmt="none" ES256
	attNoneES := buildAttestationObject("none", emptyMap, baseAuthES)
	add("webauthn-valid-none-es256", "webauthn-baseline",
		"Valid WebAuthn registration (fmt=none, ES256)",
		"WebAuthn L2/L3 §7.1, §8.7", "ACCEPT",
		"Canonical registration ceremony with fmt='none', ES256 P-256 COSE_Key, UP=1, UV=1.",
		baseCD, attNoneES, true)

	// 2. Valid fmt="none" Ed25519
	attNoneEd := buildAttestationObject("none", emptyMap, baseAuthEd)
	add("webauthn-valid-none-ed25519", "webauthn-baseline",
		"Valid WebAuthn registration (fmt=none, Ed25519)",
		"WebAuthn L2/L3 §7.1, §8.7", "ACCEPT",
		"Canonical registration ceremony with fmt='none', Ed25519 OKP COSE_Key, UP=1, UV=1.",
		baseCD, attNoneEd, true)

	// 3. Valid fmt="packed" self-attestation (ES256, low-S DER)
	packedSigLowS, err := signPackedES256DER(keys.ES256Priv, baseAuthES, baseCD, false)
	if err != nil {
		return nil, err
	}
	packedStmtValid := cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Text("alg"), Val: cbor.Int(cose.AlgES256)},
		cbor.MapEntry{Key: cbor.Text("sig"), Val: cbor.Bytes(packedSigLowS)},
	)
	attPackedValid := buildAttestationObject("packed", packedStmtValid, baseAuthES)
	add("webauthn-valid-packed-self-es256", "webauthn-baseline",
		"Valid WebAuthn packed self-attestation (ES256)",
		"WebAuthn L2/L3 §8.2", "ACCEPT",
		"Valid fmt='packed' self-attestation (no x5c) signed by credential private key using low-S ASN.1 DER.",
		baseCD, attPackedValid, true)

	// =========================================================================
	// Group B: attestationObject CBOR Duplicate Keys & Non-Canonical Wire (4-9)
	// =========================================================================

	// 4. Duplicate "fmt" key in attestationObject ("none" then "packed")
	attDupFmt := cbor.RawMap(
		cbor.MapEntry{Key: cbor.Text("fmt"), Val: cbor.Text("none")},
		cbor.MapEntry{Key: cbor.Text("fmt"), Val: cbor.Text("packed")},
		cbor.MapEntry{Key: cbor.Text("attStmt"), Val: emptyMap},
		cbor.MapEntry{Key: cbor.Text("authData"), Val: cbor.Bytes(baseAuthES)},
	)
	add("webauthn-att-dup-fmt-none-packed", "webauthn-cbor",
		"Duplicate 'fmt' key in attestationObject ('none' then 'packed')",
		"WebAuthn §6.5, RFC 8949 §5.6", "REJECT",
		"attestationObject CBOR map repeats 'fmt' with 'none' first and 'packed' second.",
		baseCD, attDupFmt, false)

	// 5. Duplicate "authData" key (valid first, bad rpIdHash second)
	badRP := rpIdHash
	badRP[0] ^= 0x01
	badAuth := buildAuthData(badRP, baseFlags, 0, zeroAAGUID, credID, esKey, nil)
	attDupAuth := cbor.RawMap(
		cbor.MapEntry{Key: cbor.Text("fmt"), Val: cbor.Text("none")},
		cbor.MapEntry{Key: cbor.Text("attStmt"), Val: emptyMap},
		cbor.MapEntry{Key: cbor.Text("authData"), Val: cbor.Bytes(baseAuthES)},
		cbor.MapEntry{Key: cbor.Text("authData"), Val: cbor.Bytes(badAuth)},
	)
	add("webauthn-att-dup-authdata", "webauthn-cbor",
		"Duplicate 'authData' key in attestationObject (valid then tampered)",
		"WebAuthn §6.5, RFC 8949 §5.6", "REJECT",
		"attestationObject repeats 'authData' (valid authData first, flipped rpIdHash second).",
		baseCD, attDupAuth, false)

	// 6. Duplicate "attStmt" key (empty first, non-empty second)
	nonEmptyStmt := cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Text("sig"), Val: cbor.Bytes([]byte{0xde, 0xad, 0xbe, 0xef})},
	)
	attDupStmt := cbor.RawMap(
		cbor.MapEntry{Key: cbor.Text("fmt"), Val: cbor.Text("none")},
		cbor.MapEntry{Key: cbor.Text("attStmt"), Val: emptyMap},
		cbor.MapEntry{Key: cbor.Text("attStmt"), Val: nonEmptyStmt},
		cbor.MapEntry{Key: cbor.Text("authData"), Val: cbor.Bytes(baseAuthES)},
	)
	add("webauthn-att-dup-attstmt", "webauthn-cbor",
		"Duplicate 'attStmt' key in attestationObject ({} then {sig:...})",
		"WebAuthn §6.5, RFC 8949 §5.6", "REJECT",
		"attestationObject repeats 'attStmt' with {} first and non-empty {sig:deadbeef} second under fmt='none'.",
		baseCD, attDupStmt, false)

	// 7. Indefinite-length authData byte string
	mid := len(baseAuthES) / 2
	attIndefAuth := cbor.RawMap(
		cbor.MapEntry{Key: cbor.Text("fmt"), Val: cbor.Text("none")},
		cbor.MapEntry{Key: cbor.Text("attStmt"), Val: emptyMap},
		cbor.MapEntry{Key: cbor.Text("authData"), Val: cbor.IndefBytes(baseAuthES[:mid], baseAuthES[mid:])},
	)
	add("webauthn-att-indef-authdata-bstr", "webauthn-cbor",
		"Indefinite-length 'authData' byte string in attestationObject",
		"WebAuthn §6.5, CTAP2 §6", "REJECT",
		"attestationObject encodes 'authData' as a 2-chunk indefinite-length CBOR byte string (0x5f..0xff).",
		baseCD, attIndefAuth, false)

	// 8. Unsorted attestationObject map keys
	attUnsorted := cbor.RawMap(
		cbor.MapEntry{Key: cbor.Text("authData"), Val: cbor.Bytes(baseAuthES)},
		cbor.MapEntry{Key: cbor.Text("attStmt"), Val: emptyMap},
		cbor.MapEntry{Key: cbor.Text("fmt"), Val: cbor.Text("none")},
	)
	add("webauthn-att-unsorted-keys", "webauthn-cbor",
		"Unsorted map keys in attestationObject (authData, attStmt, fmt)",
		"WebAuthn §6.5, RFC 8949 §4.2.1", "SPEC_AMBIGUOUS",
		"attestationObject map keys violate RFC 8949 §4.2.1 canonical length-first/bytewise ordering.",
		baseCD, attUnsorted, false)

	// 9. Non-canonical integer widths inside COSE_Key
	nonCanonKey := cbor.RawMap(
		cbor.MapEntry{Key: cbor.IntWithWidth(1, cbor.Width2Bytes), Val: cbor.IntWithWidth(2, cbor.Width2Bytes)},
		cbor.MapEntry{Key: cbor.IntWithWidth(3, cbor.Width4Bytes), Val: cbor.IntWithWidth(-7, cbor.Width2Bytes)},
		cbor.MapEntry{Key: cbor.IntWithWidth(-1, cbor.Width2Bytes), Val: cbor.IntWithWidth(1, cbor.Width1Byte)},
		cbor.MapEntry{Key: cbor.Int(-2), Val: cbor.Bytes(xBytes)},
		cbor.MapEntry{Key: cbor.Int(-3), Val: cbor.Bytes(yBytes)},
	)
	authNonCanonKey := buildAuthData(rpIdHash, baseFlags, 0, zeroAAGUID, credID, nonCanonKey, nil)
	add("webauthn-att-noncanonical-int-width", "webauthn-cbor",
		"Non-canonical 2/4-byte integer widths inside COSE_Key",
		"WebAuthn §6.5.1.1, RFC 8949 §4.2.1", "SPEC_AMBIGUOUS",
		"credentialPublicKey encodes kty/alg/crv integer labels and values using overlong non-canonical widths.",
		baseCD, buildAttestationObject("none", emptyMap, authNonCanonKey), false)

	// =========================================================================
	// Group C: credentialPublicKey (COSE_Key) Pathologies & Curve Checks (10-15)
	// =========================================================================

	// 10. Duplicate kty / alg / crv inside COSE_Key
	dupKey := cbor.RawMap(
		cbor.MapEntry{Key: cbor.Int(1), Val: cbor.Int(2)},
		cbor.MapEntry{Key: cbor.Int(1), Val: cbor.Int(1)},
		cbor.MapEntry{Key: cbor.Int(3), Val: cbor.Int(-7)},
		cbor.MapEntry{Key: cbor.Int(3), Val: cbor.Int(-8)},
		cbor.MapEntry{Key: cbor.Int(-1), Val: cbor.Int(1)},
		cbor.MapEntry{Key: cbor.Int(-1), Val: cbor.Int(6)},
		cbor.MapEntry{Key: cbor.Int(-2), Val: cbor.Bytes(xBytes)},
		cbor.MapEntry{Key: cbor.Int(-3), Val: cbor.Bytes(yBytes)},
	)
	authDupKey := buildAuthData(rpIdHash, baseFlags, 0, zeroAAGUID, credID, dupKey, nil)
	add("webauthn-cosekey-dup-alg-kty-crv", "webauthn-cosekey",
		"Duplicate kty/alg/crv keys inside credentialPublicKey COSE_Key",
		"WebAuthn §6.5.1.1, RFC 8949 §5.6", "REJECT",
		"credentialPublicKey repeats kty (2 vs 1), alg (-7 vs -8), and crv (1 vs 6) to probe first-vs-last key wins.",
		baseCD, buildAttestationObject("none", emptyMap, authDupKey), false)

	// 11. Type-colliding COSE_Key keys (int 1 vs text "1", int 3 vs text "3")
	collideKey := cbor.RawMap(
		cbor.MapEntry{Key: cbor.Int(1), Val: cbor.Int(2)},
		cbor.MapEntry{Key: cbor.Text("1"), Val: cbor.Int(1)},
		cbor.MapEntry{Key: cbor.Int(3), Val: cbor.Int(-7)},
		cbor.MapEntry{Key: cbor.Text("3"), Val: cbor.Int(-8)},
		cbor.MapEntry{Key: cbor.Int(-1), Val: cbor.Int(1)},
		cbor.MapEntry{Key: cbor.Int(-2), Val: cbor.Bytes(xBytes)},
		cbor.MapEntry{Key: cbor.Int(-3), Val: cbor.Bytes(yBytes)},
	)
	authCollideKey := buildAuthData(rpIdHash, baseFlags, 0, zeroAAGUID, credID, collideKey, nil)
	add("webauthn-cosekey-type-colliding-keys", "webauthn-cosekey",
		"Type-colliding COSE_Key map keys (int 1 vs text \"1\", 3 vs \"3\")",
		"WebAuthn §6.5.1.1, RFC 8949 §5.6", "SPEC_AMBIGUOUS",
		"credentialPublicKey contains both integer keys (1:2, 3:-7) and text keys ('1':1, '3':-8).",
		baseCD, buildAttestationObject("none", emptyMap, authCollideKey), false)

	// 12. Algorithm / key-type mismatch (alg=-7 ES256 with kty=1 OKP, crv=6 Ed25519)
	mismatchKey := cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Int(1), Val: cbor.Int(1)},           // OKP
		cbor.MapEntry{Key: cbor.Int(3), Val: cbor.Int(-7)},          // ES256 (mismatched!)
		cbor.MapEntry{Key: cbor.Int(-1), Val: cbor.Int(6)},          // Ed25519
		cbor.MapEntry{Key: cbor.Int(-2), Val: cbor.Bytes(keys.EdDSAPub)},
	)
	authMismatchKey := buildAuthData(rpIdHash, baseFlags, 0, zeroAAGUID, credID, mismatchKey, nil)
	add("webauthn-cosekey-alg-kty-mismatch", "webauthn-cosekey",
		"COSE_Key alg/kty confusion (alg=-7 ES256 with kty=1 OKP)",
		"WebAuthn §7.1, RFC 9053 §7", "REJECT",
		"credentialPublicKey pairs ECDSA alg=-7 with OKP key type (kty=1, crv=6 Ed25519).",
		baseCD, buildAttestationObject("none", emptyMap, authMismatchKey), false)

	// 13. Off-curve P-256 point (invalid curve attack)
	badY := append([]byte(nil), yBytes...)
	badY[31] ^= 0x01 // perturbs Y off the P-256 curve y^2 = x^3 - 3x + b
	offCurveKey := canonicalES256COSEKey(xBytes, badY)
	authOffCurve := buildAuthData(rpIdHash, baseFlags, 0, zeroAAGUID, credID, offCurveKey, nil)
	add("webauthn-cosekey-off-curve-point", "webauthn-cosekey",
		"Invalid off-curve P-256 point (x, y^1) in COSE_Key",
		"WebAuthn §6.5.1.1, SEC1 §3.2.2.1", "REJECT",
		"P-256 public key Y coordinate is perturbed by 1 bit so (x, y) is not on the P-256 curve.",
		baseCD, buildAttestationObject("none", emptyMap, authOffCurve), false)

	// 14. Short 31-byte P-256 X coordinate
	shortKey := canonicalES256COSEKey(xBytes[1:], yBytes)
	authShortKey := buildAuthData(rpIdHash, baseFlags, 0, zeroAAGUID, credID, shortKey, nil)
	add("webauthn-cosekey-short-coord-31b", "webauthn-cosekey",
		"Truncated 31-byte P-256 X coordinate in COSE_Key",
		"RFC 9053 §7.1.1", "REJECT",
		"P-256 X coordinate is 31 bytes instead of the fixed 32-byte big-endian field element length.",
		baseCD, buildAttestationObject("none", emptyMap, authShortKey), false)

	// 15. Overlong 33-byte P-256 X coordinate (leading 0x00)
	longX := append([]byte{0x00}, xBytes...)
	longKey := canonicalES256COSEKey(longX, yBytes)
	authLongKey := buildAuthData(rpIdHash, baseFlags, 0, zeroAAGUID, credID, longKey, nil)
	add("webauthn-cosekey-long-coord-33b", "webauthn-cosekey",
		"Overlong 33-byte P-256 X coordinate (leading 0x00) in COSE_Key",
		"RFC 9053 §7.1.1", "REJECT",
		"P-256 X coordinate has an extra leading 0x00 byte (33 bytes instead of 32).",
		baseCD, buildAttestationObject("none", emptyMap, authLongKey), false)

	// =========================================================================
	// Group D: authData Flags, rpIdHash & Trailing Garbage (16-19)
	// =========================================================================

	// 16. UP = 0 (User Present bit cleared)
	authUP0 := buildAuthData(rpIdHash, FlagUV|FlagAT, 0, zeroAAGUID, credID, esKey, nil)
	add("webauthn-authdata-up-zero", "webauthn-authdata",
		"authData flag violation: UP=0 (User Present bit unset)",
		"WebAuthn L2/L3 §7.1 step 14", "REJECT",
		"Authenticator data clears the UP (0x01) flag; Relying Party MUST reject.",
		baseCD, buildAttestationObject("none", emptyMap, authUP0), false)

	// 17. UV = 0 while server enforces UserVerificationRequired
	authUV0 := buildAuthData(rpIdHash, FlagUP|FlagAT, 0, zeroAAGUID, credID, esKey, nil)
	add("webauthn-authdata-uv-zero-required", "webauthn-authdata",
		"authData flag violation: UV=0 while RP requires UV",
		"WebAuthn L2/L3 §7.1 step 15", "REJECT",
		"Authenticator data clears the UV (0x04) flag while RP ceremony demands UserVerificationRequired.",
		baseCD, buildAttestationObject("none", emptyMap, authUV0), true)

	// 18. rpIdHash corrupted by 1 bit
	add("webauthn-authdata-rpidhash-bitflip", "webauthn-authdata",
		"authData rpIdHash 1-bit flip mismatch",
		"WebAuthn L2/L3 §7.1 step 13", "REJECT",
		"SHA-256(rpId) in authData has 1 bit flipped; Relying Party MUST reject.",
		baseCD, buildAttestationObject("none", emptyMap, badAuth), false)

	// 19. Trailing garbage after COSE_Key in authData while ED=0
	authTrailing := buildAuthData(rpIdHash, baseFlags, 0, zeroAAGUID, credID, esKey, []byte{0xde, 0xad, 0xbe, 0xef})
	add("webauthn-authdata-trailing-bytes-ed0", "webauthn-authdata",
		"Trailing garbage bytes after COSE_Key in authData with ED=0",
		"WebAuthn L2/L3 §6.1, §6.5.1", "REJECT",
		"ED (extension data) flag is 0, yet 4 extraneous bytes (deadbeef) follow credentialPublicKey inside authData.",
		baseCD, buildAttestationObject("none", emptyMap, authTrailing), false)

	// =========================================================================
	// Group E: Attestation Format & Packed Self-Attestation Pathologies (20-22)
	// =========================================================================

	// 20. fmt="none" with non-empty attStmt
	attNoneNonEmpty := buildAttestationObject("none", nonEmptyStmt, baseAuthES)
	add("webauthn-none-nonempty-attstmt", "webauthn-attestation",
		"fmt='none' with non-empty attStmt ({sig: deadbeef})",
		"WebAuthn L2/L3 §8.7", "REJECT",
		"WebAuthn §8.7 requires attStmt to be an empty CBOR map {} when fmt='none'.",
		baseCD, attNoneNonEmpty, false)

	// 21. packed self-attestation: attStmt.alg (-35) != COSE_Key.alg (-7)
	packedStmtAlgMismatch := cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Text("alg"), Val: cbor.Int(-35)}, // ES384 != ES256
		cbor.MapEntry{Key: cbor.Text("sig"), Val: cbor.Bytes(packedSigLowS)},
	)
	attPackedAlgMismatch := buildAttestationObject("packed", packedStmtAlgMismatch, baseAuthES)
	add("webauthn-packed-alg-mismatch", "webauthn-attestation",
		"Packed self-attestation attStmt.alg (-35) vs COSE_Key.alg (-7) mismatch",
		"WebAuthn L2/L3 §8.2", "REJECT",
		"WebAuthn §8.2 self-attestation requires attStmt.alg to match the credentialPublicKey alg.",
		baseCD, attPackedAlgMismatch, false)

	// 22. packed self-attestation with high-S ECDSA signature
	packedSigHighS, err := signPackedES256DER(keys.ES256Priv, baseAuthES, baseCD, true)
	if err != nil {
		return nil, err
	}
	packedStmtHighS := cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Text("alg"), Val: cbor.Int(cose.AlgES256)},
		cbor.MapEntry{Key: cbor.Text("sig"), Val: cbor.Bytes(packedSigHighS)},
	)
	attPackedHighS := buildAttestationObject("packed", packedStmtHighS, baseAuthES)
	add("webauthn-packed-high-s-sig", "webauthn-attestation",
		"Packed self-attestation with ECDSA high-S malleable signature",
		"WebAuthn L2/L3 §8.2, SEC1", "SPEC_AMBIGUOUS",
		"Cryptographically valid DER ES256 packed self-attestation signature transformed to high-S (S > N/2).",
		baseCD, attPackedHighS, false)

	// =========================================================================
	// Group F: clientDataJSON & Origin Normalization Pathologies (23-28)
	// =========================================================================

	// 23. Duplicate "origin" JSON key in clientDataJSON
	cdDupOrigin := []byte(fmt.Sprintf(
		`{"type":"webauthn.create","challenge":"%s","origin":"https://evil.example","origin":"%s","crossOrigin":false}`,
		challengeB64, DefaultOrigin,
	))
	add("webauthn-clientdata-dup-origin", "webauthn-clientdata",
		"Duplicate 'origin' JSON key in clientDataJSON (evil then valid)",
		"WebAuthn §5.8.1, RFC 8259 §4", "SPEC_AMBIGUOUS",
		"clientDataJSON repeats 'origin' (attacker origin first, valid RP origin second); RFC 8259 §4 recommends unique names (SHOULD) but leaves duplicate-key handling parser-defined.",
		cdDupOrigin, attNoneES, false)

	// 24. Duplicate "challenge" JSON key in clientDataJSON
	cdDupChallenge := []byte(fmt.Sprintf(
		`{"type":"webauthn.create","challenge":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","challenge":"%s","origin":"%s","crossOrigin":false}`,
		challengeB64, DefaultOrigin,
	))
	add("webauthn-clientdata-dup-challenge", "webauthn-clientdata",
		"Duplicate 'challenge' JSON key in clientDataJSON (bogus then valid)",
		"WebAuthn §5.8.1, RFC 8259 §4", "SPEC_AMBIGUOUS",
		"clientDataJSON repeats 'challenge' (bogus value first, expected challenge second); RFC 8259 §4 SHOULD unique names.",
		cdDupChallenge, attNoneES, false)

	// 25. Trailing garbage after clientDataJSON
	cdTrailing := append(append([]byte(nil), baseCD...), []byte(" GARBAGE")...)
	add("webauthn-clientdata-trailing-garbage", "webauthn-clientdata",
		"Trailing garbage bytes after clientDataJSON",
		"WebAuthn L2/L3 §7.1 step 7", "REJECT",
		"Valid clientDataJSON object followed by unconsumed trailing non-JSON garbage.",
		cdTrailing, attNoneES, false)

	// 26. Origin with explicit default port :443
	cdPort443 := buildClientDataJSON(challengeB64, "https://example.com:443")
	add("webauthn-origin-default-port-443", "webauthn-origin",
		"Origin normalization: default port https://example.com:443",
		"WebAuthn §7.1 step 9, RFC 6454", "SPEC_AMBIGUOUS",
		"clientDataJSON.origin includes explicit default HTTPS port :443 vs configured https://example.com.",
		cdPort443, attNoneES, false)

	// 27. Origin with uppercase hostname
	cdUpper := buildClientDataJSON(challengeB64, "https://EXAMPLE.COM")
	add("webauthn-origin-uppercase-host", "webauthn-origin",
		"Origin normalization: uppercase host https://EXAMPLE.COM",
		"WebAuthn §7.1 step 9, RFC 6454", "SPEC_AMBIGUOUS",
		"clientDataJSON.origin uses uppercase hostname EXAMPLE.COM vs configured https://example.com.",
		cdUpper, attNoneES, false)

	// 28. Origin with trailing slash
	cdSlash := buildClientDataJSON(challengeB64, "https://example.com/")
	add("webauthn-origin-trailing-slash", "webauthn-origin",
		"Malformed origin with trailing slash https://example.com/",
		"WebAuthn §7.1 step 9, RFC 6454", "REJECT",
		"RFC 6454 serialized origins NEVER carry a trailing path slash; tests URL-normalization vs strict origin match.",
		cdSlash, attNoneES, false)

	// Groups G, H, I: Complex attestation formats (fido-u2f, packed-x5c, malformed tpm)
	complexCases, err := generateComplexAttestationCases(keys, rpIdHash, challengeB64, credID, credIDB64, baseCD, baseAuthES, xBytes, yBytes)
	if err != nil {
		return nil, fmt.Errorf("complex attestation cases: %w", err)
	}
	cases = append(cases, complexCases...)

	if len(cases) < 20 {
		return nil, fmt.Errorf("expected at least 20 webauthn cases, got %d", len(cases))
	}
	return cases, nil
}
