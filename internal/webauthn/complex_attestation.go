package webauthn

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"time"

	"github.com/yusufaksin/coselimbo/internal/cbor"
	"github.com/yusufaksin/coselimbo/internal/cose"
)

// deriveSyntheticAttestationKey derives a deterministic P-256 key pair distinct
// from the credential key, used to sign synthetic X.509 attestation certificates.
func deriveSyntheticAttestationKey(label string) (*ecdsa.PrivateKey, error) {
	seed := sha256.Sum256([]byte(label))
	ecdhPriv, err := ecdh.P256().NewPrivateKey(seed[:])
	if err != nil {
		return nil, err
	}
	uncomp := ecdhPriv.PublicKey().Bytes()
	return &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(uncomp[1:33]),
			Y:     new(big.Int).SetBytes(uncomp[33:65]),
		},
		D: new(big.Int).SetBytes(seed[:]),
	}, nil
}

// buildAttestationCert creates a synthetic X.509v3 certificate for packed / fido-u2f / tpm.
func buildAttestationCert(attKey *ecdsa.PrivateKey, compliantPacked bool) ([]byte, error) {
	// Also create a deterministic synthetic root CA so leaf can have BasicConstraints CA=false.
	caKey, err := deriveSyntheticAttestationKey("coselimbo-synthetic-att-ca-v1")
	if err != nil {
		return nil, err
	}
	notBefore := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter := time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC)

	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1001),
		Subject:               pkix.Name{CommonName: "CoseLimbo Test Attestation CA", Organization: []string{"CoseLimbo"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caSigner := cose.DeterministicECDSASigner{Priv: caKey}
	caDER, err := x509.CreateCertificate(cose.NewDeterministicReader("coselimbo-att-ca"), caTmpl, caTmpl, &caKey.PublicKey, caSigner)
	if err != nil {
		return nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}

	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2002),
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	if compliantPacked {
		// WebAuthn §8.2.1 requirements: Version 3, Subject C/O/OU="Authenticator Attestation"/CN, CA=false.
		leafTmpl.IsCA = false
		leafTmpl.Subject = pkix.Name{
			Country:            []string{"US"},
			Organization:       []string{"CoseLimbo"},
			OrganizationalUnit: []string{"Authenticator Attestation"},
			CommonName:         "CoseLimbo Test Authenticator",
		}
	} else {
		// Deliberately violates WebAuthn §8.2.1: IsCA=true and missing OU="Authenticator Attestation".
		leafTmpl.IsCA = true
		leafTmpl.Subject = pkix.Name{
			CommonName: "Invalid Non-Compliant Attestation Cert",
		}
	}

	return x509.CreateCertificate(cose.NewDeterministicReader("coselimbo-att-leaf"), leafTmpl, caCert, &attKey.PublicKey, caSigner)
}

func signU2FDER(attKey *ecdsa.PrivateKey, rpIdHash [32]byte, clientDataJSON, credID, pubKeyUncompressed []byte) ([]byte, error) {
	cdHash := sha256.Sum256(clientDataJSON)
	// WebAuthn §8.6 verificationData = 0x00 || rpIdHash || clientDataHash || credID || publicKeyU2F
	vData := make([]byte, 0, 1+32+32+len(credID)+len(pubKeyUncompressed))
	vData = append(vData, 0x00)
	vData = append(vData, rpIdHash[:]...)
	vData = append(vData, cdHash[:]...)
	vData = append(vData, credID...)
	vData = append(vData, pubKeyUncompressed...)
	digest := sha256.Sum256(vData)
	return cose.SignP256DERDeterministic(attKey, digest[:], false)
}

// generateComplexAttestationCases appends fido-u2f, packed-x5c, and malformed tpm
// attestation test vectors (14 cases) targeting parser bugs, bypasses, and panics.
func generateComplexAttestationCases(
	keys *cose.TestKeys,
	rpIdHash [32]byte,
	challengeB64 string,
	credID []byte,
	credIDB64 string,
	baseCD []byte,
	baseAuthES []byte,
	xBytes, yBytes []byte,
) ([]cose.TestCase, error) {
	attKey, err := deriveSyntheticAttestationKey("coselimbo-synthetic-att-leaf-v1")
	if err != nil {
		return nil, err
	}
	validCertDER, err := buildAttestationCert(attKey, true)
	if err != nil {
		return nil, err
	}
	badCertDER, err := buildAttestationCert(attKey, false)
	if err != nil {
		return nil, err
	}

	var zeroAAGUID [16]byte
	baseFlags := FlagUP | FlagUV | FlagAT

	uncompPub := make([]byte, 65)
	uncompPub[0] = 0x04
	copy(uncompPub[1:33], xBytes)
	copy(uncompPub[33:65], yBytes)

	mk := func(id, cat, title, rfc, expected, desc string, attObj []byte) cose.TestCase {
		return cose.TestCase{
			ID:          id,
			Kind:        cose.KindWebAuthnAttestation,
			Category:    cat,
			Title:       title,
			RFCRef:      rfc,
			Expected:    expected,
			Description: desc,
			Input:       attObj,
			WebAuthn: &cose.WebAuthnInput{
				RPID:                 DefaultRPID,
				Origin:               DefaultOrigin,
				Challenge:            challengeB64,
				RequireUV:            false,
				CredentialID:         credIDB64,
				ClientDataJSONB64:    base64.RawURLEncoding.EncodeToString(baseCD),
				AttestationObjectB64: base64.RawURLEncoding.EncodeToString(attObj),
			},
		}
	}

	var cases []cose.TestCase

	// =========================================================================
	// Group G: fido-u2f Attestation (6 cases)
	// =========================================================================

	u2fSig, err := signU2FDER(attKey, rpIdHash, baseCD, credID, uncompPub)
	if err != nil {
		return nil, err
	}
	u2fStmtValid := cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Text("sig"), Val: cbor.Bytes(u2fSig)},
		cbor.MapEntry{Key: cbor.Text("x5c"), Val: cbor.Array(cbor.Bytes(validCertDER))},
	)
	cases = append(cases, mk(
		"webauthn-fido-u2f-valid", "webauthn-fido-u2f",
		"Valid fido-u2f attestation with P-256 X.509 cert",
		"WebAuthn L2/L3 §8.6", "ACCEPT",
		"Valid fido-u2f attestation: zero AAGUID, 65-byte uncompressed P-256 key, single X.509 cert in x5c, valid U2F DER signature.",
		buildAttestationObject("fido-u2f", u2fStmtValid, baseAuthES),
	))

	// Corrupt/truncated DER in x5c
	corruptDER := append([]byte(nil), validCertDER[:len(validCertDER)/3]...)
	u2fStmtCorruptCert := cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Text("sig"), Val: cbor.Bytes(u2fSig)},
		cbor.MapEntry{Key: cbor.Text("x5c"), Val: cbor.Array(cbor.Bytes(corruptDER))},
	)
	cases = append(cases, mk(
		"webauthn-fido-u2f-corrupt-x5c", "webauthn-fido-u2f",
		"fido-u2f with truncated/corrupt DER certificate in x5c",
		"WebAuthn L2/L3 §8.6", "REJECT",
		"x5c[0] contains truncated ASN.1 DER bytes instead of a valid X.509 certificate.",
		buildAttestationObject("fido-u2f", u2fStmtCorruptCert, baseAuthES),
	))

	// Missing x5c
	u2fStmtNoX5C := cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Text("sig"), Val: cbor.Bytes(u2fSig)},
	)
	cases = append(cases, mk(
		"webauthn-fido-u2f-missing-x5c", "webauthn-fido-u2f",
		"fido-u2f attestation missing required x5c field",
		"WebAuthn L2/L3 §8.6", "REJECT",
		"fido-u2f attStmt omits x5c entirely; MUST reject.",
		buildAttestationObject("fido-u2f", u2fStmtNoX5C, baseAuthES),
	))

	// Public key != 65 bytes (31-byte X coordinate -> 64-byte uncompressed key)
	shortKey := canonicalES256COSEKey(xBytes[1:], yBytes)
	authShortU2F := buildAuthData(rpIdHash, baseFlags, 0, zeroAAGUID, credID, shortKey, nil)
	cases = append(cases, mk(
		"webauthn-fido-u2f-bad-pubkey-len", "webauthn-fido-u2f",
		"fido-u2f with 31-byte P-256 X coord (64B uncompressed key != 65B)",
		"WebAuthn L2/L3 §8.6", "REJECT",
		"COSE_Key X coordinate is 31 bytes so raw U2F publicKeyU2F is 64 bytes instead of 65.",
		buildAttestationObject("fido-u2f", u2fStmtValid, authShortU2F),
	))

	// Non-zero AAGUID (WebAuthn §8.6 requires 16 zero bytes)
	nonZeroAAGUID := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	authNonZeroAAGUID := buildAuthData(rpIdHash, baseFlags, 0, nonZeroAAGUID, credID, canonicalES256COSEKey(xBytes, yBytes), nil)
	cases = append(cases, mk(
		"webauthn-fido-u2f-nonzero-aaguid", "webauthn-fido-u2f",
		"fido-u2f attestation with non-zero AAGUID",
		"WebAuthn L2/L3 §8.6", "REJECT",
		"WebAuthn §8.6 mandates AAGUID == 16 zero bytes for fido-u2f attestations.",
		buildAttestationObject("fido-u2f", u2fStmtValid, authNonZeroAAGUID),
	))

	// Wrong fmt="packed" wrapping a fido-u2f attStmt (no alg, U2F sig)
	cases = append(cases, mk(
		"webauthn-fido-u2f-wrong-fmt-packed", "webauthn-fido-u2f",
		"fido-u2f attStmt structure mislabeled with fmt='packed'",
		"WebAuthn L2/L3 §8.2, §8.6", "REJECT",
		"Cross-format confusion: fido-u2f attStmt (x5c + U2F sig, no alg) placed under fmt='packed'.",
		buildAttestationObject("packed", u2fStmtValid, baseAuthES),
	))

	// =========================================================================
	// Group H: packed Full Attestation with X.509 x5c Chain (4 cases)
	// =========================================================================

	packedX5CSig, err := signPackedES256DER(attKey, baseAuthES, baseCD, false)
	if err != nil {
		return nil, err
	}
	packedX5CValid := cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Text("alg"), Val: cbor.Int(cose.AlgES256)},
		cbor.MapEntry{Key: cbor.Text("sig"), Val: cbor.Bytes(packedX5CSig)},
		cbor.MapEntry{Key: cbor.Text("x5c"), Val: cbor.Array(cbor.Bytes(validCertDER))},
	)
	cases = append(cases, mk(
		"webauthn-packed-x5c-valid", "webauthn-packed-x5c",
		"Valid packed full attestation with §8.2.1 X.509v3 x5c cert",
		"WebAuthn L2/L3 §8.2, §8.2.1", "ACCEPT",
		"Packed attestation signed by synthetic X.509v3 leaf cert meeting §8.2.1 (OU=Authenticator Attestation, CA=false).",
		buildAttestationObject("packed", packedX5CValid, baseAuthES),
	))

	packedX5CCorrupt := cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Text("alg"), Val: cbor.Int(cose.AlgES256)},
		cbor.MapEntry{Key: cbor.Text("sig"), Val: cbor.Bytes(packedX5CSig)},
		cbor.MapEntry{Key: cbor.Text("x5c"), Val: cbor.Array(cbor.Bytes(corruptDER))},
	)
	cases = append(cases, mk(
		"webauthn-packed-x5c-corrupt-der", "webauthn-packed-x5c",
		"packed attestation with corrupt/truncated DER cert in x5c",
		"WebAuthn L2/L3 §8.2", "REJECT",
		"packed attStmt x5c[0] contains truncated/corrupt DER bytes.",
		buildAttestationObject("packed", packedX5CCorrupt, baseAuthES),
	))

	packedX5CEmpty := cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Text("alg"), Val: cbor.Int(cose.AlgES256)},
		cbor.MapEntry{Key: cbor.Text("sig"), Val: cbor.Bytes(packedX5CSig)},
		cbor.MapEntry{Key: cbor.Text("x5c"), Val: cbor.Array()},
	)
	cases = append(cases, mk(
		"webauthn-packed-x5c-empty-array", "webauthn-packed-x5c",
		"packed attestation with empty x5c=[] array",
		"WebAuthn L2/L3 §8.2", "REJECT",
		"packed attStmt includes x5c as an empty CBOR array []; probes OOB x5c[0] indexing.",
		buildAttestationObject("packed", packedX5CEmpty, baseAuthES),
	))

	packedX5CBadCert := cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Text("alg"), Val: cbor.Int(cose.AlgES256)},
		cbor.MapEntry{Key: cbor.Text("sig"), Val: cbor.Bytes(packedX5CSig)},
		cbor.MapEntry{Key: cbor.Text("x5c"), Val: cbor.Array(cbor.Bytes(badCertDER))},
	)
	cases = append(cases, mk(
		"webauthn-packed-x5c-bad-constraints-ou", "webauthn-packed-x5c",
		"packed x5c cert violating §8.2.1 (CA=true, missing OU)",
		"WebAuthn L2/L3 §8.2.1", "REJECT",
		"Cryptographically valid packed signature, but X.509 leaf cert has BasicConstraints CA=true and lacks OU='Authenticator Attestation'.",
		buildAttestationObject("packed", packedX5CBadCert, baseAuthES),
	))

	// =========================================================================
	// Group I: TPM Malformed certInfo / pubArea (4 cases - Panic/OOB Hunters)
	// =========================================================================

	// 1. Truncated 4-byte certInfo (magic only) + minimal pubArea
	tpmTruncCertInfo := cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Text("ver"), Val: cbor.Text("2.0")},
		cbor.MapEntry{Key: cbor.Text("alg"), Val: cbor.Int(cose.AlgES256)},
		cbor.MapEntry{Key: cbor.Text("x5c"), Val: cbor.Array(cbor.Bytes(validCertDER))},
		cbor.MapEntry{Key: cbor.Text("sig"), Val: cbor.Bytes(packedX5CSig)},
		cbor.MapEntry{Key: cbor.Text("certInfo"), Val: cbor.Bytes([]byte{0xff, 0x54, 0x43, 0x47})},
		cbor.MapEntry{Key: cbor.Text("pubArea"), Val: cbor.Bytes([]byte{0x00, 0x23, 0x00, 0x0b})},
	)
	cases = append(cases, mk(
		"webauthn-tpm-truncated-certinfo", "webauthn-tpm",
		"TPM attestation with 4-byte truncated certInfo (magic only)",
		"WebAuthn L2/L3 §8.3", "REJECT",
		"Malformed TPM 2.0 certInfo truncated immediately after 0xff544347 TPM_GENERATED_VALUE magic; probes OOB binary parsing.",
		buildAttestationObject("tpm", tpmTruncCertInfo, baseAuthES),
	))

	// 2. pubArea with huge uint16 OOB length 0xffff
	oobPubArea := []byte{
		0x00, 0x23, // TPM_ALG_ECC
		0x00, 0x0b, // TPM_ALG_SHA256
		0x00, 0x00, 0x00, 0x00, // objectAttributes
		0xff, 0xff, // authPolicy length = 65535 (OOB!)
		0xaa, 0xbb,
	}
	oobCertInfo := []byte{
		0xff, 0x54, 0x43, 0x47, // magic
		0x80, 0x17, // TPM_ST_ATTEST_CERTIFY
		0xff, 0xff, // qualifiedSigner length = 65535 (OOB!)
		0x01, 0x02,
	}
	tpmOOB := cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Text("ver"), Val: cbor.Text("2.0")},
		cbor.MapEntry{Key: cbor.Text("alg"), Val: cbor.Int(cose.AlgES256)},
		cbor.MapEntry{Key: cbor.Text("x5c"), Val: cbor.Array(cbor.Bytes(validCertDER))},
		cbor.MapEntry{Key: cbor.Text("sig"), Val: cbor.Bytes(packedX5CSig)},
		cbor.MapEntry{Key: cbor.Text("certInfo"), Val: cbor.Bytes(oobCertInfo)},
		cbor.MapEntry{Key: cbor.Text("pubArea"), Val: cbor.Bytes(oobPubArea)},
	)
	cases = append(cases, mk(
		"webauthn-tpm-oob-lengths", "webauthn-tpm",
		"TPM certInfo/pubArea with 0xffff out-of-bounds uint16 lengths",
		"WebAuthn L2/L3 §8.3", "REJECT",
		"TPM certInfo qualifiedSigner and pubArea authPolicy declare 65535-byte lengths with only 2 trailing bytes; probes slice OOB / RangeError panics.",
		buildAttestationObject("tpm", tpmOOB, baseAuthES),
	))

	// 3. Bad magic + crafted extraData OOB length
	badMagicCertInfo := []byte{
		0xde, 0xad, 0xbe, 0xef, // invalid magic
		0x80, 0x17,
		0x00, 0x02, 0xaa, 0xbb, // qualifiedSigner (2B)
		0xff, 0xff, // extraData len = 65535 (OOB!)
	}
	tpmBadMagic := cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Text("ver"), Val: cbor.Text("2.0")},
		cbor.MapEntry{Key: cbor.Text("alg"), Val: cbor.Int(cose.AlgES256)},
		cbor.MapEntry{Key: cbor.Text("x5c"), Val: cbor.Array(cbor.Bytes(validCertDER))},
		cbor.MapEntry{Key: cbor.Text("sig"), Val: cbor.Bytes(packedX5CSig)},
		cbor.MapEntry{Key: cbor.Text("certInfo"), Val: cbor.Bytes(badMagicCertInfo)},
		cbor.MapEntry{Key: cbor.Text("pubArea"), Val: cbor.Bytes(oobPubArea)},
	)
	cases = append(cases, mk(
		"webauthn-tpm-bad-magic-extradata-oob", "webauthn-tpm",
		"TPM certInfo with invalid magic and 0xffff extraData length",
		"WebAuthn L2/L3 §8.3", "REJECT",
		"TPM certInfo has bogus magic 0xdeadbeef and 65535-byte extraData length.",
		buildAttestationObject("tpm", tpmBadMagic, baseAuthES),
	))

	// 4. Empty TPM buffers & empty x5c
	tpmEmpty := cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Text("ver"), Val: cbor.Text("2.0")},
		cbor.MapEntry{Key: cbor.Text("alg"), Val: cbor.Int(cose.AlgES256)},
		cbor.MapEntry{Key: cbor.Text("x5c"), Val: cbor.Array()},
		cbor.MapEntry{Key: cbor.Text("sig"), Val: cbor.Bytes(nil)},
		cbor.MapEntry{Key: cbor.Text("certInfo"), Val: cbor.Bytes(nil)},
		cbor.MapEntry{Key: cbor.Text("pubArea"), Val: cbor.Bytes(nil)},
	)
	cases = append(cases, mk(
		"webauthn-tpm-empty-buffers", "webauthn-tpm",
		"TPM attestation with empty certInfo, pubArea, sig, and x5c=[]",
		"WebAuthn L2/L3 §8.3", "REJECT",
		"All TPM binary fields and x5c array are empty; probes nil/zero-length indexing crashes.",
		buildAttestationObject("tpm", tpmEmpty, baseAuthES),
	))

	_ = fmt.Sprintf // keep fmt imported cleanly if needed
	return cases, nil
}
