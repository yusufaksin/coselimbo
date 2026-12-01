// Package cose generates deterministic test keys, cryptographically signed
// COSE_Sign1 messages (RFC 9052/9053), and a corpus of pathological CBOR,
// COSE_Sign1, and COSE_Key test vectors for differential testing.
package cose

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math/big"

	"github.com/DelaxSS/coselimbo/internal/cbor"
)

// COSE algorithm identifiers (RFC 9053 / IANA COSE Algorithms).
const (
	AlgES256 int64 = -7
	AlgEdDSA int64 = -8
)

// COSE header parameter labels (RFC 9052 §3.1).
const (
	HeaderAlg  int64 = 1
	HeaderCrit int64 = 2
	HeaderKid  int64 = 4
)

// COSE CBOR tags (RFC 9052 §2).
const (
	TagSign1 uint64 = 18
	TagSign  uint64 = 98
)

// KeyJWK is a minimal public JWK exchanged with language harnesses over JSON.
type KeyJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Alg string `json:"alg"`
	Kid string `json:"kid,omitempty"`
	X   string `json:"x"`
	Y   string `json:"y,omitempty"`
}

// TestKeys holds deterministic ES256 and EdDSA signing key pairs.
type TestKeys struct {
	ES256Priv *ecdsa.PrivateKey
	ES256JWK  KeyJWK
	ES256Kid  []byte

	EdDSAPriv ed25519.PrivateKey
	EdDSAPub  ed25519.PublicKey
	EdDSAJWK  KeyJWK
	EdDSAKid  []byte
}

// DefaultTestKeys deterministically derives P-256 (ES256) and Ed25519 (EdDSA)
// key pairs from fixed domain-separated seeds so every run uses identical keys.
func DefaultTestKeys() (*TestKeys, error) {
	// Derive deterministic P-256 private scalar via crypto/ecdh so we avoid
	// deprecated elliptic.ScalarBaseMult calls while staying 100% deterministic.
	esSeed := sha256.Sum256([]byte("coselimbo-deterministic-es256-key-v1"))
	ecdhPriv, err := ecdh.P256().NewPrivateKey(esSeed[:])
	if err != nil {
		return nil, fmt.Errorf("derive ES256 key: %w", err)
	}
	uncompressed := ecdhPriv.PublicKey().Bytes()
	if len(uncompressed) != 65 || uncompressed[0] != 0x04 {
		return nil, fmt.Errorf("unexpected P-256 uncompressed key length: %d", len(uncompressed))
	}
	xBytes := uncompressed[1:33]
	yBytes := uncompressed[33:65]

	esPriv := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(xBytes),
			Y:     new(big.Int).SetBytes(yBytes),
		},
		D: new(big.Int).SetBytes(esSeed[:]),
	}
	esKid := []byte("es256-key-1")
	esJWK := KeyJWK{
		Kty: "EC",
		Crv: "P-256",
		Alg: "ES256",
		Kid: string(esKid),
		X:   base64.RawURLEncoding.EncodeToString(xBytes),
		Y:   base64.RawURLEncoding.EncodeToString(yBytes),
	}

	// Derive deterministic Ed25519 key pair.
	edSeed := sha256.Sum256([]byte("coselimbo-deterministic-eddsa-key-v1"))
	edPriv := ed25519.NewKeyFromSeed(edSeed[:])
	edPub := edPriv.Public().(ed25519.PublicKey)
	edKid := []byte("eddsa-key-1")
	edJWK := KeyJWK{
		Kty: "OKP",
		Crv: "Ed25519",
		Alg: "EdDSA",
		Kid: string(edKid),
		X:   base64.RawURLEncoding.EncodeToString(edPub),
	}

	return &TestKeys{
		ES256Priv: esPriv,
		ES256JWK:  esJWK,
		ES256Kid:  esKid,
		EdDSAPriv: edPriv,
		EdDSAPub:  edPub,
		EdDSAJWK:  edJWK,
		EdDSAKid:  edKid,
	}, nil
}

// SigStructure encodes the RFC 9052 §4.4 Sig_structure for COSE_Sign1:
//
//	Sig_structure = [
//	    "Signature1",
//	    body_protected : bstr,
//	    external_aad : bstr,
//	    payload : bstr
//	]
func SigStructure(bodyProtected, externalAAD, payload []byte) cbor.Raw {
	return cbor.Array(
		cbor.Text("Signature1"),
		cbor.Bytes(bodyProtected),
		cbor.Bytes(externalAAD),
		cbor.Bytes(payload),
	)
}

// SignES256Raw computes an ES256 (P-256 + SHA-256) signature over Sig_structure
// formatted as 64-byte IEEE P1363 raw r||s (RFC 9053 §2.1).
// When highS is false, S is normalized to low-S (S <= N/2).
// When highS is true, S is forced to high-S (S > N/2) to test ECDSA malleability.
func SignES256Raw(priv *ecdsa.PrivateKey, bodyProtected, externalAAD, payload []byte, highS bool) ([]byte, error) {
	tbs := SigStructure(bodyProtected, externalAAD, payload)
	digest := sha256.Sum256(tbs)

	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return nil, fmt.Errorf("ecdsa sign: %w", err)
	}

	n := priv.Curve.Params().N
	halfN := new(big.Int).Rsh(n, 1)
	isHigh := s.Cmp(halfN) > 0
	if highS && !isHigh {
		s = new(big.Int).Sub(n, s)
	} else if !highS && isHigh {
		s = new(big.Int).Sub(n, s)
	}

	sig := make([]byte, 64)
	r.FillBytes(sig[0:32])
	s.FillBytes(sig[32:64])
	return sig, nil
}

// SignES256DER computes an ASN.1 DER-encoded ECDSA signature over Sig_structure.
// RFC 9053 §2.1 requires raw r||s, so DER signatures MUST be rejected by COSE verifiers.
func SignES256DER(priv *ecdsa.PrivateKey, bodyProtected, externalAAD, payload []byte) ([]byte, error) {
	tbs := SigStructure(bodyProtected, externalAAD, payload)
	digest := sha256.Sum256(tbs)
	return ecdsa.SignASN1(rand.Reader, priv, digest[:])
}

// SignEdDSA computes a 64-byte Ed25519 signature over Sig_structure (RFC 9053 §2.2).
func SignEdDSA(priv ed25519.PrivateKey, bodyProtected, externalAAD, payload []byte) []byte {
	tbs := SigStructure(bodyProtected, externalAAD, payload)
	return ed25519.Sign(priv, tbs)
}

// BuildSign1 assembles a COSE_Sign1 4-element array with optional CBOR tag.
func BuildSign1(tag *uint64, protectedEncoded cbor.Raw, unprotected cbor.Raw, payload []byte, sig []byte) cbor.Raw {
	arr := cbor.Array(
		protectedEncoded,
		unprotected,
		cbor.Bytes(payload),
		cbor.Bytes(sig),
	)
	if tag != nil {
		return cbor.Tag(*tag, arr)
	}
	return arr
}
