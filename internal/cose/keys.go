// Package cose generates deterministic test keys, cryptographically signed
// COSE_Sign1 messages (RFC 9052/9053), and a corpus of pathological CBOR,
// COSE_Sign1, and COSE_Key test vectors for differential testing.
package cose

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"

	"github.com/yusufaksin/coselimbo/internal/cbor"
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

type asn1ECDSASig struct {
	R, S *big.Int
}

// DefaultTestKeys deterministically derives P-256 (ES256) and Ed25519 (EdDSA)
// key pairs from fixed domain-separated seeds so every run uses identical keys.
func DefaultTestKeys() (*TestKeys, error) {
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

// SignP256Deterministic computes a 100% deterministic P-256 ECDSA signature (r, s)
// over a 32-byte SHA-256 digest without invoking crypto/rand or Go's internal
// randutil.MaybeReadByte nondeterminism. Uses crypto/ecdh for scalar multiplication.
func SignP256Deterministic(priv *ecdsa.PrivateKey, digest []byte, highS bool) (*big.Int, *big.Int, error) {
	n := priv.Curve.Params().N
	nMinus1 := new(big.Int).Sub(n, big.NewInt(1))
	halfN := new(big.Int).Rsh(n, 1)

	dBytes := make([]byte, 32)
	priv.D.FillBytes(dBytes)
	z := new(big.Int).SetBytes(digest)

	for ctr := uint32(0); ctr < 1024; ctr++ {
		h := sha256.New()
		h.Write([]byte("coselimbo-deterministic-p256-nonce-v1"))
		h.Write(dBytes)
		h.Write(digest)
		var cbuf [4]byte
		binary.BigEndian.PutUint32(cbuf[:], ctr)
		h.Write(cbuf[:])
		kSeed := h.Sum(nil)

		k := new(big.Int).SetBytes(kSeed)
		k.Mod(k, nMinus1)
		k.Add(k, big.NewInt(1)) // k in [1, N-1]

		kBytes := make([]byte, 32)
		k.FillBytes(kBytes)
		ecdhK, err := ecdh.P256().NewPrivateKey(kBytes)
		if err != nil {
			continue
		}
		pubBytes := ecdhK.PublicKey().Bytes()
		if len(pubBytes) != 65 || pubBytes[0] != 0x04 {
			continue
		}

		r := new(big.Int).SetBytes(pubBytes[1:33])
		r.Mod(r, n)
		if r.Sign() == 0 {
			continue
		}

		kInv := new(big.Int).ModInverse(k, n)
		if kInv == nil {
			continue
		}
		s := new(big.Int).Mul(r, priv.D)
		s.Add(s, z)
		s.Mul(s, kInv)
		s.Mod(s, n)
		if s.Sign() == 0 {
			continue
		}

		isHigh := s.Cmp(halfN) > 0
		if highS && !isHigh {
			s = new(big.Int).Sub(n, s)
		} else if !highS && isHigh {
			s = new(big.Int).Sub(n, s)
		}
		return r, s, nil
	}
	return nil, nil, fmt.Errorf("failed to derive deterministic P-256 nonce")
}

// SignP256DERDeterministic computes a deterministic ASN.1 DER P-256 signature.
func SignP256DERDeterministic(priv *ecdsa.PrivateKey, digest []byte, highS bool) ([]byte, error) {
	r, s, err := SignP256Deterministic(priv, digest, highS)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(asn1ECDSASig{R: r, S: s})
}

// DeterministicECDSASigner wraps a P-256 *ecdsa.PrivateKey as a crypto.Signer
// whose Sign method produces bit-identical ASN.1 DER signatures (for use with
// x509.CreateCertificate).
type DeterministicECDSASigner struct {
	Priv *ecdsa.PrivateKey
}

func (s DeterministicECDSASigner) Public() crypto.PublicKey {
	return &s.Priv.PublicKey
}

func (s DeterministicECDSASigner) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	return SignP256DERDeterministic(s.Priv, digest, false)
}

// DeterministicReader yields deterministic pseudo-random bytes from a seed label.
type DeterministicReader struct {
	seed []byte
	ctr  uint64
	buf  []byte
}

func NewDeterministicReader(seed string) *DeterministicReader {
	sum := sha256.Sum256([]byte(seed))
	return &DeterministicReader{seed: sum[:]}
}

func (r *DeterministicReader) Read(p []byte) (int, error) {
	written := 0
	for written < len(p) {
		if len(r.buf) == 0 {
			h := sha256.New()
			h.Write(r.seed)
			var cbuf [8]byte
			binary.BigEndian.PutUint64(cbuf[:], r.ctr)
			h.Write(cbuf[:])
			r.ctr++
			r.buf = h.Sum(nil)
		}
		n := copy(p[written:], r.buf)
		r.buf = r.buf[n:]
		written += n
	}
	return written, nil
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

// SignES256Raw computes a deterministic ES256 (P-256 + SHA-256) signature over
// Sig_structure formatted as 64-byte IEEE P1363 raw r||s (RFC 9053 §2.1).
func SignES256Raw(priv *ecdsa.PrivateKey, bodyProtected, externalAAD, payload []byte, highS bool) ([]byte, error) {
	tbs := SigStructure(bodyProtected, externalAAD, payload)
	digest := sha256.Sum256(tbs)

	r, s, err := SignP256Deterministic(priv, digest[:], highS)
	if err != nil {
		return nil, fmt.Errorf("ecdsa sign: %w", err)
	}

	sig := make([]byte, 64)
	r.FillBytes(sig[0:32])
	s.FillBytes(sig[32:64])
	return sig, nil
}

// SignES256DER computes a deterministic ASN.1 DER-encoded ECDSA signature over Sig_structure.
func SignES256DER(priv *ecdsa.PrivateKey, bodyProtected, externalAAD, payload []byte) ([]byte, error) {
	tbs := SigStructure(bodyProtected, externalAAD, payload)
	digest := sha256.Sum256(tbs)
	return SignP256DERDeterministic(priv, digest[:], false)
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
