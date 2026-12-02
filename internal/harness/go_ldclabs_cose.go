package harness

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"strconv"

	"github.com/yusufaksin/coselimbo/internal/cose"
	ldcose "github.com/ldclabs/cose/cose"
	ldkey "github.com/ldclabs/cose/key"
	ldecdsa "github.com/ldclabs/cose/key/ecdsa"
	lded25519 "github.com/ldclabs/cose/key/ed25519"
)

// GoLDCLabsCOSEAdapter wraps github.com/ldclabs/cose as a second independent Go
// COSE_Sign1 verifier.
type GoLDCLabsCOSEAdapter struct{}

func NewGoLDCLabsCOSEAdapter() *GoLDCLabsCOSEAdapter { return &GoLDCLabsCOSEAdapter{} }

func (a *GoLDCLabsCOSEAdapter) Name() string          { return "go-ldclabs-cose" }
func (a *GoLDCLabsCOSEAdapter) Language() string      { return "Go" }
func (a *GoLDCLabsCOSEAdapter) Library() string       { return "github.com/ldclabs/cose" }
func (a *GoLDCLabsCOSEAdapter) SupportedKind() string { return cose.KindCOSESign1 }

func (a *GoLDCLabsCOSEAdapter) RunBatch(_ context.Context, reqs []Request) ([]Response, error) {
	out := make([]Response, 0, len(reqs))
	for _, req := range reqs {
		out = append(out, a.evalOne(req))
	}
	return out, nil
}

func (a *GoLDCLabsCOSEAdapter) evalOne(req Request) (resp Response) {
	defer func() {
		if r := recover(); r != nil {
			resp = Response{
				ID:     req.ID,
				Status: StatusError,
				Error:  fmt.Sprintf("panic: %v", r),
			}
		}
	}()

	raw, err := hex.DecodeString(req.InputHex)
	if err != nil {
		return Response{ID: req.ID, Status: StatusError, Error: fmt.Sprintf("invalid input_hex: %v", err)}
	}
	if req.KeyJWK == nil {
		return Response{ID: req.ID, Status: StatusError, Error: "missing key_jwk"}
	}

	verifier, err := ldcoseVerifierFromJWK(req.KeyJWK)
	if err != nil {
		return Response{ID: req.ID, Status: StatusError, Error: fmt.Sprintf("invalid key_jwk: %v", err)}
	}

	msg, err := ldcose.VerifySign1Message[[]byte](verifier, raw, nil)
	if err != nil {
		return Response{ID: req.ID, Status: StatusReject, Error: err.Error()}
	}

	parsedAlg := extractLDCOSEAlg(msg)
	parsedKid := extractLDCOSEKid(msg)

	return Response{
		ID:         req.ID,
		Status:     StatusAccept,
		ParsedAlg:  parsedAlg,
		ParsedKid:  parsedKid,
		PayloadHex: hex.EncodeToString(msg.Payload),
	}
}

func ldcoseVerifierFromJWK(jwk *cose.KeyJWK) (ldkey.Verifier, error) {
	switch jwk.Alg {
	case "ES256":
		xBytes, err := base64.RawURLEncoding.DecodeString(jwk.X)
		if err != nil {
			return nil, fmt.Errorf("decode x: %w", err)
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(jwk.Y)
		if err != nil {
			return nil, fmt.Errorf("decode y: %w", err)
		}
		pub := &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(xBytes),
			Y:     new(big.Int).SetBytes(yBytes),
		}
		k, err := ldecdsa.KeyFromPublic(pub)
		if err != nil {
			return nil, err
		}
		return ldecdsa.NewVerifier(k)
	case "EdDSA":
		xBytes, err := base64.RawURLEncoding.DecodeString(jwk.X)
		if err != nil {
			return nil, fmt.Errorf("decode ed25519 x: %w", err)
		}
		pub := ed25519.PublicKey(xBytes)
		k, err := lded25519.KeyFromPublic(pub)
		if err != nil {
			return nil, err
		}
		return lded25519.NewVerifier(k)
	default:
		return nil, fmt.Errorf("unsupported JWK alg %q", jwk.Alg)
	}
}

func extractLDCOSEAlg(msg *ldcose.Sign1Message[[]byte]) string {
	if msg.Protected.Has(1) {
		if alg, err := msg.Protected.GetInt64(1); err == nil {
			return strconv.FormatInt(alg, 10)
		}
		return formatGoValue(msg.Protected.Get(1))
	}
	if msg.Unprotected.Has(1) {
		if alg, err := msg.Unprotected.GetInt64(1); err == nil {
			return strconv.FormatInt(alg, 10)
		}
		return formatGoValue(msg.Unprotected.Get(1))
	}
	return ""
}

func extractLDCOSEKid(msg *ldcose.Sign1Message[[]byte]) string {
	if msg.Protected.Has(4) {
		if b, err := msg.Protected.GetBytes(4); err == nil && len(b) > 0 {
			return hex.EncodeToString(b)
		}
		return formatGoValue(msg.Protected.Get(4))
	}
	if msg.Unprotected.Has(4) {
		if b, err := msg.Unprotected.GetBytes(4); err == nil && len(b) > 0 {
			return hex.EncodeToString(b)
		}
		return formatGoValue(msg.Unprotected.Get(4))
	}
	return ""
}
