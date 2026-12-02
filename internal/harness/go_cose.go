package harness

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"strconv"

	"github.com/yusufaksin/coselimbo/internal/cose"
	gocose "github.com/veraison/go-cose"
)

// GoCOSEAdapter wraps github.com/veraison/go-cose for COSE_Sign1 verification.
type GoCOSEAdapter struct{}

func NewGoCOSEAdapter() *GoCOSEAdapter { return &GoCOSEAdapter{} }

func (a *GoCOSEAdapter) Name() string          { return "go-cose" }
func (a *GoCOSEAdapter) Language() string      { return "Go" }
func (a *GoCOSEAdapter) Library() string       { return "github.com/veraison/go-cose" }
func (a *GoCOSEAdapter) SupportedKind() string { return cose.KindCOSESign1 }

func (a *GoCOSEAdapter) RunBatch(_ context.Context, reqs []Request) ([]Response, error) {
	out := make([]Response, 0, len(reqs))
	for _, req := range reqs {
		out = append(out, a.evalOne(req))
	}
	return out, nil
}

func (a *GoCOSEAdapter) evalOne(req Request) (resp Response) {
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

	verifier, err := verifierFromJWK(req.KeyJWK)
	if err != nil {
		return Response{ID: req.ID, Status: StatusError, Error: fmt.Sprintf("invalid key_jwk: %v", err)}
	}

	var msg gocose.Sign1Message
	if len(raw) > 0 && (raw[0]>>5) == 4 {
		// Untagged CBOR array (major type 4) -> decode via UntaggedSign1Message.
		var untagged gocose.UntaggedSign1Message
		if err := untagged.UnmarshalCBOR(raw); err != nil {
			return Response{ID: req.ID, Status: StatusReject, Error: err.Error()}
		}
		msg = gocose.Sign1Message(untagged)
	} else {
		if err := msg.UnmarshalCBOR(raw); err != nil {
			return Response{ID: req.ID, Status: StatusReject, Error: err.Error()}
		}
	}

	if err := msg.Verify(nil, verifier); err != nil {
		return Response{ID: req.ID, Status: StatusReject, Error: err.Error()}
	}

	parsedAlg := extractGoCOSEAlg(&msg)
	parsedKid := extractGoCOSEKid(&msg)

	return Response{
		ID:         req.ID,
		Status:     StatusAccept,
		ParsedAlg:  parsedAlg,
		ParsedKid:  parsedKid,
		PayloadHex: hex.EncodeToString(msg.Payload),
	}
}

func verifierFromJWK(jwk *cose.KeyJWK) (gocose.Verifier, error) {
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
		return gocose.NewVerifier(gocose.AlgorithmES256, crypto.PublicKey(pub))
	case "EdDSA":
		xBytes, err := base64.RawURLEncoding.DecodeString(jwk.X)
		if err != nil {
			return nil, fmt.Errorf("decode ed25519 x: %w", err)
		}
		pub := ed25519.PublicKey(xBytes)
		return gocose.NewVerifier(gocose.AlgorithmEdDSA, crypto.PublicKey(pub))
	default:
		return nil, fmt.Errorf("unsupported JWK alg %q", jwk.Alg)
	}
}

func extractGoCOSEAlg(msg *gocose.Sign1Message) string {
	if alg, err := msg.Headers.Protected.Algorithm(); err == nil {
		return strconv.FormatInt(int64(alg), 10)
	}
	if v, ok := msg.Headers.Unprotected[gocose.HeaderLabelAlgorithm]; ok {
		return formatGoValue(v)
	}
	return ""
}

func extractGoCOSEKid(msg *gocose.Sign1Message) string {
	if v, ok := msg.Headers.Protected[gocose.HeaderLabelKeyID]; ok {
		if b, ok := v.([]byte); ok {
			return hex.EncodeToString(b)
		}
		return formatGoValue(v)
	}
	if v, ok := msg.Headers.Unprotected[gocose.HeaderLabelKeyID]; ok {
		if b, ok := v.([]byte); ok {
			return hex.EncodeToString(b)
		}
		return formatGoValue(v)
	}
	return ""
}
