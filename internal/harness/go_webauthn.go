package harness

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/DelaxSS/coselimbo/internal/cose"
	fx "github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
)

// GoWebAuthnAdapter wraps github.com/go-webauthn/webauthn for WebAuthn
// registration attestation verification.
type GoWebAuthnAdapter struct{}

func NewGoWebAuthnAdapter() *GoWebAuthnAdapter { return &GoWebAuthnAdapter{} }

func (a *GoWebAuthnAdapter) Name() string          { return "go-webauthn" }
func (a *GoWebAuthnAdapter) Language() string      { return "Go" }
func (a *GoWebAuthnAdapter) Library() string       { return "github.com/go-webauthn/webauthn" }
func (a *GoWebAuthnAdapter) SupportedKind() string { return cose.KindWebAuthnAttestation }

func (a *GoWebAuthnAdapter) RunBatch(_ context.Context, reqs []Request) ([]Response, error) {
	out := make([]Response, 0, len(reqs))
	for _, req := range reqs {
		out = append(out, a.evalOne(req))
	}
	return out, nil
}

type dummyWebAuthnUser struct{}

func (dummyWebAuthnUser) WebAuthnID() []byte                         { return []byte("coselimbo-user-1") }
func (dummyWebAuthnUser) WebAuthnName() string                       { return "coselimbo" }
func (dummyWebAuthnUser) WebAuthnDisplayName() string                { return "CoseLimbo Test User" }
func (dummyWebAuthnUser) WebAuthnCredentials() []webauthn.Credential { return nil }

func (a *GoWebAuthnAdapter) evalOne(req Request) (resp Response) {
	defer func() {
		if r := recover(); r != nil {
			resp = Response{
				ID:     req.ID,
				Status: StatusError,
				Error:  fmt.Sprintf("panic: %v", r),
			}
		}
	}()

	in := req.WebAuthnInput
	if in == nil {
		return Response{ID: req.ID, Status: StatusError, Error: "missing webauthn_input"}
	}

	wa, err := webauthn.New(&webauthn.Config{
		RPID:          in.RPID,
		RPDisplayName: "CoseLimbo RP",
		RPOrigins:     []string{in.Origin},
	})
	if err != nil {
		return Response{ID: req.ID, Status: StatusError, Error: fmt.Sprintf("webauthn.New: %v", err)}
	}

	rawBody, err := json.Marshal(map[string]any{
		"id":    in.CredentialID,
		"rawId": in.CredentialID,
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    in.ClientDataJSONB64,
			"attestationObject": in.AttestationObjectB64,
		},
	})
	if err != nil {
		return Response{ID: req.ID, Status: StatusError, Error: fmt.Sprintf("marshal response json: %v", err)}
	}

	parsedResp, err := protocol.ParseCredentialCreationResponseBytes(rawBody)
	if err != nil {
		return Response{ID: req.ID, Status: StatusReject, Error: err.Error()}
	}

	uvReq := protocol.VerificationDiscouraged
	if in.RequireUV {
		uvReq = protocol.VerificationRequired
	}

	session := webauthn.SessionData{
		Challenge:        in.Challenge,
		RelyingPartyID:   in.RPID,
		Origin:           in.Origin,
		UserID:           []byte("coselimbo-user-1"),
		UserVerification: uvReq,
		CredParams: []protocol.CredentialParameter{
			{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
			{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgEdDSA},
			{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgRS256},
		},
	}

	cred, err := wa.CreateCredential(dummyWebAuthnUser{}, session, parsedResp)
	if err != nil {
		return Response{ID: req.ID, Status: StatusReject, Error: err.Error()}
	}

	return Response{
		ID:           req.ID,
		Status:       StatusAccept,
		CredentialID: base64.RawURLEncoding.EncodeToString(cred.ID),
		ParsedAlg:    extractCOSEKeyAlg(cred.PublicKey),
	}
}

func extractCOSEKeyAlg(pubKeyCBOR []byte) string {
	if len(pubKeyCBOR) == 0 {
		return ""
	}
	if key, err := webauthncose.ParsePublicKey(pubKeyCBOR); err == nil {
		switch k := key.(type) {
		case webauthncose.EC2PublicKeyData:
			return strconv.FormatInt(k.Algorithm, 10)
		case webauthncose.OKPPublicKeyData:
			return strconv.FormatInt(k.Algorithm, 10)
		case webauthncose.RSAPublicKeyData:
			return strconv.FormatInt(k.Algorithm, 10)
		}
	}
	var m map[any]any
	if err := fx.Unmarshal(pubKeyCBOR, &m); err == nil {
		if v, ok := lookupIntKey(m, 3); ok {
			return formatGoValue(v)
		}
	}
	return ""
}
