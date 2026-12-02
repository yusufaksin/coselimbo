package harness

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/yusufaksin/coselimbo/internal/cose"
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

// GoWebAuthnAssertionAdapter wraps github.com/go-webauthn/webauthn for WebAuthn
// login/assertion verification.
type GoWebAuthnAssertionAdapter struct{}

func NewGoWebAuthnAssertionAdapter() *GoWebAuthnAssertionAdapter {
	return &GoWebAuthnAssertionAdapter{}
}

func (a *GoWebAuthnAssertionAdapter) Name() string          { return "go-webauthn-assert" }
func (a *GoWebAuthnAssertionAdapter) Language() string      { return "Go" }
func (a *GoWebAuthnAssertionAdapter) Library() string       { return "github.com/go-webauthn/webauthn" }
func (a *GoWebAuthnAssertionAdapter) SupportedKind() string { return cose.KindWebAuthnAssertion }

func (a *GoWebAuthnAssertionAdapter) RunBatch(_ context.Context, reqs []Request) ([]Response, error) {
	out := make([]Response, 0, len(reqs))
	for _, req := range reqs {
		out = append(out, a.evalOne(req))
	}
	return out, nil
}

type dummyWebAuthnUser struct {
	creds []webauthn.Credential
}

func (u dummyWebAuthnUser) WebAuthnID() []byte                         { return []byte("coselimbo-user-1") }
func (u dummyWebAuthnUser) WebAuthnName() string                       { return "coselimbo" }
func (u dummyWebAuthnUser) WebAuthnDisplayName() string                { return "CoseLimbo Test User" }
func (u dummyWebAuthnUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (a *GoWebAuthnAdapter) evalOne(req Request) (resp Response) {
	defer func() {
		if r := recover(); r != nil {
			resp = Response{
				ID:     req.ID,
				Status: StatusError,
				Error:  fmt.Sprintf("PANIC: %v", r),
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

func (a *GoWebAuthnAssertionAdapter) evalOne(req Request) (resp Response) {
	defer func() {
		if r := recover(); r != nil {
			resp = Response{
				ID:     req.ID,
				Status: StatusError,
				Error:  fmt.Sprintf("PANIC: %v", r),
			}
		}
	}()

	in := req.WebAuthnAssertionInput
	if in == nil {
		return Response{ID: req.ID, Status: StatusError, Error: "missing webauthn_assertion_input"}
	}

	wa, err := webauthn.New(&webauthn.Config{
		RPID:          in.RPID,
		RPDisplayName: "CoseLimbo RP",
		RPOrigins:     []string{in.Origin},
	})
	if err != nil {
		return Response{ID: req.ID, Status: StatusError, Error: fmt.Sprintf("webauthn.New: %v", err)}
	}

	credIDBytes, err := base64.RawURLEncoding.DecodeString(in.CredentialID)
	if err != nil {
		return Response{ID: req.ID, Status: StatusError, Error: fmt.Sprintf("decode credID: %v", err)}
	}
	pubKeyBytes, err := base64.RawURLEncoding.DecodeString(in.PublicKeyCOSEB64)
	if err != nil {
		return Response{ID: req.ID, Status: StatusError, Error: fmt.Sprintf("decode pubkey: %v", err)}
	}

	rawBody, err := json.Marshal(map[string]any{
		"id":    in.CredentialID,
		"rawId": in.CredentialID,
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    in.ClientDataJSONB64,
			"authenticatorData": in.AuthDataB64,
			"signature":         in.SignatureB64,
		},
	})
	if err != nil {
		return Response{ID: req.ID, Status: StatusError, Error: fmt.Sprintf("marshal assertion json: %v", err)}
	}

	parsedResp, err := protocol.ParseCredentialRequestResponseBytes(rawBody)
	if err != nil {
		return Response{ID: req.ID, Status: StatusReject, Error: err.Error()}
	}

	uvReq := protocol.VerificationDiscouraged
	if in.RequireUV {
		uvReq = protocol.VerificationRequired
	}

	user := dummyWebAuthnUser{
		creds: []webauthn.Credential{
			{
				ID:        credIDBytes,
				PublicKey: pubKeyBytes,
				Authenticator: webauthn.Authenticator{
					SignCount: in.PrevSignCount,
				},
			},
		},
	}

	session := webauthn.SessionData{
		Challenge:            in.Challenge,
		RelyingPartyID:       in.RPID,
		Origin:               in.Origin,
		UserID:               []byte("coselimbo-user-1"),
		AllowedCredentialIDs: [][]byte{credIDBytes},
		UserVerification:     uvReq,
	}

	cred, err := wa.ValidateLogin(user, session, parsedResp)
	if err != nil {
		return Response{ID: req.ID, Status: StatusReject, Error: err.Error()}
	}

	// Report standard alg; append clone_warning=true if go-webauthn returned err==nil
	// while setting CloneWarning (a critical API footgun if callers only check err!).
	algSummary := strconv.FormatInt(in.CredentialAlg, 10)
	if cred.Authenticator.CloneWarning {
		algSummary += ",clone_warning=true"
	}

	return Response{
		ID:           req.ID,
		Status:       StatusAccept,
		CredentialID: base64.RawURLEncoding.EncodeToString(cred.ID),
		ParsedAlg:    algSummary,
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
