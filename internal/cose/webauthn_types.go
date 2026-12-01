package cose

// WebAuthn corpus kinds targeting Passkey registration and login verifiers.
const (
	KindWebAuthnAttestation = "webauthn_attestation"
	KindWebAuthnAssertion   = "webauthn_assertion"
)

// WebAuthnInput carries the complete WebAuthn Level 2/3 registration ceremony
// parameters and raw attestation payload exchanged over the JSON harness protocol.
type WebAuthnInput struct {
	RPID                 string `json:"rp_id"`
	Origin               string `json:"origin"`
	Challenge            string `json:"challenge"`              // base64url (no padding)
	RequireUV            bool   `json:"require_uv"`             // true -> UserVerificationRequired
	CredentialID         string `json:"credential_id"`          // base64url (no padding)
	ClientDataJSONB64    string `json:"client_data_json_b64"`   // base64url (no padding)
	AttestationObjectB64 string `json:"attestation_object_b64"` // base64url (no padding)
}

// WebAuthnAssertionInput carries a complete WebAuthn Level 2/3 login/assertion
// ceremony fixture with stored credential material and prior signCount.
type WebAuthnAssertionInput struct {
	RPID              string `json:"rp_id"`
	Origin            string `json:"origin"`
	Challenge         string `json:"challenge"`           // base64url (no padding)
	RequireUV         bool   `json:"require_uv"`          // true -> UserVerificationRequired
	PrevSignCount     uint32 `json:"prev_sign_count"`     // stored prior signCount (e.g. 10)
	CredentialID      string `json:"credential_id"`       // base64url (no padding)
	CredentialAlg     int64  `json:"credential_alg"`      // -7 (ES256) or -8 (EdDSA)
	PublicKeyCOSEB64  string `json:"public_key_cose_b64"` // base64url of stored COSE_Key CBOR
	PublicKeyPEM      string `json:"public_key_pem"`      // SPKI PEM (for fido2-lib)
	ClientDataJSONB64 string `json:"client_data_json_b64"`
	AuthDataB64       string `json:"auth_data_b64"`
	SignatureB64      string `json:"signature_b64"`
}
