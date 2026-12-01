package cose

// KindWebAuthnAttestation targets WebAuthn / Passkey registration attestation
// server verifiers (e.g., go-webauthn, @simplewebauthn/server).
const KindWebAuthnAttestation = "webauthn_attestation"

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
