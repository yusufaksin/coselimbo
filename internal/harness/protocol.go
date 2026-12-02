// Package harness defines the standardized JSON stdin -> stdout batch protocol
// and concrete adapters for Go and Node.js CBOR/COSE production libraries.
package harness

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"time"

	"github.com/yusufaksin/coselimbo/internal/cose"
)

const (
	StatusAccept      = "ACCEPT"
	StatusReject      = "REJECT"
	StatusUnsupported = "UNSUPPORTED"
	StatusError       = "ERROR"
)

// Request is a single test item sent to a language harness over JSON.
type Request struct {
	ID                     string                       `json:"id"`
	Kind                   string                       `json:"kind"` // "cbor" | "cose_sign1" | "webauthn_attestation" | "webauthn_assertion"
	InputHex               string                       `json:"input_hex"`
	KeyJWK                 *cose.KeyJWK                 `json:"key_jwk,omitempty"`
	WebAuthnInput          *cose.WebAuthnInput          `json:"webauthn_input,omitempty"`
	WebAuthnAssertionInput *cose.WebAuthnAssertionInput `json:"webauthn_assertion_input,omitempty"`
}

// Response is a single harness verdict returned over JSON.
type Response struct {
	ID           string `json:"id"`
	Status       string `json:"status"` // "ACCEPT" | "REJECT" | "UNSUPPORTED" | "ERROR"
	ParsedAlg    string `json:"parsed_alg,omitempty"`
	ParsedKid    string `json:"parsed_kid,omitempty"`
	CredentialID string `json:"credential_id,omitempty"`
	PayloadHex   string `json:"payload_hex,omitempty"`
	Error        string `json:"error,omitempty"`
}

// Adapter executes a batch of requests against a specific CBOR or COSE library.
type Adapter interface {
	Name() string
	Language() string
	Library() string
	SupportedKind() string
	RunBatch(ctx context.Context, reqs []Request) ([]Response, error)
}

// SubprocessAdapter runs an external harness binary/script communicating via
// JSON array on stdin -> JSON array on stdout.
type SubprocessAdapter struct {
	name          string
	language      string
	library       string
	supportedKind string
	command       string
	args          []string
	workDir       string
	timeout       time.Duration
}

// NewSubprocessAdapter creates an adapter backed by an external process.
func NewSubprocessAdapter(name, language, library, supportedKind, workDir, command string, args ...string) *SubprocessAdapter {
	return &SubprocessAdapter{
		name:          name,
		language:      language,
		library:       library,
		supportedKind: supportedKind,
		command:       command,
		args:          args,
		workDir:       workDir,
		timeout:       30 * time.Second,
	}
}

func (a *SubprocessAdapter) Name() string          { return a.name }
func (a *SubprocessAdapter) Language() string      { return a.language }
func (a *SubprocessAdapter) Library() string       { return a.library }
func (a *SubprocessAdapter) SupportedKind() string { return a.supportedKind }

func (a *SubprocessAdapter) RunBatch(ctx context.Context, reqs []Request) ([]Response, error) {
	if len(reqs) == 0 {
		return nil, nil
	}

	payload, err := json.Marshal(reqs)
	if err != nil {
		return nil, fmt.Errorf("marshal batch requests for %s: %w", a.name, err)
	}

	runCtx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, a.command, a.args...)
	if a.workDir != "" {
		cmd.Dir = a.workDir
	}
	cmd.Stdin = bytes.NewReader(payload)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("harness %s failed: %w (stderr: %s)", a.name, err, bytes.TrimSpace(stderr.Bytes()))
	}

	var resps []Response
	if err := json.Unmarshal(stdout.Bytes(), &resps); err != nil {
		return nil, fmt.Errorf("unmarshal harness %s output: %w (stdout: %s, stderr: %s)",
			a.name, err, bytes.TrimSpace(stdout.Bytes()), bytes.TrimSpace(stderr.Bytes()))
	}

	return resps, nil
}
