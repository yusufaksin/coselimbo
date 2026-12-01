package harness

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/DelaxSS/coselimbo/internal/cose"
)

// DefaultAdapters constructs all 12 production library adapters (6 Go + 6 Node.js)
// spanning COSE_Sign1, CBOR, and WebAuthn/Passkey server layers.
func DefaultAdapters(rootDir string) ([]Adapter, error) {
	fxDefault, err := NewGoFxamackerDefaultAdapter()
	if err != nil {
		return nil, fmt.Errorf("init go-fxamacker-default: %w", err)
	}
	fxCTAP2, err := NewGoFxamackerCTAP2Adapter()
	if err != nil {
		return nil, fmt.Errorf("init go-fxamacker-ctap2: %w", err)
	}

	nodeDir := filepath.Join(rootDir, "harnesses", "node")
	if _, err := os.Stat(nodeDir); err != nil {
		return nil, fmt.Errorf("node harness directory not found at %s: %w", nodeDir, err)
	}

	nodeCoseJS := NewSubprocessAdapter(
		"node-cose-js",
		"Node.js",
		"cose-js",
		cose.KindCOSESign1,
		nodeDir,
		"node",
		filepath.Join(nodeDir, "cose_js.js"),
	)
	nodeCborX := NewSubprocessAdapter(
		"node-cbor-x",
		"Node.js",
		"cbor-x",
		cose.KindCBOR,
		nodeDir,
		"node",
		filepath.Join(nodeDir, "cbor_x.js"),
	)
	nodeCbor := NewSubprocessAdapter(
		"node-cbor",
		"Node.js",
		"cbor",
		cose.KindCBOR,
		nodeDir,
		"node",
		filepath.Join(nodeDir, "cbor_node.js"),
	)
	nodeCborg := NewSubprocessAdapter(
		"node-cborg",
		"Node.js",
		"cborg",
		cose.KindCBOR,
		nodeDir,
		"node",
		filepath.Join(nodeDir, "cborg_node.mjs"),
	)
	nodeCbor2 := NewSubprocessAdapter(
		"node-cbor2",
		"Node.js",
		"cbor2",
		cose.KindCBOR,
		nodeDir,
		"node",
		filepath.Join(nodeDir, "cbor2_node.mjs"),
	)
	nodeSimpleWebAuthn := NewSubprocessAdapter(
		"node-simplewebauthn",
		"Node.js",
		"@simplewebauthn/server",
		cose.KindWebAuthnAttestation,
		nodeDir,
		"node",
		filepath.Join(nodeDir, "simplewebauthn_node.mjs"),
	)

	return []Adapter{
		NewGoCOSEAdapter(),
		NewGoLDCLabsCOSEAdapter(),
		nodeCoseJS,
		fxDefault,
		fxCTAP2,
		NewGoUgorjiCBORAdapter(),
		nodeCborX,
		nodeCbor,
		nodeCborg,
		nodeCbor2,
		NewGoWebAuthnAdapter(),
		nodeSimpleWebAuthn,
	}, nil
}
