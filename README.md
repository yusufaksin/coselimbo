# CoseLimbo

Cross-library differential conformance harness, pathological wire-encoder, and grammar-guided fuzzer for **CBOR** (RFC 8949), **COSE** (`COSE_Sign1` / `COSE_Key`, RFC 9052/9053), and **WebAuthn / Passkey** registration attestation (W3C WebAuthn Level 2/3), modeled after [x509-limbo](https://github.com/C2SP/x509-limbo).

Standard libraries refuse to emit malformed or non-canonical wire encodings by design. CoseLimbo includes a zero-dependency wire-level CBOR encoder that constructs pathological inputs deliberately (overlong integer widths, duplicate or type-colliding map keys, indefinite-length containers, trailing bytes, ECDSA high-S/DER signatures, off-curve P-256 keys, duplicate `clientDataJSON` keys), runs them against **12 real production libraries** across Go and Node.js, and flags both cross-library **divergences** (`ACCEPT` vs `REJECT` or parsed-field mismatches) and unanimous **silent spec violations** (cases where every tested library silently accepts an `Expected=REJECT` input).

## Live Scorecard

Running `coselimbo run` writes a zero-CDN, single-file static HTML scorecard to `docs/index.html` (ready for GitHub Pages) and `results/scorecard.html`, alongside `results/matrix.json` and `results/report.md`.

## Tested Production Libraries (12 Adapters)

| Adapter | Language | Library & Version | Layer |
|---|---|---|---|
| `go-cose` | Go | `github.com/veraison/go-cose` `v1.3.0` | `cose_sign1` |
| `go-ldclabs-cose` | Go | `github.com/ldclabs/cose` `v1.4.0` | `cose_sign1` |
| `node-cose-js` | Node.js | `cose-js` `0.9.0` | `cose_sign1` |
| `go-fxamacker-default` | Go | `github.com/fxamacker/cbor/v2` `v2.10.0` (default) | `cbor` |
| `go-fxamacker-ctap2` | Go | `github.com/fxamacker/cbor/v2` `v2.10.0` (CTAP2 strict) | `cbor` |
| `go-ugorji-cbor` | Go | `github.com/ugorji/go/codec` `v1.3.2` (`CborHandle`) | `cbor` |
| `node-cbor-x` | Node.js | `cbor-x` `1.6.9` | `cbor` |
| `node-cbor` | Node.js | `cbor` `9.0.2` | `cbor` |
| `node-cborg` | Node.js | `cborg` `7.0.0` (`useMaps: true`) | `cbor` |
| `node-cbor2` | Node.js | `cbor2` `2.4.2` | `cbor` |
| `go-webauthn` | Go | `github.com/go-webauthn/webauthn` `v0.18.2` | `webauthn_attestation` |
| `node-simplewebauthn` | Node.js | `@simplewebauthn/server` `14.1.0` | `webauthn_attestation` |

## Selected Live Findings

The table below summarizes concrete divergences and spec violations reproduced directly by CoseLimbo's 70-case corpus and grammar-guided fuzzer (`--seed 42 --iters 250`):

| Layer | Affected Library | Finding | Evidence / Impact |
|---|---|---|---|
| CBOR (Fuzzer) | `ugorji/go/codec v1.3.2` | Stale tail-byte corruption on duplicate map key type change | 21B PoC `a40126035f426161426262ff039f0102ff20f98000` repeats key `3` (`indef bstr "aabb"` then `indef array [1,2]`). Other decoders yield `[1,2]`; `ugorji` overwrites the first 2 bytes of the reused byte slice and leaves stale `"bb"` (`h'01026262'`). |
| CBOR | `ugorji/go/codec v1.3.2` | Silent trailing garbage acceptance | Only CBOR adapter out of 7 that accepts `cbor-trailing-garbage` (RFC 8949 §5.1). |
| CBOR | `cbor-x 1.6.9` | Integer-to-string key coercion clobbers `COSE_Key` / headers | Default plain-Object decoding collapses integer key `1` into string `"1"`, silently dropping `1: -7` in `{1: -7, "1": -8}` and `1: "EC2"` in `cose-key-type-confusion`. |
| COSE | `ldclabs/cose v1.4.0` | Wrong CBOR tag confusion (Tag 98 / Tag 999 accepted as `COSE_Sign1`) | Strips arbitrary CBOR tags before unmarshaling, accepting `cose-wrong-tag-98` (`COSE_Sign`) and `cose-wrong-tag-999` while `go-cose` and `cose-js` reject both. Also accepts unprotected-only `alg`. |
| COSE | `cose-js 0.9.0` | Unprotected `alg`, ignored `crit`, indefinite-length acceptance, and `body_protected` re-encoding | Accepts `cose-alg-only-unprotected`, `cose-crit-missing-referenced-label`, `cose-crit-empty-array`, `cose-crit-in-unprotected`, `cose-prot-indef-bstr`, and `cose-indef-outer-array`. Rejects valid `cose-prot-noncanonical-alg-width` because it re-encodes `body_protected` before verifying `Sig_structure`. |
| COSE | `veraison/go-cose v1.3.0`, `ldclabs/cose v1.4.0`, `cose-js 0.9.0` | Unanimous `crit` handling gaps & cross-bucket header duplicates | All 3 COSE verifiers accept `cose-crit-unknown-label` (`crit=[999]`) and `cose-crit-duplicate-label` (`crit=[1,1]`). Both `veraison/go-cose` and `cose-js` also accept conflicting `alg`/`kid` across protected and unprotected buckets (rejected by `ldclabs/cose`). |
| WebAuthn | `go-webauthn v0.18.2` & `@simplewebauthn/server 14.1.0` | Unanimous registration of invalid `COSE_Key` and duplicate `clientDataJSON` keys | Both Passkey server libraries accept an off-curve P-256 point (`(x, y^1)`), `alg=-7` paired with `kty=1` (OKP), 31-byte and 33-byte P-256 `x` coordinates, and duplicate `"origin"` / `"challenge"` JSON keys (last-key-wins). |
| WebAuthn | `go-webauthn v0.18.2` vs `@simplewebauthn/server 14.1.0` | Origin normalization & non-canonical CBOR int width divergence | `go-webauthn` accepts `https://example.com/` (RFC 6454 trailing-slash violation), `https://example.com:443`, `https://EXAMPLE.COM`, and non-canonical 2/4-byte integer widths inside `COSE_Key`; `@simplewebauthn/server` rejects all four. |

## Quickstart

Requirements: Go 1.24+ (tested on Go 1.27.2) and Node.js 24+.

```bash
# 1. Install Node.js harness dependencies
cd harnesses/node
npm ci --no-audit --no-fund
cd ../..

# 2. Run the 70-case corpus across all 12 production libraries
go run ./cmd/coselimbo run

# 3. Run the deterministic grammar-guided fuzzer + delta-minimizer
go run ./cmd/coselimbo fuzz --seed 42 --iters 250

# 4. List all corpus vectors
go run ./cmd/coselimbo list

# 5. Run static checks and unit tests
go vet ./...
go test -count=1 ./...
```

On Windows PowerShell where `npm.ps1` execution policy may be restricted, invoke `npm.cmd ci --no-audit --no-fund`.

### Generated Artifacts

- `results/matrix.json` - Full machine-readable matrix, wire hex, verdicts, and compliance stats.
- `results/report.md` - Markdown summary of divergences, silent spec violations, and adapter matrices.
- `results/scorecard.html` and `docs/index.html` - Self-contained dark-themed interactive scorecard.
- `results/fuzz_findings.json` - Deduplicated, delta-minimized PoC vectors from `coselimbo fuzz`.

## Adding a New Language Adapter

External harnesses communicate via a single batch **JSON stdin -> stdout** protocol (`internal/harness/protocol.go`). Each adapter reads a JSON array of `Request` objects on stdin and writes a JSON array of `Response` objects to stdout.

### Request Schema (`[]Request`)

```json
[
  {
    "id": "cose-valid-es256-tagged",
    "kind": "cose_sign1",
    "input_hex": "d28443a10126...",
    "key_jwk": { "kty": "EC", "crv": "P-256", "alg": "ES256", "kid": "es256-key-1", "x": "...", "y": "..." },
    "webauthn_input": null
  }
]
```

Supported `kind` values: `"cbor"`, `"cose_sign1"`, `"webauthn_attestation"`.

### Response Schema (`[]Response`)

```json
[
  {
    "id": "cose-valid-es256-tagged",
    "status": "ACCEPT",
    "parsed_alg": "-7",
    "parsed_kid": "65733235362d6b65792d31",
    "credential_id": "",
    "payload_hex": "636f73656c696d626f...",
    "error": ""
  }
]
```

Valid `status` values:
- `ACCEPT` - Input parsed and (for COSE/WebAuthn) cryptographically verified.
- `REJECT` - Input rejected as malformed or invalid.
- `UNSUPPORTED` - Feature/algorithm is intentionally unimplemented (excluded from divergence detection so missing algorithms do not create false positives).
- `ERROR` - Harness crash, panic, or protocol failure.

Register new subprocess adapters (e.g., Rust `coset`/`ciborium`, Python `pycose`/`cbor2`, Java/C) via `harness.NewSubprocessAdapter(...)` in `internal/harness/registry.go`.

## Project Architecture

```text
.
├── cmd/coselimbo/           # CLI entrypoint (run, fuzz, list)
├── internal/
│   ├── cbor/                # Zero-dependency canonical + pathological CBOR wire-encoder
│   ├── cose/                # Deterministic ES256/EdDSA keys, Sig_structure signing, 42-case CBOR/COSE corpus
│   ├── webauthn/            # Deterministic WebAuthn L2/L3 fixture & 28-case Passkey corpus
│   ├── harness/             # Batch JSON protocol, subprocess runner, 6 Go adapters + registry
│   ├── oracle/              # Divergence detection, UNSUPPORTED filtering, SPEC_VIOLATION & compliance engine
│   ├── mutate/              # Grammar-guided CBOR/COSE/WebAuthn mutator + lockstep batched delta-minimizer
│   └── report/              # Matrix JSON, Markdown report, terminal summary, and static HTML scorecard
├── harnesses/node/          # 6 Node.js harness scripts (cose-js, cbor-x, cbor, cborg, cbor2, @simplewebauthn/server)
├── docs/index.html          # GitHub Pages static HTML scorecard
└── .github/workflows/ci.yml # Go + Node 24 CI verification workflow
```

## Responsible Disclosure

CoseLimbo is a defensive conformance testing and protocol security research harness intended to help library maintainers and Relying Parties harden CBOR, COSE, and WebAuthn/Passkey implementations. All tests run locally against deterministic synthetic keys and fixtures (`example.com`). If you use CoseLimbo to uncover an exploitable vulnerability in a third-party library or service, please report it privately to the respective maintainers through their security disclosure channels before publishing exploits.

## License

MIT - see [LICENSE](LICENSE).
