# CoseLimbo

Cross-library differential conformance harness, pathological wire-encoder, and grammar-guided fuzzer for **CBOR** (RFC 8949), **COSE** (`COSE_Sign1` / `COSE_Key`, RFC 9052/9053), and **WebAuthn / Passkey** registration & login ceremonies (W3C WebAuthn Level 2/3), modeled after [x509-limbo](https://github.com/C2SP/x509-limbo).

Standard libraries refuse to emit malformed or non-canonical wire encodings by design. CoseLimbo ships a zero-dependency CBOR wire encoder that constructs pathological inputs deliberately - overlong integers, duplicate or type-colliding keys, indefinite-length containers, trailing bytes, ECDSA high-S/DER/zero signatures, off-curve P-256 keys, malformed `fido-u2f`/`packed-x5c`/`tpm` attestations, `signCount` rollbacks, and duplicate `clientDataJSON` keys. It runs **110 static test vectors** and grammar-guided fuzz campaigns against **16 real production library adapters** across Go and Node.js, reporting:

- **Cross-library Divergences** (`ACCEPT` vs `REJECT` or parsed-field mismatches)
- **Silent Spec Violations** (`Expected=REJECT` inputs unanimously accepted by all participating libraries)
- **Unhandled Crashes / Potential DoS CVEs** (Go panics, Node `TypeError` / `RangeError` / `DataView` out-of-bounds reads)

## Live Scorecard

View the live scorecard at **[https://coselimbo.aksin.dev](https://coselimbo.aksin.dev)**. Running `coselimbo run` regenerates the self-contained static HTML scorecard at `docs/index.html` and `results/scorecard.html`, alongside `results/matrix.json` and `results/report.md`.

## Tested Production Libraries (16 Adapters across 4 Layers)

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
| `node-fido2-lib` | Node.js | `fido2-lib` `4.0.2` | `webauthn_attestation` |
| `go-webauthn-assert` | Go | `github.com/go-webauthn/webauthn` `v0.18.2` | `webauthn_assertion` |
| `node-simplewebauthn-assert` | Node.js | `@simplewebauthn/server` `14.1.0` | `webauthn_assertion` |
| `node-fido2-lib-assert` | Node.js | `fido2-lib` `4.0.2` | `webauthn_assertion` |

Corpus breakdown (**110 cases total** -> **47 divergences**, **5 crashes**, **23 spec violations**, **2 unanimous silent violations**):
- **WebAuthn Registration (`webauthn_attestation`):** 42 cases (`none`, `packed` self + X.509 `x5c`, `fido-u2f`, malformed `tpm`, `COSE_Key`, `authData`, `clientDataJSON`, origin)
- **WebAuthn Login / Assertion (`webauthn_assertion`):** 25 cases (`signCount` rollback/equal/zero, cross-ceremony `webauthn.create` replay, flags, `ED=1` extensions, DER/raw/zero/high-S/truncated signatures)
- **COSE (`cose_sign1`):** 30 cases (ES256/EdDSA, duplicate/conflicting headers, `crit`, indefinite-length, wrong tags, ECDSA malleability)
- **CBOR & `COSE_Key` (`cbor`):** 13 cases (non-canonical widths, duplicate/colliding keys, deep nesting, float16 `-0.0`/NaN, tags, trailing garbage, and the 17B `ugorji` corruption vector)

## Selected Live Findings (`v0.2.0`)

Concrete crashes, API footguns, data-corruption bugs, and spec violations reproduced directly by CoseLimbo's 110-case corpus and 600-iteration fuzzer (`--seed 1337 --iters 600`):

| Layer | Affected Library | Severity / Class | Evidence & Impact |
|---|---|---|---|
| WebAuthn Reg (Fuzzer) | `@simplewebauthn/server 14.1.0` | `CRASH / DoS` (`TypeError`) | Wrapping `attestationObject` in any CBOR tag (e.g. Tag `999` or `55799`) causes the CBOR decoder to return a `Tag` object instead of a `Map`, crashing with unhandled `TypeError: decodedAttestationObject.get is not a function`. |
| WebAuthn Reg | `@simplewebauthn/server 14.1.0` | `CRASH / DoS` (`TypeError`) | Empty `x5c: []` in `packed` attestation (`webauthn-packed-x5c-empty-array`) passes `undefined` to the cert decoder, crashing with unhandled `TypeError: Expected ArrayBuffer, SharedArrayBuffer, or ArrayBufferView`. |
| WebAuthn Reg | `@simplewebauthn/server 14.1.0` & `fido2-lib 4.0.2` | `CRASH / DoS` (`RangeError`) | Truncated or `0xffff`-length TPM `certInfo` / `pubArea` triggers unhandled `RangeError: Offset is outside the bounds of the DataView` (4/4 TPM cases in `@simplewebauthn/server`, 2/4 in `fido2-lib`; fixed upstream for `fido2-lib` in [fido2-lib#309](https://github.com/webauthn-open-source/fido2-lib/pull/309)). `go-webauthn` returns clean errors with 0 panics. |
| WebAuthn Login (Fuzzer) | `fido2-lib 4.0.2` | `CRASH / DoS` (`RangeError`) | 27-byte truncated login `authenticatorData` (`< 37` bytes) lacks bounds checking before `DataView` reads, throwing unhandled `RangeError: Offset is outside the bounds of the DataView` (fixed upstream in [fido2-lib#309](https://github.com/webauthn-open-source/fido2-lib/pull/309)). |
| WebAuthn Login | `go-webauthn v0.18.2` | `API Footgun / DIVERGENCE` | `ValidateLogin` returns `err == nil` (`ACCEPT`) on `signCount` rollback (`5 < 10`), stalled (`10 == 10`), and reset (`0 < 10`), only setting `cred.Authenticator.CloneWarning = true`. W3C WebAuthn §7.2 leaves enforcement policy to the RP, but callers checking only `err != nil` permit rolled-back logins; `@simplewebauthn/server` and `fido2-lib` hard-reject all three. |
| WebAuthn Reg & Login | `fido2-lib 4.0.2` | `SPEC_VIOLATION` (Parser Smuggling) | Silently accepts trailing garbage bytes in `authData` when `ED=0` (both registration and login), duplicate CBOR extension map keys (`ED=1`) on login, indefinite-length `attestationObject` map (`0xbf..0xff`), and non-zero `fido-u2f` AAGUID. |
| WebAuthn Reg (Fuzzer) | `@simplewebauthn/server 14.1.0` | `SPEC_VIOLATION` (Trailing Bytes) | Accepts trailing garbage bytes appended after the `attestationObject` CBOR map (`finding-29`), rejected by `go-webauthn` and `fido2-lib`. |
| WebAuthn Reg & Login | `go-webauthn v0.18.2`, `@simplewebauthn/server 14.1.0`, `fido2-lib 4.0.2` | `SPEC_VIOLATION` / `SPEC_AMBIGUOUS` | All 3 libraries accept 33-byte P-256 `x` coordinates (unanimous silent violation) and duplicate `clientDataJSON` keys (`"origin"`, `"challenge"`, `"type"`, RFC 8259 §4 `SHOULD`). Both `go-webauthn` and `@simplewebauthn/server` also register off-curve P-256 points, `alg=-7` + `kty=1` OKP keys, and 31-byte `x` coordinates (rejected by `fido2-lib`). `go-webauthn` accepts non-zero `fido-u2f` AAGUID (shared with `fido2-lib`) and uses origin-tuple matching on `https://example.com/` (`SPEC_AMBIGUOUS`, rejected by strict string matchers). |
| CBOR | `ugorji/go/codec v1.3.2` | Data Corruption | 17B static vector `cbor-ugorji-dup-indef-bstr-to-array` (`a30127035f426161426262ff039f0102ff`) repeats key `3` (`indef bstr "aabb"` then `indef array [1,2]`). Other decoders yield `[1,2]`; `ugorji` overwrites the reused byte slice prefix and leaves stale `"bb"` bytes (`h'01026262'`). Also the only CBOR adapter (out of 7) accepting `cbor-trailing-garbage`. |
| CBOR | `cbor-x 1.6.9` | Key Coercion Loss | Default plain-Object decoding coerces integer key `1` to string `"1"`, silently clobbering `1: -7` in `{1: -7, "1": -8}` and `COSE_Key` fields. |
| COSE | `ldclabs/cose v1.4.0` | Tag Confusion | `Sign1Message.UnmarshalCBOR` (`cose/sign1.go`) strips Tag 61/18 without verifying that the remaining bytes start with an untagged CBOR array (`major type 4`), so `fxamacker/cbor` silently skips Tag 98 (`COSE_Sign`) and Tag 999 as `COSE_Sign1`. Also accepts unprotected-only `alg`. |
| COSE | `cose-js 0.9.0` | `SPEC_VIOLATION` / Re-encode Bug | Accepts unprotected `alg`, ignores `crit` headers, accepts indefinite-length outer array/bstr, and fails valid `cose-prot-noncanonical-alg-width` by re-encoding `body_protected` before `Sig_structure` verification. |

## Quickstart

Requirements: Go 1.26+ (tested on Go 1.27.2) and Node.js 24+.

```bash
# 1. Install Node.js harness dependencies
cd harnesses/node
npm ci --no-audit --no-fund
cd ../..

# 2. Run the 110-case corpus across all 16 production adapters
go run ./cmd/coselimbo run

# 3. Run the deterministic 4-layer grammar-guided fuzzer + delta-minimizer
go run ./cmd/coselimbo fuzz --seed 1337 --iters 600

# 4. List all corpus vectors
go run ./cmd/coselimbo list

# 5. Run static checks and unit tests
go vet ./...
go test -count=1 ./...
```

On Windows PowerShell where `npm.ps1` execution policy may be restricted, invoke `npm.cmd ci --no-audit --no-fund`.

### Generated Artifacts

- `results/matrix.json` - Full machine-readable matrix, wire hex, crash flags, verdicts, and compliance stats.
- `results/report.md` - Markdown summary of crashes, divergences, silent spec violations, and per-layer tables.
- `results/scorecard.html` and `docs/index.html` - Self-contained static HTML scorecard.
- `results/fuzz_findings.json` - Deduplicated, delta-minimized crash and divergence PoC vectors from `coselimbo fuzz`.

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
    "webauthn_input": null,
    "webauthn_assertion_input": null
  }
]
```

Supported `kind` values: `"cbor"`, `"cose_sign1"`, `"webauthn_attestation"`, `"webauthn_assertion"`.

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
- `ACCEPT` - Input parsed and cryptographically verified.
- `REJECT` - Input cleanly rejected as malformed or invalid.
- `UNSUPPORTED` - Feature/algorithm intentionally unimplemented (excluded from divergence detection).
- `ERROR` - Unhandled Go panic, JS `TypeError`/`RangeError`/OOB crash, or harness failure (flagged as `CRASH / POTENTIAL DoS CVE`).

Register new subprocess adapters (e.g. Rust `coset`/`webauthn-rs`, Python `py_webauthn`/`pycose`) via `harness.NewSubprocessAdapter(...)` in `internal/harness/registry.go`.

## Project Architecture

```text
.
├── cmd/coselimbo/           # CLI entrypoint (run, fuzz, list)
├── internal/
│   ├── cbor/                # Zero-dependency canonical + pathological CBOR wire-encoder
│   ├── cose/                # Deterministic ES256/EdDSA keys, Sig_structure signing, 43-case CBOR/COSE corpus
│   ├── webauthn/            # 42-case Registration (none/packed/fido-u2f/tpm) + 25-case Login/Assertion corpora
│   ├── harness/             # Batch JSON protocol, subprocess runner, Go adapters + 16-adapter registry
│   ├── oracle/              # Divergence detection, UNSUPPORTED filtering, SPEC_VIOLATION & CRASH tracking
│   ├── mutate/              # 4-layer deterministic grammar mutator + batched delta-minimizer + CRASH prioritizer
│   └── report/              # Matrix JSON, Markdown report, terminal summary, and static HTML scorecard
├── harnesses/node/          # Node.js harnesses (cose-js, cbor-x, cbor, cborg, cbor2, @simplewebauthn/server, fido2-lib)
├── docs/                    # GitHub Pages static HTML scorecard (index.html, CNAME)
└── .github/workflows/ci.yml # Go + Node 24 CI verification workflow
```

## Responsible Disclosure

All tests run locally against deterministic synthetic keys and `example.com` fixtures. Report any exploitable library vulnerabilities privately to the respective maintainers before public disclosure.

## License

MIT - see [LICENSE](LICENSE).
