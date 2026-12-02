package cose

import (
	"fmt"

	"github.com/yusufaksin/coselimbo/internal/cbor"
)

// Kind identifies whether a test vector targets CBOR decoders or COSE_Sign1 verifiers.
const (
	KindCBOR      = "cbor"
	KindCOSESign1 = "cose_sign1"
)

// TestCase represents a single self-contained differential test vector.
type TestCase struct {
	ID                string                  `json:"id"`
	Kind              string                  `json:"kind"`
	Category          string                  `json:"category"`
	Title             string                  `json:"title"`
	RFCRef            string                  `json:"rfc_ref"`
	Expected          string                  `json:"expected"` // ACCEPT, REJECT, or SPEC_AMBIGUOUS
	Description       string                  `json:"description"`
	Input             []byte                  `json:"-"`
	KeyJWK            *KeyJWK                 `json:"key_jwk,omitempty"`
	WebAuthn          *WebAuthnInput          `json:"webauthn_input,omitempty"`
	WebAuthnAssertion *WebAuthnAssertionInput `json:"webauthn_assertion_input,omitempty"`
}

func tagPtr(v uint64) *uint64 { return &v }

// GenerateCorpus builds the full suite of RFC-referenced CBOR, COSE_Sign1,
// and COSE_Key pathological test cases.
func GenerateCorpus() ([]TestCase, error) {
	keys, err := DefaultTestKeys()
	if err != nil {
		return nil, err
	}

	payload := []byte("coselimbo-differential-payload-v1")
	emptyAAD := []byte{}
	emptyMap := cbor.RawMap()

	signES := func(protBytes []byte, highS bool) ([]byte, error) {
		return SignES256Raw(keys.ES256Priv, protBytes, emptyAAD, payload, highS)
	}
	signEd := func(protBytes []byte) []byte {
		return SignEdDSA(keys.EdDSAPriv, protBytes, emptyAAD, payload)
	}

	canonicalProtES256 := cbor.CanonicalMap(cbor.MapEntry{
		Key: cbor.Int(HeaderAlg),
		Val: cbor.Int(AlgES256),
	})
	canonicalProtEdDSA := cbor.CanonicalMap(cbor.MapEntry{
		Key: cbor.Int(HeaderAlg),
		Val: cbor.Int(AlgEdDSA),
	})
	unprotKidES := cbor.CanonicalMap(cbor.MapEntry{
		Key: cbor.Int(HeaderKid),
		Val: cbor.Bytes(keys.ES256Kid),
	})
	unprotKidEd := cbor.CanonicalMap(cbor.MapEntry{
		Key: cbor.Int(HeaderKid),
		Val: cbor.Bytes(keys.EdDSAKid),
	})

	esJWK := keys.ES256JWK
	edJWK := keys.EdDSAJWK

	var cases []TestCase
	add := func(tc TestCase) {
		cases = append(cases, tc)
	}

	// =========================================================================
	// Group A: Valid COSE_Sign1 Baselines (1-4)
	// =========================================================================

	// 1. Valid ES256 Tagged (Tag 18)
	sig, err := signES(canonicalProtES256, false)
	if err != nil {
		return nil, err
	}
	add(TestCase{
		ID:          "cose-valid-es256-tagged",
		Kind:        KindCOSESign1,
		Category:    "baseline",
		Title:       "Valid ES256 COSE_Sign1 (Tag 18)",
		RFCRef:      "RFC 9052 §4.2, RFC 9053 §2.1",
		Expected:    "ACCEPT",
		Description: "Canonical Tag 18 COSE_Sign1 signed with P-256 ES256 (low-S) and kid in unprotected header.",
		Input:       BuildSign1(tagPtr(TagSign1), cbor.Bytes(canonicalProtES256), unprotKidES, payload, sig),
		KeyJWK:      &esJWK,
	})

	// 2. Valid ES256 Untagged
	add(TestCase{
		ID:          "cose-valid-es256-untagged",
		Kind:        KindCOSESign1,
		Category:    "baseline",
		Title:       "Valid ES256 COSE_Sign1 (Untagged)",
		RFCRef:      "RFC 9052 §2, §4.2",
		Expected:    "ACCEPT",
		Description: "Valid untagged 4-element COSE_Sign1 array signed with ES256.",
		Input:       BuildSign1(nil, cbor.Bytes(canonicalProtES256), unprotKidES, payload, sig),
		KeyJWK:      &esJWK,
	})

	// 3. Valid EdDSA Tagged (Tag 18)
	sigEd := signEd(canonicalProtEdDSA)
	add(TestCase{
		ID:          "cose-valid-eddsa-tagged",
		Kind:        KindCOSESign1,
		Category:    "baseline",
		Title:       "Valid EdDSA COSE_Sign1 (Tag 18)",
		RFCRef:      "RFC 9052 §4.2, RFC 9053 §2.2",
		Expected:    "ACCEPT",
		Description: "Canonical Tag 18 COSE_Sign1 signed with Ed25519 EdDSA.",
		Input:       BuildSign1(tagPtr(TagSign1), cbor.Bytes(canonicalProtEdDSA), unprotKidEd, payload, sigEd),
		KeyJWK:      &edJWK,
	})

	// 4. Valid EdDSA Untagged
	add(TestCase{
		ID:          "cose-valid-eddsa-untagged",
		Kind:        KindCOSESign1,
		Category:    "baseline",
		Title:       "Valid EdDSA COSE_Sign1 (Untagged)",
		RFCRef:      "RFC 9052 §2, RFC 9053 §2.2",
		Expected:    "ACCEPT",
		Description: "Valid untagged 4-element COSE_Sign1 array signed with Ed25519 EdDSA.",
		Input:       BuildSign1(nil, cbor.Bytes(canonicalProtEdDSA), unprotKidEd, payload, sigEd),
		KeyJWK:      &edJWK,
	})

	// =========================================================================
	// Group B: Protected/Unprotected Header Confusion & Duplicate Keys (5-11)
	// =========================================================================

	// 5. Duplicate alg in protected: {1: -7, 1: -8} signed with ES256
	dupProtESFirst := cbor.RawMap(
		cbor.MapEntry{Key: cbor.Int(HeaderAlg), Val: cbor.Int(AlgES256)},
		cbor.MapEntry{Key: cbor.Int(HeaderAlg), Val: cbor.Int(AlgEdDSA)},
	)
	sig, err = signES(dupProtESFirst, false)
	if err != nil {
		return nil, err
	}
	add(TestCase{
		ID:          "cose-dup-alg-es256-then-eddsa",
		Kind:        KindCOSESign1,
		Category:    "header-confusion",
		Title:       "Duplicate alg in protected {1: -7, 1: -8}",
		RFCRef:      "RFC 8949 §5.6, RFC 9052 §3",
		Expected:    "REJECT",
		Description: "Protected header contains duplicate alg keys (ES256 first, EdDSA second); signed with ES256 to expose first-key-wins parsers.",
		Input:       BuildSign1(tagPtr(TagSign1), cbor.Bytes(dupProtESFirst), emptyMap, payload, sig),
		KeyJWK:      &esJWK,
	})

	// 6. Duplicate alg in protected: {1: -8, 1: -7} signed with ES256
	dupProtESLast := cbor.RawMap(
		cbor.MapEntry{Key: cbor.Int(HeaderAlg), Val: cbor.Int(AlgEdDSA)},
		cbor.MapEntry{Key: cbor.Int(HeaderAlg), Val: cbor.Int(AlgES256)},
	)
	sig, err = signES(dupProtESLast, false)
	if err != nil {
		return nil, err
	}
	add(TestCase{
		ID:          "cose-dup-alg-eddsa-then-es256",
		Kind:        KindCOSESign1,
		Category:    "header-confusion",
		Title:       "Duplicate alg in protected {1: -8, 1: -7}",
		RFCRef:      "RFC 8949 §5.6, RFC 9052 §3",
		Expected:    "REJECT",
		Description: "Protected header contains duplicate alg keys (EdDSA first, ES256 second); signed with ES256 to expose last-key-wins parsers.",
		Input:       BuildSign1(tagPtr(TagSign1), cbor.Bytes(dupProtESLast), emptyMap, payload, sig),
		KeyJWK:      &esJWK,
	})

	// 7. alg only in unprotected header (protected = h'')
	unprotAlgOnly := cbor.CanonicalMap(cbor.MapEntry{
		Key: cbor.Int(HeaderAlg),
		Val: cbor.Int(AlgES256),
	})
	sig, err = signES([]byte{}, false)
	if err != nil {
		return nil, err
	}
	add(TestCase{
		ID:          "cose-alg-only-unprotected",
		Kind:        KindCOSESign1,
		Category:    "header-confusion",
		Title:       "Algorithm only in unprotected header (protected h'')",
		RFCRef:      "RFC 9052 §3.1",
		Expected:    "REJECT",
		Description: "Protected header is empty (h'') and alg=-7 is placed solely in the unprotected header, leaving algorithm unauthenticated.",
		Input:       BuildSign1(tagPtr(TagSign1), cbor.Bytes([]byte{}), unprotAlgOnly, payload, sig),
		KeyJWK:      &esJWK,
	})

	// 8. Empty protected map h'a0' vs h'' with alg only in unprotected
	emptyProtMapBytes := cbor.RawMap()
	sig, err = signES(emptyProtMapBytes, false)
	if err != nil {
		return nil, err
	}
	add(TestCase{
		ID:          "cose-empty-prot-map-a0-unprot-alg",
		Kind:        KindCOSESign1,
		Category:    "header-confusion",
		Title:       "Empty protected map h'a0' instead of h'' (alg in unprotected)",
		RFCRef:      "RFC 9052 §3",
		Expected:    "REJECT",
		Description: "RFC 9052 §3 states an empty protected header MUST be encoded as zero-length bstr h'', not h'a0'; alg is in unprotected.",
		Input:       BuildSign1(tagPtr(TagSign1), cbor.Bytes(emptyProtMapBytes), unprotAlgOnly, payload, sig),
		KeyJWK:      &esJWK,
	})

	// 9. Conflicting alg across protected ({1: -7}) and unprotected ({1: -8})
	unprotEdDSA := cbor.CanonicalMap(cbor.MapEntry{
		Key: cbor.Int(HeaderAlg),
		Val: cbor.Int(AlgEdDSA),
	})
	sig, err = signES(canonicalProtES256, false)
	if err != nil {
		return nil, err
	}
	add(TestCase{
		ID:          "cose-conflicting-alg-prot-unprot",
		Kind:        KindCOSESign1,
		Category:    "header-confusion",
		Title:       "Conflicting alg in protected (-7) vs unprotected (-8)",
		RFCRef:      "RFC 9052 §3",
		Expected:    "REJECT",
		Description: "Same header label (1=alg) appears in both protected (-7) and unprotected (-8) buckets; RFC 9052 §3 forbids cross-bucket duplicates.",
		Input:       BuildSign1(tagPtr(TagSign1), cbor.Bytes(canonicalProtES256), unprotEdDSA, payload, sig),
		KeyJWK:      &esJWK,
	})

	// 10. Conflicting kid across protected and unprotected
	protWithKid := cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Int(HeaderAlg), Val: cbor.Int(AlgES256)},
		cbor.MapEntry{Key: cbor.Int(HeaderKid), Val: cbor.Bytes([]byte("kid-prot"))},
	)
	unprotDiffKid := cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Int(HeaderKid), Val: cbor.Bytes([]byte("kid-unprot"))},
	)
	sig, err = signES(protWithKid, false)
	if err != nil {
		return nil, err
	}
	add(TestCase{
		ID:          "cose-conflicting-kid-prot-unprot",
		Kind:        KindCOSESign1,
		Category:    "header-confusion",
		Title:       "Conflicting kid in protected vs unprotected",
		RFCRef:      "RFC 9052 §3",
		Expected:    "REJECT",
		Description: "Label 4 (kid) appears in both protected ('kid-prot') and unprotected ('kid-unprot') buckets.",
		Input:       BuildSign1(tagPtr(TagSign1), cbor.Bytes(protWithKid), unprotDiffKid, payload, sig),
		KeyJWK:      &esJWK,
	})

	// 11. Type-colliding keys in protected header: int 1 vs text "1"
	protTypeCollision := cbor.RawMap(
		cbor.MapEntry{Key: cbor.Int(HeaderAlg), Val: cbor.Int(AlgES256)},
		cbor.MapEntry{Key: cbor.Text("1"), Val: cbor.Int(AlgEdDSA)},
	)
	sig, err = signES(protTypeCollision, false)
	if err != nil {
		return nil, err
	}
	add(TestCase{
		ID:          "cose-type-colliding-alg-int-vs-text",
		Kind:        KindCOSESign1,
		Category:    "header-confusion",
		Title:       "Type-colliding protected keys: int 1 vs text \"1\"",
		RFCRef:      "RFC 8949 §5.6, RFC 9052 §3.1",
		Expected:    "SPEC_AMBIGUOUS",
		Description: "Protected map contains integer key 1 (-7) and text key \"1\" (-8); exposes JS Object string-key coercion collisions.",
		Input:       BuildSign1(tagPtr(TagSign1), cbor.Bytes(protTypeCollision), emptyMap, payload, sig),
		KeyJWK:      &esJWK,
	})

	// =========================================================================
	// Group C: CBOR Canonicalization & Indefinite-Length in Protected Header (12-16)
	// =========================================================================

	// 12. Non-canonical integer widths for alg label and value inside protected header
	protNonCanonInt := cbor.RawMap(
		cbor.MapEntry{
			Key: cbor.IntWithWidth(HeaderAlg, cbor.Width2Bytes),
			Val: cbor.IntWithWidth(AlgES256, cbor.Width2Bytes),
		},
	)
	sig, err = signES(protNonCanonInt, false)
	if err != nil {
		return nil, err
	}
	add(TestCase{
		ID:          "cose-prot-noncanonical-alg-width",
		Kind:        KindCOSESign1,
		Category:    "cbor-canonical",
		Title:       "Non-canonical 2-byte int widths for alg in protected",
		RFCRef:      "RFC 8949 §4.2.1, RFC 9052 §9",
		Expected:    "SPEC_AMBIGUOUS",
		Description: "Protected header encodes label 1 as 19 00 01 and value -7 as 39 00 06 (overlong non-canonical CBOR).",
		Input:       BuildSign1(tagPtr(TagSign1), cbor.Bytes(protNonCanonInt), emptyMap, payload, sig),
		KeyJWK:      &esJWK,
	})

	// 13. Unsorted map keys in protected header ({4: kid, 1: -7})
	protUnsorted := cbor.RawMap(
		cbor.MapEntry{Key: cbor.Int(HeaderKid), Val: cbor.Bytes(keys.ES256Kid)},
		cbor.MapEntry{Key: cbor.Int(HeaderAlg), Val: cbor.Int(AlgES256)},
	)
	sig, err = signES(protUnsorted, false)
	if err != nil {
		return nil, err
	}
	add(TestCase{
		ID:          "cose-prot-unsorted-keys",
		Kind:        KindCOSESign1,
		Category:    "cbor-canonical",
		Title:       "Non-canonical unsorted map keys in protected header",
		RFCRef:      "RFC 8949 §4.2.1, RFC 9052 §9",
		Expected:    "SPEC_AMBIGUOUS",
		Description: "Protected map encodes key 4 before key 1, violating RFC 8949 §4.2.1 deterministic map ordering.",
		Input:       BuildSign1(tagPtr(TagSign1), cbor.Bytes(protUnsorted), emptyMap, payload, sig),
		KeyJWK:      &esJWK,
	})

	// 14. Indefinite-length body_protected byte string
	sig, err = signES(canonicalProtES256, false)
	if err != nil {
		return nil, err
	}
	indefProtBstr := cbor.IndefBytes(canonicalProtES256[:1], canonicalProtES256[1:])
	add(TestCase{
		ID:          "cose-prot-indef-bstr",
		Kind:        KindCOSESign1,
		Category:    "cbor-canonical",
		Title:       "Indefinite-length body_protected byte string (0x5f..0xff)",
		RFCRef:      "RFC 8949 §3.2.3, RFC 9052 §9",
		Expected:    "REJECT",
		Description: "body_protected is split into a 2-chunk indefinite-length byte string while Sig_structure signs the reassembled bytes.",
		Input:       BuildSign1(tagPtr(TagSign1), indefProtBstr, emptyMap, payload, sig),
		KeyJWK:      &esJWK,
	})

	// 15. Indefinite-length map inside body_protected
	protIndefMap := cbor.IndefMap(
		cbor.MapEntry{Key: cbor.Int(HeaderAlg), Val: cbor.Int(AlgES256)},
	)
	sig, err = signES(protIndefMap, false)
	if err != nil {
		return nil, err
	}
	add(TestCase{
		ID:          "cose-prot-indef-map",
		Kind:        KindCOSESign1,
		Category:    "cbor-canonical",
		Title:       "Indefinite-length map inside body_protected (0xbf..0xff)",
		RFCRef:      "RFC 8949 §3.2.2, RFC 9052 §9",
		Expected:    "REJECT",
		Description: "Map inside body_protected uses indefinite-length map encoding (0xbf 01 26 ff).",
		Input:       BuildSign1(tagPtr(TagSign1), cbor.Bytes(protIndefMap), emptyMap, payload, sig),
		KeyJWK:      &esJWK,
	})

	// 16. Empty protected map h'a0' with EdDSA key? Let's test h'a0' with ES256 and empty unprotected (missing alg)
	// Better: valid EdDSA with empty protected h'' vs h'a0' carrying alg in unprotected so we test h'a0' on EdDSA too!
	// Even better: h'a0' protected header with NO alg in unprotected (pure empty-protected ambiguity)
	sig, err = signES(emptyProtMapBytes, false)
	if err != nil {
		return nil, err
	}
	add(TestCase{
		ID:          "cose-empty-prot-h-a0-no-alg",
		Kind:        KindCOSESign1,
		Category:    "cbor-canonical",
		Title:       "Non-canonical empty protected map h'a0' with no alg",
		RFCRef:      "RFC 9052 §3",
		Expected:    "REJECT",
		Description: "body_protected is h'a0' (encoded empty map) instead of h'', and no alg header is supplied.",
		Input:       BuildSign1(tagPtr(TagSign1), cbor.Bytes(emptyProtMapBytes), emptyMap, payload, sig),
		KeyJWK:      &esJWK,
	})

	// =========================================================================
	// Group D: crit (Label 2) Critical Header Semantics (17-21)
	// =========================================================================

	// 17. Unknown critical header parameter (999)
	protCritUnknown := cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Int(HeaderAlg), Val: cbor.Int(AlgES256)},
		cbor.MapEntry{Key: cbor.Int(HeaderCrit), Val: cbor.Array(cbor.Int(999))},
		cbor.MapEntry{Key: cbor.Int(999), Val: cbor.Bool(true)},
	)
	sig, err = signES(protCritUnknown, false)
	if err != nil {
		return nil, err
	}
	add(TestCase{
		ID:          "cose-crit-unknown-label",
		Kind:        KindCOSESign1,
		Category:    "crit",
		Title:       "Unknown critical header parameter crit=[999]",
		RFCRef:      "RFC 9052 §3.1",
		Expected:    "REJECT",
		Description: "Protected header declares label 999 as critical; RFC 9052 §3.1 mandates rejection if any crit label is unrecognized.",
		Input:       BuildSign1(tagPtr(TagSign1), cbor.Bytes(protCritUnknown), emptyMap, payload, sig),
		KeyJWK:      &esJWK,
	})

	// 18. crit references a label (4=kid) that is missing from protected header
	protCritMissing := cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Int(HeaderAlg), Val: cbor.Int(AlgES256)},
		cbor.MapEntry{Key: cbor.Int(HeaderCrit), Val: cbor.Array(cbor.Int(HeaderKid))},
	)
	sig, err = signES(protCritMissing, false)
	if err != nil {
		return nil, err
	}
	add(TestCase{
		ID:          "cose-crit-missing-referenced-label",
		Kind:        KindCOSESign1,
		Category:    "crit",
		Title:       "crit=[4] references label missing from protected header",
		RFCRef:      "RFC 9052 §3.1",
		Expected:    "REJECT",
		Description: "crit lists label 4 (kid), which is absent from the protected header (present only in unprotected).",
		Input:       BuildSign1(tagPtr(TagSign1), cbor.Bytes(protCritMissing), unprotKidES, payload, sig),
		KeyJWK:      &esJWK,
	})

	// 19. Duplicate label in crit array: crit=[1, 1]
	protCritDup := cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Int(HeaderAlg), Val: cbor.Int(AlgES256)},
		cbor.MapEntry{Key: cbor.Int(HeaderCrit), Val: cbor.Array(cbor.Int(HeaderAlg), cbor.Int(HeaderAlg))},
	)
	sig, err = signES(protCritDup, false)
	if err != nil {
		return nil, err
	}
	add(TestCase{
		ID:          "cose-crit-duplicate-label",
		Kind:        KindCOSESign1,
		Category:    "crit",
		Title:       "Duplicate label inside crit array [1, 1]",
		RFCRef:      "RFC 9052 §3.1",
		Expected:    "SPEC_AMBIGUOUS",
		Description: "crit array contains duplicate label 1; RFC 9052 §3.1 does not explicitly mandate rejection of duplicate crit labels, though strict profiles forbid them.",
		Input:       BuildSign1(tagPtr(TagSign1), cbor.Bytes(protCritDup), emptyMap, payload, sig),
		KeyJWK:      &esJWK,
	})

	// 20. Empty crit array: crit=[]
	protCritEmpty := cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Int(HeaderAlg), Val: cbor.Int(AlgES256)},
		cbor.MapEntry{Key: cbor.Int(HeaderCrit), Val: cbor.Array()},
	)
	sig, err = signES(protCritEmpty, false)
	if err != nil {
		return nil, err
	}
	add(TestCase{
		ID:          "cose-crit-empty-array",
		Kind:        KindCOSESign1,
		Category:    "crit",
		Title:       "Empty crit array [] in protected header",
		RFCRef:      "RFC 9052 §3.1",
		Expected:    "REJECT",
		Description: "RFC 9052 §3.1 explicitly forbids an empty crit array (must have at least one label).",
		Input:       BuildSign1(tagPtr(TagSign1), cbor.Bytes(protCritEmpty), emptyMap, payload, sig),
		KeyJWK:      &esJWK,
	})

	// 21. crit placed in unprotected header
	unprotCrit := cbor.CanonicalMap(
		cbor.MapEntry{Key: cbor.Int(HeaderCrit), Val: cbor.Array(cbor.Int(999))},
		cbor.MapEntry{Key: cbor.Int(999), Val: cbor.Bool(true)},
	)
	sig, err = signES(canonicalProtES256, false)
	if err != nil {
		return nil, err
	}
	add(TestCase{
		ID:          "cose-crit-in-unprotected",
		Kind:        KindCOSESign1,
		Category:    "crit",
		Title:       "crit parameter placed in unprotected header",
		RFCRef:      "RFC 9052 §3.1",
		Expected:    "REJECT",
		Description: "RFC 9052 §3.1 specifies that crit MUST only occur in the protected header bucket.",
		Input:       BuildSign1(tagPtr(TagSign1), cbor.Bytes(canonicalProtES256), unprotCrit, payload, sig),
		KeyJWK:      &esJWK,
	})

	// =========================================================================
	// Group E: Trailing Bytes, Wrong Tags & Envelope Framing (22-26)
	// =========================================================================

	// 22. Trailing garbage bytes appended after valid Tag 18 COSE_Sign1
	sig, err = signES(canonicalProtES256, false)
	if err != nil {
		return nil, err
	}
	validTagged := BuildSign1(tagPtr(TagSign1), cbor.Bytes(canonicalProtES256), unprotKidES, payload, sig)
	add(TestCase{
		ID:          "cose-trailing-bytes-outer",
		Kind:        KindCOSESign1,
		Category:    "framing",
		Title:       "Trailing garbage bytes after COSE_Sign1",
		RFCRef:      "RFC 8949 §5.1, RFC 9052 §2",
		Expected:    "REJECT",
		Description: "Valid Tag 18 COSE_Sign1 followed by 4 trailing garbage bytes (deadbeef) to test decode-first vs exact-buffer checks.",
		Input:       cbor.WithTrailingBytes(validTagged, []byte{0xde, 0xad, 0xbe, 0xef}),
		KeyJWK:      &esJWK,
	})

	// 23. Trailing bytes inside body_protected bstr
	protWithTrailing := cbor.WithTrailingBytes(canonicalProtES256, []byte{0x00})
	sig, err = signES(protWithTrailing, false)
	if err != nil {
		return nil, err
	}
	add(TestCase{
		ID:          "cose-trailing-bytes-inside-protected",
		Kind:        KindCOSESign1,
		Category:    "framing",
		Title:       "Trailing byte 0x00 inside body_protected bstr",
		RFCRef:      "RFC 8949 §5.1, RFC 9052 §3",
		Expected:    "REJECT",
		Description: "body_protected contains valid map {1: -7} followed by extra CBOR item 0x00; signature covers the full byte string.",
		Input:       BuildSign1(tagPtr(TagSign1), cbor.Bytes(protWithTrailing), emptyMap, payload, sig),
		KeyJWK:      &esJWK,
	})

	// 24. Wrong CBOR tag: Tag 98 (COSE_Sign) wrapping a COSE_Sign1 array
	sig, err = signES(canonicalProtES256, false)
	if err != nil {
		return nil, err
	}
	add(TestCase{
		ID:          "cose-wrong-tag-98",
		Kind:        KindCOSESign1,
		Category:    "framing",
		Title:       "Wrong CBOR Tag 98 (COSE_Sign) on COSE_Sign1",
		RFCRef:      "RFC 9052 §2, §4.2",
		Expected:    "REJECT",
		Description: "Valid COSE_Sign1 4-tuple wrapped in Tag 98 (COSE_Sign multi-signer) instead of Tag 18.",
		Input:       BuildSign1(tagPtr(TagSign), cbor.Bytes(canonicalProtES256), unprotKidES, payload, sig),
		KeyJWK:      &esJWK,
	})

	// 25. Wrong CBOR tag: Tag 999 wrapping a COSE_Sign1 array
	add(TestCase{
		ID:          "cose-wrong-tag-999",
		Kind:        KindCOSESign1,
		Category:    "framing",
		Title:       "Unexpected CBOR Tag 999 on COSE_Sign1",
		RFCRef:      "RFC 9052 §2, §4.2",
		Expected:    "REJECT",
		Description: "Valid COSE_Sign1 4-tuple wrapped in arbitrary Tag 999.",
		Input:       BuildSign1(tagPtr(999), cbor.Bytes(canonicalProtES256), unprotKidES, payload, sig),
		KeyJWK:      &esJWK,
	})

	// 26. Indefinite-length outer COSE_Sign1 array
	indefOuter := cbor.Tag(TagSign1, cbor.IndefArray(
		cbor.Bytes(canonicalProtES256),
		unprotKidES,
		cbor.Bytes(payload),
		cbor.Bytes(sig),
	))
	add(TestCase{
		ID:          "cose-indef-outer-array",
		Kind:        KindCOSESign1,
		Category:    "framing",
		Title:       "Indefinite-length outer COSE_Sign1 array (0x9f..0xff)",
		RFCRef:      "RFC 8949 §3.2.2, RFC 9052 §9",
		Expected:    "REJECT",
		Description: "Outer COSE_Sign1 4-element array uses indefinite-length encoding.",
		Input:       indefOuter,
		KeyJWK:      &esJWK,
	})

	// =========================================================================
	// Group F: ECDSA Signature Malleability & Encoding (27-30)
	// =========================================================================

	// 27. ECDSA High-S signature (S' = N - S > N/2)
	sigHighS, err := signES(canonicalProtES256, true)
	if err != nil {
		return nil, err
	}
	add(TestCase{
		ID:          "cose-ecdsa-high-s",
		Kind:        KindCOSESign1,
		Category:    "signature",
		Title:       "ECDSA ES256 high-S malleable signature (S > N/2)",
		RFCRef:      "RFC 9053 §2.1, SEC1",
		Expected:    "SPEC_AMBIGUOUS",
		Description: "Cryptographically valid P-256 signature with S replaced by N - S (> N/2) to test low-S enforcement vs permissive ECDSA verification.",
		Input:       BuildSign1(tagPtr(TagSign1), cbor.Bytes(canonicalProtES256), unprotKidES, payload, sigHighS),
		KeyJWK:      &esJWK,
	})

	// 28. ECDSA ASN.1 DER signature instead of raw r||s
	sigDER, err := SignES256DER(keys.ES256Priv, canonicalProtES256, emptyAAD, payload)
	if err != nil {
		return nil, err
	}
	add(TestCase{
		ID:          "cose-ecdsa-der-signature",
		Kind:        KindCOSESign1,
		Category:    "signature",
		Title:       "ECDSA ES256 ASN.1 DER signature instead of raw r||s",
		RFCRef:      "RFC 9053 §2.1",
		Expected:    "REJECT",
		Description: "Valid ECDSA signature encoded in ASN.1 DER rather than IEEE P1363 64-byte raw r||s.",
		Input:       BuildSign1(tagPtr(TagSign1), cbor.Bytes(canonicalProtES256), unprotKidES, payload, sigDER),
		KeyJWK:      &esJWK,
	})

	// 29. Truncated signature (63 bytes instead of 64)
	sigTrunc := append([]byte(nil), sig[:63]...)
	add(TestCase{
		ID:          "cose-ecdsa-truncated-signature",
		Kind:        KindCOSESign1,
		Category:    "signature",
		Title:       "Truncated 63-byte ES256 signature",
		RFCRef:      "RFC 9053 §2.1",
		Expected:    "REJECT",
		Description: "ES256 raw signature truncated from 64 bytes to 63 bytes.",
		Input:       BuildSign1(tagPtr(TagSign1), cbor.Bytes(canonicalProtES256), unprotKidES, payload, sigTrunc),
		KeyJWK:      &esJWK,
	})

	// 30. Padded signature (65 bytes: valid 64 bytes + 0x00)
	sigPad := append(append([]byte(nil), sig...), 0x00)
	add(TestCase{
		ID:          "cose-ecdsa-padded-signature",
		Kind:        KindCOSESign1,
		Category:    "signature",
		Title:       "Overlong 65-byte ES256 signature (trailing 0x00)",
		RFCRef:      "RFC 9053 §2.1",
		Expected:    "REJECT",
		Description: "Valid 64-byte ES256 raw signature with an extra trailing 0x00 byte appended.",
		Input:       BuildSign1(tagPtr(TagSign1), cbor.Bytes(canonicalProtES256), unprotKidES, payload, sigPad),
		KeyJWK:      &esJWK,
	})

	// =========================================================================
	// Group G: Pathological CBOR & COSE_Key Wire Corpus (31-42)
	// =========================================================================

	// 31. Non-canonical integer widths in CBOR map
	add(TestCase{
		ID:          "cbor-noncanonical-int-widths",
		Kind:        KindCBOR,
		Category:    "cbor-wire",
		Title:       "Non-canonical 4-byte/2-byte integer widths {1: -7}",
		RFCRef:      "RFC 8949 §4.2.1",
		Expected:    "SPEC_AMBIGUOUS",
		Description: "Map {1: -7} encoded with 4-byte uint key (1a 00000001) and 2-byte negint value (39 0006).",
		Input: cbor.RawMap(cbor.MapEntry{
			Key: cbor.IntWithWidth(1, cbor.Width4Bytes),
			Val: cbor.IntWithWidth(-7, cbor.Width2Bytes),
		}),
	})

	// 32. Duplicate integer map keys {1: -7, 1: -8}
	add(TestCase{
		ID:          "cbor-dup-keys-alg-map",
		Kind:        KindCBOR,
		Category:    "cbor-wire",
		Title:       "Duplicate map keys {1: -7, 1: -8}",
		RFCRef:      "RFC 8949 §5.6",
		Expected:    "REJECT",
		Description: "CBOR map with duplicate key 1 carrying conflicting values (-7 then -8); distinguishes reject vs first-key-wins vs last-key-wins.",
		Input: cbor.RawMap(
			cbor.MapEntry{Key: cbor.Int(1), Val: cbor.Int(-7)},
			cbor.MapEntry{Key: cbor.Int(1), Val: cbor.Int(-8)},
		),
	})

	// 33. Type-colliding map keys (int 1 vs text "1", int -1 vs text "-1")
	add(TestCase{
		ID:          "cbor-type-colliding-keys-int-text",
		Kind:        KindCBOR,
		Category:    "cbor-wire",
		Title:       "Type-colliding map keys {1: -7, \"1\": -8, -1: 1, \"-1\": 2}",
		RFCRef:      "RFC 8949 §5.6",
		Expected:    "SPEC_AMBIGUOUS",
		Description: "Valid generic CBOR map whose integer and text keys collide when coerced to JS Object string keys.",
		Input: cbor.RawMap(
			cbor.MapEntry{Key: cbor.Int(1), Val: cbor.Int(-7)},
			cbor.MapEntry{Key: cbor.Text("1"), Val: cbor.Int(-8)},
			cbor.MapEntry{Key: cbor.Int(-1), Val: cbor.Int(1)},
			cbor.MapEntry{Key: cbor.Text("-1"), Val: cbor.Int(2)},
		),
	})

	// 34. Non-canonical (unsorted) map key order
	add(TestCase{
		ID:          "cbor-unsorted-map-keys",
		Kind:        KindCBOR,
		Category:    "cbor-wire",
		Title:       "Unsorted map keys {10: 1, 2: 2, -1: 3, \"a\": 4}",
		RFCRef:      "RFC 8949 §4.2.1",
		Expected:    "SPEC_AMBIGUOUS",
		Description: "Map keys violate RFC 8949 §4.2.1 bytewise deterministic ordering (CTAP2/strict decoders reject, permissive accept).",
		Input: cbor.RawMap(
			cbor.MapEntry{Key: cbor.Int(10), Val: cbor.Int(1)},
			cbor.MapEntry{Key: cbor.Int(2), Val: cbor.Int(2)},
			cbor.MapEntry{Key: cbor.Int(-1), Val: cbor.Int(3)},
			cbor.MapEntry{Key: cbor.Text("a"), Val: cbor.Int(4)},
		),
	})

	// 35. Indefinite-length map, byte string, and array combined
	add(TestCase{
		ID:          "cbor-indef-length-nested",
		Kind:        KindCBOR,
		Category:    "cbor-wire",
		Title:       "Indefinite-length map + bstr + array (0xbf/0x5f/0x9f)",
		RFCRef:      "RFC 8949 §3.2, §4.2.1",
		Expected:    "SPEC_AMBIGUOUS",
		Description: "Nested indefinite-length map containing an indefinite-length bstr and an indefinite-length array (forbidden in deterministic/CTAP2 CBOR).",
		Input: cbor.IndefMap(
			cbor.MapEntry{Key: cbor.Int(1), Val: cbor.Int(-7)},
			cbor.MapEntry{Key: cbor.Int(2), Val: cbor.IndefBytes([]byte("ab"), []byte("cd"))},
			cbor.MapEntry{Key: cbor.Int(3), Val: cbor.IndefArray(cbor.Int(1), cbor.Int(2))},
		),
	})

	// 36. Trailing garbage bytes after valid CBOR map
	add(TestCase{
		ID:          "cbor-trailing-garbage",
		Kind:        KindCBOR,
		Category:    "cbor-wire",
		Title:       "Valid CBOR map {1: -7} with trailing garbage bytes",
		RFCRef:      "RFC 8949 §5.1",
		Expected:    "REJECT",
		Description: "Valid canonical CBOR map {1: -7} followed by unconsumed trailing bytes 0x01 0x02 0x03.",
		Input:       cbor.WithTrailingBytes(canonicalProtES256, []byte{0x01, 0x02, 0x03}),
	})

	// 37. Deeply nested arrays (depth 64)
	add(TestCase{
		ID:          "cbor-deep-nesting-64",
		Kind:        KindCBOR,
		Category:    "cbor-wire",
		Title:       "Deeply nested CBOR arrays (depth 64)",
		RFCRef:      "RFC 8949 §10",
		Expected:    "SPEC_AMBIGUOUS",
		Description: "64 nested single-element CBOR arrays wrapping {1: -7}; probes default max-nesting thresholds (e.g. 32 in fxamacker).",
		Input:       cbor.NestedArrays(64, canonicalProtES256),
	})

	// 38. Deeply nested arrays (depth 128)
	add(TestCase{
		ID:          "cbor-deep-nesting-128",
		Kind:        KindCBOR,
		Category:    "cbor-wire",
		Title:       "Deeply nested CBOR arrays (depth 128)",
		RFCRef:      "RFC 8949 §10",
		Expected:    "SPEC_AMBIGUOUS",
		Description: "128 nested single-element CBOR arrays wrapping {1: -7}.",
		Input:       cbor.NestedArrays(128, canonicalProtES256),
	})

	// 39. Float16 / -0.0 / NaN edge cases
	add(TestCase{
		ID:          "cbor-float16-neg-zero-and-nan",
		Kind:        KindCBOR,
		Category:    "cbor-wire",
		Title:       "Float16 -0.0, qNaN, sNaN, and non-canonical Float64 NaN/-0.0",
		RFCRef:      "RFC 8949 §4.2.1",
		Expected:    "SPEC_AMBIGUOUS",
		Description: "Array mixing float16(-0.0), float16(qNaN), float16(sNaN), float64(payload NaN), and float64(-0.0).",
		Input: cbor.Array(
			cbor.Float16NegZero(),
			cbor.Float16CanonicalNaN(),
			cbor.Float16SignalingNaN(),
			cbor.Float64PayloadNaN(),
			cbor.Float64NegZero(),
		),
	})

	// 40. Unexpected CBOR tags with non-canonical tag width
	add(TestCase{
		ID:          "cbor-unexpected-nested-tags",
		Kind:        KindCBOR,
		Category:    "cbor-wire",
		Title:       "Unexpected nested CBOR tags with overlong tag width",
		RFCRef:      "RFC 8949 §3.4, §4.2.1",
		Expected:    "SPEC_AMBIGUOUS",
		Description: "Tag(99999) wrapping TagWithWidth(18, 4-byte) wrapping {1: -7}; CTAP2 forbids tags entirely.",
		Input:       cbor.Tag(99999, cbor.TagWithWidth(TagSign1, cbor.Width4Bytes, canonicalProtES256)),
	})

	// 41. COSE_Key with duplicate kty, alg, and crv
	xBytes := make([]byte, 32)
	yBytes := make([]byte, 32)
	keys.ES256Priv.X.FillBytes(xBytes)
	keys.ES256Priv.Y.FillBytes(yBytes)
	add(TestCase{
		ID:          "cose-key-dup-kty-alg-crv",
		Kind:        KindCBOR,
		Category:    "cose-key",
		Title:       "COSE_Key with duplicate kty (1), alg (3), and crv (-1)",
		RFCRef:      "RFC 9052 §7, RFC 8949 §5.6",
		Expected:    "REJECT",
		Description: "COSE_Key map repeats kty (2=EC2 vs 1=OKP), alg (-7 vs -8), and crv (1=P-256 vs 6=Ed25519).",
		Input: cbor.RawMap(
			cbor.MapEntry{Key: cbor.Int(1), Val: cbor.Int(2)},   // kty: EC2
			cbor.MapEntry{Key: cbor.Int(1), Val: cbor.Int(1)},   // kty: OKP (dup)
			cbor.MapEntry{Key: cbor.Int(3), Val: cbor.Int(-7)},  // alg: ES256
			cbor.MapEntry{Key: cbor.Int(3), Val: cbor.Int(-8)},  // alg: EdDSA (dup)
			cbor.MapEntry{Key: cbor.Int(-1), Val: cbor.Int(1)},  // crv: P-256
			cbor.MapEntry{Key: cbor.Int(-1), Val: cbor.Int(6)},  // crv: Ed25519 (dup)
			cbor.MapEntry{Key: cbor.Int(-2), Val: cbor.Bytes(xBytes)},
			cbor.MapEntry{Key: cbor.Int(-3), Val: cbor.Bytes(yBytes)},
		),
	})

	// 42. COSE_Key type confusion (int vs text keys and stringified values)
	add(TestCase{
		ID:          "cose-key-type-confusion",
		Kind:        KindCBOR,
		Category:    "cose-key",
		Title:       "COSE_Key type confusion (int vs text keys & values)",
		RFCRef:      "RFC 9052 §7",
		Expected:    "SPEC_AMBIGUOUS",
		Description: "COSE_Key mixes int key 1 ('EC2') with text key \"1\" (2), int key 3 ('-7') with text key \"3\" (-7), and int -1 vs text \"-1\".",
		Input: cbor.RawMap(
			cbor.MapEntry{Key: cbor.Int(1), Val: cbor.Text("EC2")},
			cbor.MapEntry{Key: cbor.Text("1"), Val: cbor.Int(2)},
			cbor.MapEntry{Key: cbor.Int(3), Val: cbor.Text("-7")},
			cbor.MapEntry{Key: cbor.Text("3"), Val: cbor.Int(-7)},
			cbor.MapEntry{Key: cbor.Int(-1), Val: cbor.Text("P-256")},
			cbor.MapEntry{Key: cbor.Text("-1"), Val: cbor.Int(1)},
			cbor.MapEntry{Key: cbor.Int(-2), Val: cbor.Bytes(xBytes)},
			cbor.MapEntry{Key: cbor.Int(-3), Val: cbor.Bytes(yBytes)},
		),
	})

	// 43. 17B ugorji/go/codec stale tail-byte corruption PoC (a30127035f426161426262ff039f0102ff)
	add(TestCase{
		ID:          "cbor-ugorji-dup-indef-bstr-to-array",
		Kind:        KindCBOR,
		Category:    "cbor-wire",
		Title:       "Duplicate key 3: indef bstr \"aabb\" overwritten by indef array [1,2] (17B PoC)",
		RFCRef:      "RFC 8949 §5.6, §3.2",
		Expected:    "REJECT",
		Description: "17-byte PoC repeating map key 3 with indefinite bstr 'aabb' then indefinite array [1,2]; triggers stale tail-byte corruption (h'01026262') in ugorji/go/codec v1.3.2.",
		Input: cbor.RawMap(
			cbor.MapEntry{Key: cbor.Int(1), Val: cbor.Int(-8)},
			cbor.MapEntry{Key: cbor.Int(3), Val: cbor.IndefBytes([]byte("aa"), []byte("bb"))},
			cbor.MapEntry{Key: cbor.Int(3), Val: cbor.IndefArray(cbor.Int(1), cbor.Int(2))},
		),
	})

	if len(cases) < 30 {
		return nil, fmt.Errorf("expected at least 30 corpus cases, got %d", len(cases))
	}
	return cases, nil
}
