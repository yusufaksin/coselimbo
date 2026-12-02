// Package mutate implements a deterministic grammar-guided CBOR/COSE mutator
// and an automatic delta-minimizer for differential fuzzing.
package mutate

import (
	"fmt"
	"math/rand"

	"github.com/yusufaksin/coselimbo/internal/cbor"
	"github.com/yusufaksin/coselimbo/internal/cose"
)

// Candidate is a single mutated fuzz input paired with its grammar recipe.
type Candidate struct {
	ID                string
	Kind              string // "cbor" | "cose_sign1" | "webauthn_attestation" | "webauthn_assertion"
	Seed              int64
	Iter              int
	Mutations         []string
	Input             []byte
	KeyJWK            *cose.KeyJWK
	WebAuthn          *cose.WebAuthnInput
	WebAuthnAssertion *cose.WebAuthnAssertionInput

	coseSpec     *coseMutSpec
	cborSpec     *cborMutSpec
	webauthnSpec *webauthnMutSpec
	waAssertSpec *webauthnAssertionMutSpec
}

type tagWrapSpec struct {
	num   uint64
	width cbor.IntWidth
}

type cborMutSpec struct {
	entries   []cbor.MapEntry
	indefMap  bool
	tags      []tagWrapSpec
	nestDepth int
	trailing  []byte
	truncate  int
}

func (s *cborMutSpec) clone() *cborMutSpec {
	cp := *s
	cp.entries = append([]cbor.MapEntry(nil), s.entries...)
	cp.tags = append([]tagWrapSpec(nil), s.tags...)
	cp.trailing = append([]byte(nil), s.trailing...)
	return &cp
}

func (s *cborMutSpec) build() []byte {
	var item cbor.Raw
	if s.indefMap {
		item = cbor.IndefMap(s.entries...)
	} else {
		item = cbor.RawMap(s.entries...)
	}
	if s.nestDepth > 0 {
		item = cbor.NestedArrays(s.nestDepth, item)
	}
	for i := len(s.tags) - 1; i >= 0; i-- {
		t := s.tags[i]
		item = cbor.TagWithWidth(t.num, t.width, item)
	}
	if len(s.trailing) > 0 {
		item = cbor.WithTrailingBytes(item, s.trailing)
	}
	if s.truncate > 0 && s.truncate < len(item) {
		item = item[:len(item)-s.truncate]
	}
	return []byte(item)
}

type coseMutSpec struct {
	useEdDSA      bool
	tagMode       string // "tag18", "untagged", "tag98", "tag999", "double18", "tag18-overlong"
	outerIndef    bool
	protMode      string // "normal", "empty-bstr", "empty-map-a0", "indef-bstr", "indef-map"
	protEntries   []cbor.MapEntry
	unprotEntries []cbor.MapEntry
	protTrailing  []byte
	outerTrailing []byte
	payload       []byte
	sigMode       string // "valid-low-s", "high-s", "der", "trunc-1", "pad-1", "flip-bit"
	truncateOuter int
}

func (s *coseMutSpec) clone() *coseMutSpec {
	cp := *s
	cp.protEntries = append([]cbor.MapEntry(nil), s.protEntries...)
	cp.unprotEntries = append([]cbor.MapEntry(nil), s.unprotEntries...)
	cp.protTrailing = append([]byte(nil), s.protTrailing...)
	cp.outerTrailing = append([]byte(nil), s.outerTrailing...)
	cp.payload = append([]byte(nil), s.payload...)
	return &cp
}

func (s *coseMutSpec) build(keys *cose.TestKeys) ([]byte, *cose.KeyJWK, error) {
	var protLogical []byte
	var protEncoded cbor.Raw

	switch s.protMode {
	case "empty-bstr":
		protLogical = []byte{}
		protEncoded = cbor.Bytes([]byte{})
	case "empty-map-a0":
		protLogical = []byte(cbor.RawMap())
		if len(s.protTrailing) > 0 {
			protLogical = append(protLogical, s.protTrailing...)
		}
		protEncoded = cbor.Bytes(protLogical)
	case "indef-map":
		protLogical = []byte(cbor.IndefMap(s.protEntries...))
		if len(s.protTrailing) > 0 {
			protLogical = append(protLogical, s.protTrailing...)
		}
		protEncoded = cbor.Bytes(protLogical)
	case "indef-bstr":
		protLogical = []byte(cbor.RawMap(s.protEntries...))
		if len(s.protTrailing) > 0 {
			protLogical = append(protLogical, s.protTrailing...)
		}
		mid := len(protLogical) / 2
		if mid == 0 && len(protLogical) > 0 {
			mid = 1
		}
		protEncoded = cbor.IndefBytes(protLogical[:mid], protLogical[mid:])
	default: // "normal"
		protLogical = []byte(cbor.RawMap(s.protEntries...))
		if len(s.protTrailing) > 0 {
			protLogical = append(protLogical, s.protTrailing...)
		}
		protEncoded = cbor.Bytes(protLogical)
	}

	unprotEncoded := cbor.RawMap(s.unprotEntries...)

	var sig []byte
	var err error
	var jwk cose.KeyJWK
	if s.useEdDSA {
		jwk = keys.EdDSAJWK
		sig = cose.SignEdDSA(keys.EdDSAPriv, protLogical, nil, s.payload)
	} else {
		jwk = keys.ES256JWK
		switch s.sigMode {
		case "high-s":
			sig, err = cose.SignES256Raw(keys.ES256Priv, protLogical, nil, s.payload, true)
		case "der":
			sig, err = cose.SignES256DER(keys.ES256Priv, protLogical, nil, s.payload)
		default:
			sig, err = cose.SignES256Raw(keys.ES256Priv, protLogical, nil, s.payload, false)
		}
		if err != nil {
			return nil, nil, err
		}
	}

	switch s.sigMode {
	case "trunc-1":
		if len(sig) > 1 {
			sig = sig[:len(sig)-1]
		}
	case "pad-1":
		sig = append(append([]byte(nil), sig...), 0x00)
	case "flip-bit":
		if len(sig) > 0 {
			sig = append([]byte(nil), sig...)
			sig[0] ^= 0x01
		}
	}

	var arr cbor.Raw
	if s.outerIndef {
		arr = cbor.IndefArray(protEncoded, unprotEncoded, cbor.Bytes(s.payload), cbor.Bytes(sig))
	} else {
		arr = cbor.Array(protEncoded, unprotEncoded, cbor.Bytes(s.payload), cbor.Bytes(sig))
	}

	var out cbor.Raw
	switch s.tagMode {
	case "untagged":
		out = arr
	case "tag98":
		out = cbor.Tag(cose.TagSign, arr)
	case "tag999":
		out = cbor.Tag(999, arr)
	case "double18":
		out = cbor.Tag(cose.TagSign1, cbor.Tag(cose.TagSign1, arr))
	case "tag18-overlong":
		out = cbor.TagWithWidth(cose.TagSign1, cbor.Width4Bytes, arr)
	default: // "tag18"
		out = cbor.Tag(cose.TagSign1, arr)
	}

	if len(s.outerTrailing) > 0 {
		out = cbor.WithTrailingBytes(out, s.outerTrailing)
	}
	if s.truncateOuter > 0 && s.truncateOuter < len(out) {
		out = out[:len(out)-s.truncateOuter]
	}

	return []byte(out), &jwk, nil
}

// GenerateCandidates deterministically creates `iters` structure-aware mutated
// COSE_Sign1, CBOR, WebAuthn Attestation, and WebAuthn Assertion candidates.
func GenerateCandidates(seed int64, iters int, keys *cose.TestKeys) ([]Candidate, error) {
	if iters <= 0 {
		return nil, fmt.Errorf("iters must be positive, got %d", iters)
	}
	rng := rand.New(rand.NewSource(seed))
	out := make([]Candidate, 0, iters)

	for i := 0; i < iters; i++ {
		switch i % 4 {
		case 0:
			c, err := generateCOSECandidate(rng, seed, i, keys)
			if err != nil {
				return nil, fmt.Errorf("iter %d cose: %w", i, err)
			}
			out = append(out, c)
		case 1:
			c := generateCBORCandidate(rng, seed, i)
			out = append(out, c)
		case 2:
			c, err := generateWebAuthnCandidate(rng, seed, i, keys)
			if err != nil {
				return nil, fmt.Errorf("iter %d webauthn: %w", i, err)
			}
			out = append(out, c)
		case 3:
			c, err := generateWebAuthnAssertionCandidate(rng, seed, i, keys)
			if err != nil {
				return nil, fmt.Errorf("iter %d webauthn_assertion: %w", i, err)
			}
			out = append(out, c)
		}
	}
	return out, nil
}

func randomWidth(rng *rand.Rand) cbor.IntWidth {
	widths := []cbor.IntWidth{cbor.Width1Byte, cbor.Width2Bytes, cbor.Width4Bytes, cbor.Width8Bytes}
	return widths[rng.Intn(len(widths))]
}

func generateCBORCandidate(rng *rand.Rand, seed int64, iter int) Candidate {
	spec := &cborMutSpec{
		entries: []cbor.MapEntry{
			{Key: cbor.Int(1), Val: cbor.Int(-7)},
		},
	}

	numMuts := 1 + rng.Intn(3)
	var muts []string

	for m := 0; m < numMuts; m++ {
		op := rng.Intn(11)
		switch op {
		case 0:
			w := randomWidth(rng)
			spec.entries[0] = cbor.MapEntry{
				Key: cbor.IntWithWidth(1, w),
				Val: cbor.IntWithWidth(-7, w),
			}
			muts = append(muts, fmt.Sprintf("noncanon-int(w=%d)", w))
		case 1:
			spec.entries = append(spec.entries, cbor.MapEntry{
				Key: cbor.Int(1),
				Val: cbor.Int(-8),
			})
			muts = append(muts, "dup-key(1:-8)")
		case 2:
			spec.entries = append(spec.entries, cbor.MapEntry{
				Key: cbor.Text("1"),
				Val: cbor.Int(-8),
			})
			muts = append(muts, "collide-key(\"1\":-8)")
		case 3:
			spec.entries = append([]cbor.MapEntry{
				{Key: cbor.Int(10), Val: cbor.Int(99)},
				{Key: cbor.Int(-1), Val: cbor.Int(1)},
			}, spec.entries...)
			muts = append(muts, "unsorted-keys")
		case 4:
			spec.indefMap = true
			muts = append(muts, "indef-map")
		case 5:
			spec.entries = append(spec.entries, cbor.MapEntry{
				Key: cbor.Int(3),
				Val: cbor.IndefBytes([]byte("aa"), []byte("bb")),
			})
			muts = append(muts, "indef-bstr-val")
		case 6:
			spec.entries = append(spec.entries, cbor.MapEntry{
				Key: cbor.Int(3),
				Val: cbor.IndefArray(cbor.Int(1), cbor.Int(2)),
			})
			muts = append(muts, "indef-array-val")
		case 7:
			tagNums := []uint64{0, 18, 98, 999, 55799}
			tn := tagNums[rng.Intn(len(tagNums))]
			w := cbor.WidthShortest
			if rng.Intn(2) == 0 {
				w = randomWidth(rng)
				if tn > 0xff && w == cbor.Width1Byte {
					w = cbor.Width2Bytes
				}
				if tn > 0xffff && w < cbor.Width4Bytes {
					w = cbor.Width4Bytes
				}
			}
			spec.tags = append(spec.tags, tagWrapSpec{num: tn, width: w})
			muts = append(muts, fmt.Sprintf("tag(%d,w=%d)", tn, w))
		case 8:
			depths := []int{16, 33, 48, 65}
			d := depths[rng.Intn(len(depths))]
			spec.nestDepth = d
			muts = append(muts, fmt.Sprintf("nest(%d)", d))
		case 9:
			floats := []struct {
				name string
				raw  cbor.Raw
			}{
				{"f16-neg0", cbor.Float16NegZero()},
				{"f16-qnan", cbor.Float16CanonicalNaN()},
				{"f16-snan", cbor.Float16SignalingNaN()},
				{"f64-pnan", cbor.Float64PayloadNaN()},
			}
			fl := floats[rng.Intn(len(floats))]
			spec.entries = append(spec.entries, cbor.MapEntry{
				Key: cbor.Int(-1),
				Val: fl.raw,
			})
			muts = append(muts, "float("+fl.name+")")
		case 10:
			if rng.Intn(2) == 0 {
				spec.trailing = []byte{0x00, 0xde, 0xad}
				muts = append(muts, "trailing-3b")
			} else {
				spec.truncate = 1
				muts = append(muts, "truncate-1b")
			}
		}
	}

	return Candidate{
		ID:        fmt.Sprintf("fuzz-%d-cbor-%03d", seed, iter),
		Kind:      cose.KindCBOR,
		Seed:      seed,
		Iter:      iter,
		Mutations: muts,
		Input:     spec.build(),
		cborSpec:  spec,
	}
}

func generateCOSECandidate(rng *rand.Rand, seed int64, iter int, keys *cose.TestKeys) (Candidate, error) {
	// 80% ES256 so all 3 COSE verifiers participate; 20% EdDSA to stress Go-vs-Go verifiers.
	useEdDSA := rng.Intn(5) == 0
	alg := cose.AlgES256
	kid := keys.ES256Kid
	if useEdDSA {
		alg = cose.AlgEdDSA
		kid = keys.EdDSAKid
	}

	spec := &coseMutSpec{
		useEdDSA: useEdDSA,
		tagMode:  "tag18",
		protMode: "normal",
		protEntries: []cbor.MapEntry{
			{Key: cbor.Int(cose.HeaderAlg), Val: cbor.Int(alg)},
		},
		unprotEntries: []cbor.MapEntry{
			{Key: cbor.Int(cose.HeaderKid), Val: cbor.Bytes(kid)},
		},
		payload: []byte(fmt.Sprintf("fuzz-p-%d", iter)),
		sigMode: "valid-low-s",
	}

	numMuts := 1 + rng.Intn(3)
	var muts []string
	if useEdDSA {
		muts = append(muts, "alg=EdDSA")
	}

	for m := 0; m < numMuts; m++ {
		op := rng.Intn(14)
		switch op {
		case 0:
			w := randomWidth(rng)
			spec.protEntries[0] = cbor.MapEntry{
				Key: cbor.IntWithWidth(cose.HeaderAlg, w),
				Val: cbor.IntWithWidth(alg, w),
			}
			muts = append(muts, fmt.Sprintf("prot-noncanon-alg(w=%d)", w))
		case 1:
			other := cose.AlgEdDSA
			if useEdDSA {
				other = cose.AlgES256
			}
			if rng.Intn(2) == 0 {
				spec.protEntries = append(spec.protEntries, cbor.MapEntry{
					Key: cbor.Int(cose.HeaderAlg),
					Val: cbor.Int(other),
				})
				muts = append(muts, "prot-dup-alg-second")
			} else {
				spec.protEntries = append([]cbor.MapEntry{
					{Key: cbor.Int(cose.HeaderAlg), Val: cbor.Int(other)},
				}, spec.protEntries...)
				muts = append(muts, "prot-dup-alg-first")
			}
		case 2:
			spec.protEntries = append(spec.protEntries, cbor.MapEntry{
				Key: cbor.Text("1"),
				Val: cbor.Int(cose.AlgEdDSA),
			})
			muts = append(muts, "prot-collide-key-1")
		case 3:
			// Move alg to unprotected header
			spec.protMode = "empty-bstr"
			spec.unprotEntries = append(spec.unprotEntries, cbor.MapEntry{
				Key: cbor.Int(cose.HeaderAlg),
				Val: cbor.Int(alg),
			})
			muts = append(muts, "move-alg-unprot")
		case 4:
			// Conflict alg or kid across protected and unprotected
			if rng.Intn(2) == 0 {
				spec.unprotEntries = append(spec.unprotEntries, cbor.MapEntry{
					Key: cbor.Int(cose.HeaderAlg),
					Val: cbor.Int(cose.AlgEdDSA),
				})
				muts = append(muts, "conflict-alg-prot-unprot")
			} else {
				spec.protEntries = append(spec.protEntries, cbor.MapEntry{
					Key: cbor.Int(cose.HeaderKid),
					Val: cbor.Bytes([]byte("prot-kid")),
				})
				muts = append(muts, "conflict-kid-prot-unprot")
			}
		case 5:
			// Unsorted protected keys
			spec.protEntries = append([]cbor.MapEntry{
				{Key: cbor.Int(99), Val: cbor.Text("x")},
			}, spec.protEntries...)
			muts = append(muts, "prot-unsorted-key")
		case 6:
			modes := []string{"indef-bstr", "indef-map", "empty-map-a0"}
			pm := modes[rng.Intn(len(modes))]
			spec.protMode = pm
			muts = append(muts, "prot-mode="+pm)
		case 7:
			spec.outerIndef = true
			muts = append(muts, "outer-indef-array")
		case 8:
			// crit variations
			switch rng.Intn(4) {
			case 0:
				spec.protEntries = append(spec.protEntries,
					cbor.MapEntry{Key: cbor.Int(cose.HeaderCrit), Val: cbor.Array(cbor.Int(777))},
					cbor.MapEntry{Key: cbor.Int(777), Val: cbor.Bool(true)},
				)
				muts = append(muts, "crit-unknown(777)")
			case 1:
				spec.protEntries = append(spec.protEntries,
					cbor.MapEntry{Key: cbor.Int(cose.HeaderCrit), Val: cbor.Array(cbor.Int(cose.HeaderKid))},
				)
				muts = append(muts, "crit-missing-ref")
			case 2:
				spec.protEntries = append(spec.protEntries,
					cbor.MapEntry{Key: cbor.Int(cose.HeaderCrit), Val: cbor.Array()},
				)
				muts = append(muts, "crit-empty")
			case 3:
				spec.unprotEntries = append(spec.unprotEntries,
					cbor.MapEntry{Key: cbor.Int(cose.HeaderCrit), Val: cbor.Array(cbor.Int(777))},
				)
				muts = append(muts, "crit-in-unprot")
			}
		case 9:
			tags := []string{"untagged", "tag98", "tag999", "double18", "tag18-overlong"}
			tm := tags[rng.Intn(len(tags))]
			spec.tagMode = tm
			muts = append(muts, "tag="+tm)
		case 10:
			spec.protTrailing = []byte{0x00, 0x01}
			muts = append(muts, "prot-trailing-2b")
		case 11:
			spec.outerTrailing = []byte{0xde, 0xad}
			muts = append(muts, "outer-trailing-2b")
		case 12:
			if !useEdDSA {
				sigModes := []string{"high-s", "der", "trunc-1", "pad-1", "flip-bit"}
				sm := sigModes[rng.Intn(len(sigModes))]
				spec.sigMode = sm
				muts = append(muts, "sig="+sm)
			} else {
				spec.sigMode = "pad-1"
				muts = append(muts, "sig=pad-1")
			}
		case 13:
			spec.truncateOuter = 1 + rng.Intn(3)
			muts = append(muts, fmt.Sprintf("outer-trunc-%db", spec.truncateOuter))
		}
	}

	raw, jwk, err := spec.build(keys)
	if err != nil {
		return Candidate{}, err
	}

	return Candidate{
		ID:        fmt.Sprintf("fuzz-%d-cose-%03d", seed, iter),
		Kind:      cose.KindCOSESign1,
		Seed:      seed,
		Iter:      iter,
		Mutations: muts,
		Input:     raw,
		KeyJWK:    jwk,
		coseSpec:  spec,
	}, nil
}
