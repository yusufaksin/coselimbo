package mutate

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"math/rand"
	"sync"

	"github.com/yusufaksin/coselimbo/internal/cbor"
	"github.com/yusufaksin/coselimbo/internal/cose"
	"github.com/yusufaksin/coselimbo/internal/webauthn"
)

type waAssertionCache struct {
	once      sync.Once
	wrongKey  *ecdsa.PrivateKey
	esCOSEB64 string
	edCOSEB64 string
	esPEM     string
	edPEM     string
	err       error
}

var cachedAssertMaterial waAssertionCache

func getAssertMaterial(keys *cose.TestKeys) (*waAssertionCache, error) {
	cachedAssertMaterial.once.Do(func() {
		seed := sha256.Sum256([]byte("coselimbo-fuzz-wrong-assert-key-v1"))
		ecdhPriv, err := ecdh.P256().NewPrivateKey(seed[:])
		if err != nil {
			cachedAssertMaterial.err = err
			return
		}
		u := ecdhPriv.PublicKey().Bytes()
		cachedAssertMaterial.wrongKey = &ecdsa.PrivateKey{
			PublicKey: ecdsa.PublicKey{
				Curve: elliptic.P256(),
				X:     new(big.Int).SetBytes(u[1:33]),
				Y:     new(big.Int).SetBytes(u[33:65]),
			},
			D: new(big.Int).SetBytes(seed[:]),
		}

		xB := make([]byte, 32)
		yB := make([]byte, 32)
		keys.ES256Priv.X.FillBytes(xB)
		keys.ES256Priv.Y.FillBytes(yB)
		esCOSE := cbor.CanonicalMap(
			cbor.MapEntry{Key: cbor.Int(1), Val: cbor.Int(2)},
			cbor.MapEntry{Key: cbor.Int(3), Val: cbor.Int(cose.AlgES256)},
			cbor.MapEntry{Key: cbor.Int(-1), Val: cbor.Int(1)},
			cbor.MapEntry{Key: cbor.Int(-2), Val: cbor.Bytes(xB)},
			cbor.MapEntry{Key: cbor.Int(-3), Val: cbor.Bytes(yB)},
		)
		edCOSE := cbor.CanonicalMap(
			cbor.MapEntry{Key: cbor.Int(1), Val: cbor.Int(1)},
			cbor.MapEntry{Key: cbor.Int(3), Val: cbor.Int(cose.AlgEdDSA)},
			cbor.MapEntry{Key: cbor.Int(-1), Val: cbor.Int(6)},
			cbor.MapEntry{Key: cbor.Int(-2), Val: cbor.Bytes(keys.EdDSAPub)},
		)
		cachedAssertMaterial.esCOSEB64 = base64.RawURLEncoding.EncodeToString(esCOSE)
		cachedAssertMaterial.edCOSEB64 = base64.RawURLEncoding.EncodeToString(edCOSE)

		esDER, err := x509.MarshalPKIXPublicKey(&keys.ES256Priv.PublicKey)
		if err != nil {
			cachedAssertMaterial.err = err
			return
		}
		edDER, err := x509.MarshalPKIXPublicKey(keys.EdDSAPub)
		if err != nil {
			cachedAssertMaterial.err = err
			return
		}
		cachedAssertMaterial.esPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: esDER}))
		cachedAssertMaterial.edPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edDER}))
	})
	return &cachedAssertMaterial, cachedAssertMaterial.err
}

type webauthnAssertionMutSpec struct {
	useEdDSA      bool
	signCount     uint32
	prevSignCount uint32
	flags         byte
	requireUV     bool
	corruptRPID   bool
	authTrailing  []byte
	edExtMode     string // "" | "dup-cbor" | "malformed-cbor" | "indef-map"
	truncateAuth  int

	cdType       string // "webauthn.get" | "webauthn.create"
	origin       string
	dupChallenge bool
	dupOrigin    bool
	dupType      bool
	cdTrailing   []byte

	sigMode string // "valid" | "high-s" | "raw-p1363" | "zero-rs" | "empty" | "trunc-1" | "wrong-key"
}

func (s *webauthnAssertionMutSpec) clone() *webauthnAssertionMutSpec {
	cp := *s
	cp.authTrailing = append([]byte(nil), s.authTrailing...)
	cp.cdTrailing = append([]byte(nil), s.cdTrailing...)
	return &cp
}

func (s *webauthnAssertionMutSpec) build(keys *cose.TestKeys) ([]byte, *cose.WebAuthnAssertionInput, error) {
	mat, err := getAssertMaterial(keys)
	if err != nil {
		return nil, nil, err
	}

	rpIdHash := sha256.Sum256([]byte(webauthn.DefaultRPID))
	if s.corruptRPID {
		rpIdHash[0] ^= 0x01
	}

	flags := s.flags
	var extBytes []byte
	switch s.edExtMode {
	case "dup-cbor":
		flags |= webauthn.FlagED
		extBytes = cbor.RawMap(
			cbor.MapEntry{Key: cbor.Text("uvm"), Val: cbor.Bool(true)},
			cbor.MapEntry{Key: cbor.Text("uvm"), Val: cbor.Bool(false)},
		)
	case "malformed-cbor":
		flags |= webauthn.FlagED
		extBytes = []byte{0xa3, 0x61, 0x61}
	case "indef-map":
		flags |= webauthn.FlagED
		extBytes = cbor.IndefMap(cbor.MapEntry{Key: cbor.Text("uvm"), Val: cbor.Bool(true)})
	}

	authData := make([]byte, 0, 37+len(extBytes)+len(s.authTrailing))
	authData = append(authData, rpIdHash[:]...)
	authData = append(authData, flags)
	var sc [4]byte
	binary.BigEndian.PutUint32(sc[:], s.signCount)
	authData = append(authData, sc[:]...)
	authData = append(authData, extBytes...)
	authData = append(authData, s.authTrailing...)
	if s.truncateAuth > 0 && s.truncateAuth < len(authData) {
		authData = authData[:len(authData)-s.truncateAuth]
	}

	challengeRaw := sha256.Sum256([]byte("coselimbo-webauthn-assert-fuzz-ch-v1"))
	challengeB64 := base64.RawURLEncoding.EncodeToString(challengeRaw[:])
	credHash := sha256.Sum256([]byte("coselimbo-webauthn-assert-fuzz-cred-v1"))
	credIDB64 := base64.RawURLEncoding.EncodeToString(credHash[:16])

	cdType := s.cdType
	if cdType == "" {
		cdType = "webauthn.get"
	}
	origin := s.origin
	if origin == "" {
		origin = webauthn.DefaultOrigin
	}

	typePart := fmt.Sprintf(`"type":"%s"`, cdType)
	if s.dupType {
		typePart = fmt.Sprintf(`"type":"webauthn.create","type":"%s"`, cdType)
	}
	chPart := fmt.Sprintf(`"challenge":"%s"`, challengeB64)
	if s.dupChallenge {
		chPart = fmt.Sprintf(`"challenge":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","challenge":"%s"`, challengeB64)
	}
	origPart := fmt.Sprintf(`"origin":"%s"`, origin)
	if s.dupOrigin {
		origPart = fmt.Sprintf(`"origin":"https://evil.example","origin":"%s"`, origin)
	}

	cdJSON := []byte(fmt.Sprintf(`{%s,%s,%s,"crossOrigin":false}`, typePart, chPart, origPart))
	if len(s.cdTrailing) > 0 {
		cdJSON = append(cdJSON, s.cdTrailing...)
	}

	// Sign
	var sig []byte
	alg := cose.AlgES256
	pubCOSEB64 := mat.esCOSEB64
	pubPEM := mat.esPEM
	if s.useEdDSA {
		alg = cose.AlgEdDSA
		pubCOSEB64 = mat.edCOSEB64
		pubPEM = mat.edPEM
	}

	switch s.sigMode {
	case "empty":
		sig = []byte{}
	case "zero-rs":
		sig, err = asn1.Marshal(waECDSASig{R: big.NewInt(0), S: big.NewInt(0)})
		if err != nil {
			return nil, nil, err
		}
	case "raw-p1363":
		if s.useEdDSA {
			cdHash := sha256.Sum256(cdJSON)
			signed := append(append([]byte(nil), authData...), cdHash[:]...)
			sig = ed25519.Sign(keys.EdDSAPriv, signed)
		} else {
			cdHash := sha256.Sum256(cdJSON)
			signed := append(append([]byte(nil), authData...), cdHash[:]...)
			digest := sha256.Sum256(signed)
			r, sv, err := cose.SignP256Deterministic(keys.ES256Priv, digest[:], false)
			if err != nil {
				return nil, nil, err
			}
			sig = make([]byte, 64)
			r.FillBytes(sig[0:32])
			sv.FillBytes(sig[32:64])
		}
	case "wrong-key":
		sig, err = signFuzzPackedES256DER(mat.wrongKey, authData, cdJSON, false)
		if err != nil {
			return nil, nil, err
		}
	default:
		if s.useEdDSA {
			cdHash := sha256.Sum256(cdJSON)
			signed := append(append([]byte(nil), authData...), cdHash[:]...)
			sig = ed25519.Sign(keys.EdDSAPriv, signed)
		} else {
			sig, err = signFuzzPackedES256DER(keys.ES256Priv, authData, cdJSON, s.sigMode == "high-s")
			if err != nil {
				return nil, nil, err
			}
		}
		if s.sigMode == "trunc-1" && len(sig) > 1 {
			sig = sig[:len(sig)-1]
		}
	}

	in := &cose.WebAuthnAssertionInput{
		RPID:              webauthn.DefaultRPID,
		Origin:            webauthn.DefaultOrigin,
		Challenge:         challengeB64,
		RequireUV:         s.requireUV,
		PrevSignCount:     s.prevSignCount,
		CredentialID:      credIDB64,
		CredentialAlg:     alg,
		PublicKeyCOSEB64:  pubCOSEB64,
		PublicKeyPEM:      pubPEM,
		ClientDataJSONB64: base64.RawURLEncoding.EncodeToString(cdJSON),
		AuthDataB64:       base64.RawURLEncoding.EncodeToString(authData),
		SignatureB64:      base64.RawURLEncoding.EncodeToString(sig),
	}
	return authData, in, nil
}

func generateWebAuthnAssertionCandidate(rng *rand.Rand, seed int64, iter int, keys *cose.TestKeys) (Candidate, error) {
	spec := &webauthnAssertionMutSpec{
		useEdDSA:      rng.Intn(4) == 0,
		signCount:     webauthn.DefaultPrevSignCount + 1,
		prevSignCount: webauthn.DefaultPrevSignCount,
		flags:         webauthn.FlagUP | webauthn.FlagUV,
		cdType:        "webauthn.get",
		origin:        webauthn.DefaultOrigin,
		sigMode:       "valid",
	}

	numMuts := 1 + rng.Intn(3)
	var muts []string
	if spec.useEdDSA {
		muts = append(muts, "alg=Ed25519")
	}

	for m := 0; m < numMuts; m++ {
		op := rng.Intn(14)
		switch op {
		case 0:
			scs := []uint32{0, 5, webauthn.DefaultPrevSignCount}
			spec.signCount = scs[rng.Intn(len(scs))]
			muts = append(muts, fmt.Sprintf("signCount=%d", spec.signCount))
		case 1:
			spec.cdType = "webauthn.create"
			muts = append(muts, "type=webauthn.create")
		case 2:
			spec.flags = webauthn.FlagUV // UP=0
			muts = append(muts, "up=0")
		case 3:
			spec.flags = webauthn.FlagUP // UV=0
			spec.requireUV = true
			muts = append(muts, "uv=0-req")
		case 4:
			spec.corruptRPID = true
			muts = append(muts, "rpid-bitflip")
		case 5:
			origins := []string{
				"https://example.com/",
				"HTTPS://example.com",
				"https://example.com:443",
				"https://EXAMPLE.COM",
			}
			spec.origin = origins[rng.Intn(len(origins))]
			muts = append(muts, "origin="+spec.origin)
		case 6:
			spec.dupChallenge = true
			muts = append(muts, "cd-dup-challenge")
		case 7:
			spec.dupOrigin = true
			muts = append(muts, "cd-dup-origin")
		case 8:
			spec.dupType = true
			muts = append(muts, "cd-dup-type")
		case 9:
			if rng.Intn(2) == 0 {
				spec.cdTrailing = []byte("   ")
				muts = append(muts, "cd-trailing-ws")
			} else {
				spec.cdTrailing = []byte(" GARBAGE")
				muts = append(muts, "cd-trailing-garbage")
			}
		case 10:
			spec.authTrailing = []byte{0xde, 0xad}
			muts = append(muts, "auth-trailing-2b")
		case 11:
			modes := []string{"dup-cbor", "malformed-cbor", "indef-map"}
			em := modes[rng.Intn(len(modes))]
			spec.edExtMode = em
			muts = append(muts, "ed1="+em)
		case 12:
			sigModes := []string{"high-s", "raw-p1363", "zero-rs", "empty", "trunc-1", "wrong-key"}
			sm := sigModes[rng.Intn(len(sigModes))]
			spec.sigMode = sm
			muts = append(muts, "sig="+sm)
		case 13:
			spec.truncateAuth = 1 + rng.Intn(10)
			muts = append(muts, fmt.Sprintf("auth-trunc-%db", spec.truncateAuth))
		}
	}

	raw, in, err := spec.build(keys)
	if err != nil {
		return Candidate{}, err
	}

	return Candidate{
		ID:                fmt.Sprintf("fuzz-%d-assert-%03d", seed, iter),
		Kind:              cose.KindWebAuthnAssertion,
		Seed:              seed,
		Iter:              iter,
		Mutations:         muts,
		Input:             raw,
		WebAuthnAssertion: in,
		waAssertSpec:      spec,
	}, nil
}

func proposeWebAuthnAssertionShrinks(s *webauthnAssertionMutSpec) []*webauthnAssertionMutSpec {
	var out []*webauthnAssertionMutSpec
	if len(s.authTrailing) > 0 {
		c := s.clone()
		c.authTrailing = nil
		out = append(out, c)
		if len(s.authTrailing) > 1 {
			c2 := s.clone()
			c2.authTrailing = s.authTrailing[:1]
			out = append(out, c2)
		}
	}
	if len(s.cdTrailing) > 0 {
		c := s.clone()
		c.cdTrailing = nil
		out = append(out, c)
	}
	if s.edExtMode != "" {
		c := s.clone()
		c.edExtMode = ""
		out = append(out, c)
	}
	if s.dupChallenge {
		c := s.clone()
		c.dupChallenge = false
		out = append(out, c)
	}
	if s.dupOrigin {
		c := s.clone()
		c.dupOrigin = false
		out = append(out, c)
	}
	if s.dupType {
		c := s.clone()
		c.dupType = false
		out = append(out, c)
	}
	if s.origin != webauthn.DefaultOrigin {
		c := s.clone()
		c.origin = webauthn.DefaultOrigin
		out = append(out, c)
	}
	if s.cdType != "webauthn.get" {
		c := s.clone()
		c.cdType = "webauthn.get"
		out = append(out, c)
	}
	if s.sigMode != "valid" {
		c := s.clone()
		c.sigMode = "valid"
		out = append(out, c)
	}
	if s.signCount != webauthn.DefaultPrevSignCount+1 {
		c := s.clone()
		c.signCount = webauthn.DefaultPrevSignCount + 1
		out = append(out, c)
	}
	if s.truncateAuth > 0 {
		c := s.clone()
		c.truncateAuth = 0
		out = append(out, c)
	}
	return out
}
