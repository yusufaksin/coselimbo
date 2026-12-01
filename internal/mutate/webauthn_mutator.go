package mutate

import (
	"crypto/ecdsa"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math/big"
	"math/rand"

	"github.com/DelaxSS/coselimbo/internal/cbor"
	"github.com/DelaxSS/coselimbo/internal/cose"
	"github.com/DelaxSS/coselimbo/internal/webauthn"
)

type waECDSASig struct {
	R, S *big.Int
}

type webauthnMutSpec struct {
	useEdDSA          bool
	fmtName           string // "none" | "packed"
	dupFmt            string // if non-empty, appends second "fmt" key
	dupAuthData       bool
	dupAttStmt        bool
	attStmtNonEmpty   bool // for fmt="none"
	packedAlgMismatch bool
	packedHighS       bool
	indefAttMap       bool
	indefAuthBstr     bool
	unsortedAttMap    bool
	attTagNum         uint64 // if >0, wraps attestationObject in CBOR tag
	attTrailing       []byte

	// COSE_Key knobs
	coseKeyNonCanonWidth cbor.IntWidth
	coseKeyDupKeys       bool
	coseKeyCollideKeys   bool
	coseKeyAlgKtySwap    bool
	coseKeyOffCurve      bool
	coseKeyCoordLenMode  string // "" | "short31" | "long33"

	// authData knobs
	flags          byte
	requireUV      bool
	corruptRPID    bool
	authTrailing   []byte

	// clientDataJSON knobs
	origin          string
	dupOrigin       bool
	dupChallenge    bool
	extraCDField    bool
	cdTrailing      []byte
}

func (s *webauthnMutSpec) clone() *webauthnMutSpec {
	cp := *s
	cp.attTrailing = append([]byte(nil), s.attTrailing...)
	cp.authTrailing = append([]byte(nil), s.authTrailing...)
	cp.cdTrailing = append([]byte(nil), s.cdTrailing...)
	return &cp
}

func (s *webauthnMutSpec) build(keys *cose.TestKeys) ([]byte, *cose.WebAuthnInput, error) {
	rpIdHash := sha256.Sum256([]byte(webauthn.DefaultRPID))
	if s.corruptRPID {
		rpIdHash[0] ^= 0x01
	}

	challengeRaw := sha256.Sum256([]byte("coselimbo-webauthn-fuzz-challenge-v1"))
	challengeB64 := base64.RawURLEncoding.EncodeToString(challengeRaw[:])
	credHash := sha256.Sum256([]byte("coselimbo-webauthn-fuzz-cred-v1"))
	credID := credHash[:16]
	credIDB64 := base64.RawURLEncoding.EncodeToString(credID)

	// Build COSE_Key
	var coseKey cbor.Raw
	if s.useEdDSA || s.coseKeyAlgKtySwap {
		algVal := cose.AlgEdDSA
		if s.coseKeyAlgKtySwap {
			algVal = cose.AlgES256
		}
		entries := []cbor.MapEntry{
			{Key: cbor.IntWithWidth(1, s.coseKeyNonCanonWidth), Val: cbor.IntWithWidth(1, s.coseKeyNonCanonWidth)},
			{Key: cbor.IntWithWidth(3, s.coseKeyNonCanonWidth), Val: cbor.IntWithWidth(algVal, s.coseKeyNonCanonWidth)},
			{Key: cbor.IntWithWidth(-1, s.coseKeyNonCanonWidth), Val: cbor.IntWithWidth(6, s.coseKeyNonCanonWidth)},
			{Key: cbor.Int(-2), Val: cbor.Bytes(keys.EdDSAPub)},
		}
		if s.coseKeyDupKeys {
			entries = append(entries, cbor.MapEntry{Key: cbor.Int(3), Val: cbor.Int(cose.AlgES256)})
		}
		if s.coseKeyCollideKeys {
			entries = append(entries, cbor.MapEntry{Key: cbor.Text("3"), Val: cbor.Int(cose.AlgES256)})
		}
		coseKey = cbor.RawMap(entries...)
	} else {
		xBytes := make([]byte, 32)
		yBytes := make([]byte, 32)
		keys.ES256Priv.X.FillBytes(xBytes)
		keys.ES256Priv.Y.FillBytes(yBytes)
		if s.coseKeyOffCurve {
			yBytes[31] ^= 0x01
		}
		switch s.coseKeyCoordLenMode {
		case "short31":
			xBytes = xBytes[1:]
		case "long33":
			xBytes = append([]byte{0x00}, xBytes...)
		}

		entries := []cbor.MapEntry{
			{Key: cbor.IntWithWidth(1, s.coseKeyNonCanonWidth), Val: cbor.IntWithWidth(2, s.coseKeyNonCanonWidth)},
			{Key: cbor.IntWithWidth(3, s.coseKeyNonCanonWidth), Val: cbor.IntWithWidth(cose.AlgES256, s.coseKeyNonCanonWidth)},
			{Key: cbor.IntWithWidth(-1, s.coseKeyNonCanonWidth), Val: cbor.IntWithWidth(1, s.coseKeyNonCanonWidth)},
			{Key: cbor.Int(-2), Val: cbor.Bytes(xBytes)},
			{Key: cbor.Int(-3), Val: cbor.Bytes(yBytes)},
		}
		if s.coseKeyDupKeys {
			entries = append(entries, cbor.MapEntry{Key: cbor.Int(3), Val: cbor.Int(cose.AlgEdDSA)})
		}
		if s.coseKeyCollideKeys {
			entries = append(entries,
				cbor.MapEntry{Key: cbor.Text("1"), Val: cbor.Int(1)},
				cbor.MapEntry{Key: cbor.Text("3"), Val: cbor.Int(cose.AlgEdDSA)},
			)
		}
		coseKey = cbor.RawMap(entries...)
	}

	// Build authData
	var aaguid [16]byte
	authData := make([]byte, 0, 32+1+4+16+2+len(credID)+len(coseKey)+len(s.authTrailing))
	authData = append(authData, rpIdHash[:]...)
	authData = append(authData, s.flags)
	authData = append(authData, 0, 0, 0, 0) // signCount = 0
	authData = append(authData, aaguid[:]...)
	var idLen [2]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(credID)))
	authData = append(authData, idLen[:]...)
	authData = append(authData, credID...)
	authData = append(authData, coseKey...)
	authData = append(authData, s.authTrailing...)

	// Build clientDataJSON
	origin := s.origin
	if origin == "" {
		origin = webauthn.DefaultOrigin
	}
	chPart := fmt.Sprintf(`"challenge":"%s"`, challengeB64)
	if s.dupChallenge {
		chPart = fmt.Sprintf(`"challenge":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","challenge":"%s"`, challengeB64)
	}
	origPart := fmt.Sprintf(`"origin":"%s"`, origin)
	if s.dupOrigin {
		origPart = fmt.Sprintf(`"origin":"https://evil.example","origin":"%s"`, origin)
	}
	extraPart := ""
	if s.extraCDField {
		extraPart = `,"x_fuzz":"v1"`
	}
	cdJSON := []byte(fmt.Sprintf(`{"type":"webauthn.create",%s,%s,"crossOrigin":false%s}`, chPart, origPart, extraPart))
	if len(s.cdTrailing) > 0 {
		cdJSON = append(cdJSON, s.cdTrailing...)
	}

	// Build attStmt
	fmtName := s.fmtName
	if fmtName == "" {
		fmtName = "none"
	}
	var attStmt cbor.Raw
	if fmtName == "packed" && !s.useEdDSA {
		sig, err := signFuzzPackedES256DER(keys.ES256Priv, authData, cdJSON, s.packedHighS)
		if err != nil {
			return nil, nil, err
		}
		algField := cose.AlgES256
		if s.packedAlgMismatch {
			algField = -35
		}
		attStmt = cbor.CanonicalMap(
			cbor.MapEntry{Key: cbor.Text("alg"), Val: cbor.Int(algField)},
			cbor.MapEntry{Key: cbor.Text("sig"), Val: cbor.Bytes(sig)},
		)
	} else {
		fmtName = "none"
		if s.attStmtNonEmpty {
			attStmt = cbor.CanonicalMap(
				cbor.MapEntry{Key: cbor.Text("sig"), Val: cbor.Bytes([]byte{0xde, 0xad})},
			)
		} else {
			attStmt = cbor.RawMap()
		}
	}

	// Build attestationObject
	var authVal cbor.Raw
	if s.indefAuthBstr {
		mid := len(authData) / 2
		authVal = cbor.IndefBytes(authData[:mid], authData[mid:])
	} else {
		authVal = cbor.Bytes(authData)
	}

	var attEntries []cbor.MapEntry
	if s.unsortedAttMap {
		attEntries = []cbor.MapEntry{
			{Key: cbor.Text("authData"), Val: authVal},
			{Key: cbor.Text("attStmt"), Val: attStmt},
			{Key: cbor.Text("fmt"), Val: cbor.Text(fmtName)},
		}
	} else {
		attEntries = []cbor.MapEntry{
			{Key: cbor.Text("fmt"), Val: cbor.Text(fmtName)},
			{Key: cbor.Text("attStmt"), Val: attStmt},
			{Key: cbor.Text("authData"), Val: authVal},
		}
	}

	if s.dupFmt != "" {
		attEntries = append(attEntries, cbor.MapEntry{Key: cbor.Text("fmt"), Val: cbor.Text(s.dupFmt)})
	}
	if s.dupAuthData {
		altAuth := append([]byte(nil), authData...)
		altAuth[0] ^= 0xff
		attEntries = append(attEntries, cbor.MapEntry{Key: cbor.Text("authData"), Val: cbor.Bytes(altAuth)})
	}
	if s.dupAttStmt {
		attEntries = append(attEntries, cbor.MapEntry{
			Key: cbor.Text("attStmt"),
			Val: cbor.CanonicalMap(cbor.MapEntry{Key: cbor.Text("x"), Val: cbor.Int(1)}),
		})
	}

	var attObj cbor.Raw
	if s.indefAttMap {
		attObj = cbor.IndefMap(attEntries...)
	} else {
		attObj = cbor.RawMap(attEntries...)
	}
	if s.attTagNum > 0 {
		attObj = cbor.Tag(s.attTagNum, attObj)
	}
	if len(s.attTrailing) > 0 {
		attObj = cbor.WithTrailingBytes(attObj, s.attTrailing)
	}

	waIn := &cose.WebAuthnInput{
		RPID:                 webauthn.DefaultRPID,
		Origin:               webauthn.DefaultOrigin,
		Challenge:            challengeB64,
		RequireUV:            s.requireUV,
		CredentialID:         credIDB64,
		ClientDataJSONB64:    base64.RawURLEncoding.EncodeToString(cdJSON),
		AttestationObjectB64: base64.RawURLEncoding.EncodeToString(attObj),
	}
	return []byte(attObj), waIn, nil
}

func signFuzzPackedES256DER(priv *ecdsa.PrivateKey, authData, cdJSON []byte, highS bool) ([]byte, error) {
	cdHash := sha256.Sum256(cdJSON)
	signed := make([]byte, len(authData)+len(cdHash))
	copy(signed, authData)
	copy(signed[len(authData):], cdHash[:])
	digest := sha256.Sum256(signed)

	r, s, err := ecdsa.Sign(cryptorand.Reader, priv, digest[:])
	if err != nil {
		return nil, err
	}
	n := priv.Curve.Params().N
	halfN := new(big.Int).Rsh(n, 1)
	isHigh := s.Cmp(halfN) > 0
	if highS && !isHigh {
		s = new(big.Int).Sub(n, s)
	} else if !highS && isHigh {
		s = new(big.Int).Sub(n, s)
	}
	return asn1.Marshal(waECDSASig{R: r, S: s})
}

func generateWebAuthnCandidate(rng *rand.Rand, seed int64, iter int, keys *cose.TestKeys) (Candidate, error) {
	spec := &webauthnMutSpec{
		useEdDSA: rng.Intn(4) == 0,
		fmtName:  "none",
		flags:    webauthn.FlagUP | webauthn.FlagUV | webauthn.FlagAT,
		origin:   webauthn.DefaultOrigin,
	}
	if !spec.useEdDSA && rng.Intn(4) == 0 {
		spec.fmtName = "packed"
	}

	numMuts := 1 + rng.Intn(3)
	var muts []string
	if spec.fmtName == "packed" {
		muts = append(muts, "fmt=packed")
	}
	if spec.useEdDSA {
		muts = append(muts, "alg=Ed25519")
	}

	for m := 0; m < numMuts; m++ {
		op := rng.Intn(18)
		switch op {
		case 0:
			w := randomWidth(rng)
			spec.coseKeyNonCanonWidth = w
			muts = append(muts, fmt.Sprintf("cosekey-noncanon(w=%d)", w))
		case 1:
			spec.coseKeyDupKeys = true
			muts = append(muts, "cosekey-dup-keys")
		case 2:
			spec.coseKeyCollideKeys = true
			muts = append(muts, "cosekey-collide-keys")
		case 3:
			spec.coseKeyAlgKtySwap = true
			muts = append(muts, "cosekey-alg-kty-swap")
		case 4:
			spec.coseKeyOffCurve = true
			muts = append(muts, "cosekey-off-curve")
		case 5:
			if rng.Intn(2) == 0 {
				spec.coseKeyCoordLenMode = "short31"
				muts = append(muts, "cosekey-x-31b")
			} else {
				spec.coseKeyCoordLenMode = "long33"
				muts = append(muts, "cosekey-x-33b")
			}
		case 6:
			spec.dupFmt = "packed"
			muts = append(muts, "att-dup-fmt")
		case 7:
			spec.dupAuthData = true
			muts = append(muts, "att-dup-authdata")
		case 8:
			spec.dupAttStmt = true
			muts = append(muts, "att-dup-attstmt")
		case 9:
			if rng.Intn(2) == 0 {
				spec.indefAuthBstr = true
				muts = append(muts, "att-indef-authbstr")
			} else {
				spec.indefAttMap = true
				muts = append(muts, "att-indef-map")
			}
		case 10:
			spec.unsortedAttMap = true
			muts = append(muts, "att-unsorted-keys")
		case 11:
			tags := []uint64{18, 55799, 999}
			spec.attTagNum = tags[rng.Intn(len(tags))]
			muts = append(muts, fmt.Sprintf("att-tag(%d)", spec.attTagNum))
		case 12:
			spec.attTrailing = []byte{0x00, 0xaa}
			muts = append(muts, "att-trailing-2b")
		case 13:
			switch rng.Intn(3) {
			case 0:
				spec.flags = webauthn.FlagUV | webauthn.FlagAT // UP=0
				muts = append(muts, "authdata-up0")
			case 1:
				spec.flags = webauthn.FlagUP | webauthn.FlagAT // UV=0
				spec.requireUV = true
				muts = append(muts, "authdata-uv0-req")
			case 2:
				spec.authTrailing = []byte{0xde, 0xad}
				muts = append(muts, "authdata-trailing-2b")
			}
		case 14:
			if spec.fmtName == "packed" {
				if rng.Intn(2) == 0 {
					spec.packedAlgMismatch = true
					muts = append(muts, "packed-alg-mismatch")
				} else {
					spec.packedHighS = true
					muts = append(muts, "packed-high-s")
				}
			} else {
				spec.attStmtNonEmpty = true
				muts = append(muts, "none-nonempty-attstmt")
			}
		case 15:
			origins := []string{
				"https://example.com:443",
				"https://EXAMPLE.COM",
				"https://example.com/",
				"https://example.com:443/",
				"HTTPS://example.com",
			}
			spec.origin = origins[rng.Intn(len(origins))]
			muts = append(muts, "origin="+spec.origin)
		case 16:
			if rng.Intn(2) == 0 {
				spec.dupOrigin = true
				muts = append(muts, "cd-dup-origin")
			} else {
				spec.dupChallenge = true
				muts = append(muts, "cd-dup-challenge")
			}
		case 17:
			if rng.Intn(2) == 0 {
				spec.extraCDField = true
				muts = append(muts, "cd-extra-field")
			} else {
				spec.cdTrailing = []byte("   ")
				muts = append(muts, "cd-trailing-ws")
			}
		}
	}

	raw, waIn, err := spec.build(keys)
	if err != nil {
		return Candidate{}, err
	}

	return Candidate{
		ID:           fmt.Sprintf("fuzz-%d-webauthn-%03d", seed, iter),
		Kind:         cose.KindWebAuthnAttestation,
		Seed:         seed,
		Iter:         iter,
		Mutations:    muts,
		Input:        raw,
		WebAuthn:     waIn,
		webauthnSpec: spec,
	}, nil
}

func proposeWebAuthnShrinks(s *webauthnMutSpec) []*webauthnMutSpec {
	var out []*webauthnMutSpec
	if len(s.attTrailing) > 0 {
		c := s.clone()
		c.attTrailing = nil
		out = append(out, c)
		if len(s.attTrailing) > 1 {
			c2 := s.clone()
			c2.attTrailing = s.attTrailing[:1]
			out = append(out, c2)
		}
	}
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
	if s.extraCDField {
		c := s.clone()
		c.extraCDField = false
		out = append(out, c)
	}
	if s.dupOrigin {
		c := s.clone()
		c.dupOrigin = false
		out = append(out, c)
	}
	if s.dupChallenge {
		c := s.clone()
		c.dupChallenge = false
		out = append(out, c)
	}
	if s.attTagNum > 0 {
		c := s.clone()
		c.attTagNum = 0
		out = append(out, c)
	}
	if s.dupFmt != "" {
		c := s.clone()
		c.dupFmt = ""
		out = append(out, c)
	}
	if s.dupAuthData {
		c := s.clone()
		c.dupAuthData = false
		out = append(out, c)
	}
	if s.dupAttStmt {
		c := s.clone()
		c.dupAttStmt = false
		out = append(out, c)
	}
	if s.indefAttMap {
		c := s.clone()
		c.indefAttMap = false
		out = append(out, c)
	}
	if s.indefAuthBstr {
		c := s.clone()
		c.indefAuthBstr = false
		out = append(out, c)
	}
	if s.unsortedAttMap {
		c := s.clone()
		c.unsortedAttMap = false
		out = append(out, c)
	}
	if s.coseKeyDupKeys {
		c := s.clone()
		c.coseKeyDupKeys = false
		out = append(out, c)
	}
	if s.coseKeyCollideKeys {
		c := s.clone()
		c.coseKeyCollideKeys = false
		out = append(out, c)
	}
	if s.coseKeyNonCanonWidth != cbor.WidthShortest {
		c := s.clone()
		c.coseKeyNonCanonWidth = cbor.WidthShortest
		out = append(out, c)
		if s.coseKeyNonCanonWidth > cbor.Width1Byte {
			c2 := s.clone()
			c2.coseKeyNonCanonWidth = cbor.Width1Byte
			out = append(out, c2)
		}
	}
	if s.coseKeyCoordLenMode != "" {
		c := s.clone()
		c.coseKeyCoordLenMode = ""
		out = append(out, c)
	}
	if s.coseKeyOffCurve {
		c := s.clone()
		c.coseKeyOffCurve = false
		out = append(out, c)
	}
	if s.coseKeyAlgKtySwap {
		c := s.clone()
		c.coseKeyAlgKtySwap = false
		out = append(out, c)
	}
	if s.fmtName == "packed" {
		c := s.clone()
		c.fmtName = "none"
		c.packedAlgMismatch = false
		c.packedHighS = false
		out = append(out, c)
	}
	if s.attStmtNonEmpty {
		c := s.clone()
		c.attStmtNonEmpty = false
		out = append(out, c)
	}
	if s.origin != webauthn.DefaultOrigin {
		c := s.clone()
		c.origin = webauthn.DefaultOrigin
		out = append(out, c)
	}
	return out
}
