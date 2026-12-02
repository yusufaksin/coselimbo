package mutate

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math/big"
	"math/rand"
	"sync"
	"time"

	"github.com/yusufaksin/coselimbo/internal/cbor"
	"github.com/yusufaksin/coselimbo/internal/cose"
	"github.com/yusufaksin/coselimbo/internal/webauthn"
)

type waECDSASig struct {
	R, S *big.Int
}

type waAttCertCache struct {
	once        sync.Once
	attKey      *ecdsa.PrivateKey
	validCert   []byte
	badCert     []byte
	corruptCert []byte
	err         error
}

var cachedAttCerts waAttCertCache

func getAttCerts() (*waAttCertCache, error) {
	cachedAttCerts.once.Do(func() {
		derive := func(label string) (*ecdsa.PrivateKey, error) {
			seed := sha256.Sum256([]byte(label))
			p, err := ecdh.P256().NewPrivateKey(seed[:])
			if err != nil {
				return nil, err
			}
			u := p.PublicKey().Bytes()
			return &ecdsa.PrivateKey{
				PublicKey: ecdsa.PublicKey{
					Curve: elliptic.P256(),
					X:     new(big.Int).SetBytes(u[1:33]),
					Y:     new(big.Int).SetBytes(u[33:65]),
				},
				D: new(big.Int).SetBytes(seed[:]),
			}, nil
		}

		caKey, err := derive("coselimbo-fuzz-att-ca-v1")
		if err != nil {
			cachedAttCerts.err = err
			return
		}
		attKey, err := derive("coselimbo-fuzz-att-leaf-v1")
		if err != nil {
			cachedAttCerts.err = err
			return
		}
		cachedAttCerts.attKey = attKey

		nb := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
		na := time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC)
		caTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(9001),
			Subject:               pkix.Name{CommonName: "CoseLimbo Fuzz CA", Organization: []string{"CoseLimbo"}},
			NotBefore:             nb,
			NotAfter:              na,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		caSigner := cose.DeterministicECDSASigner{Priv: caKey}
		caDER, err := x509.CreateCertificate(cose.NewDeterministicReader("coselimbo-fuzz-ca"), caTmpl, caTmpl, &caKey.PublicKey, caSigner)
		if err != nil {
			cachedAttCerts.err = err
			return
		}
		caCert, err := x509.ParseCertificate(caDER)
		if err != nil {
			cachedAttCerts.err = err
			return
		}

		validLeaf := &x509.Certificate{
			SerialNumber: big.NewInt(9002),
			Subject: pkix.Name{
				Country:            []string{"US"},
				Organization:       []string{"CoseLimbo"},
				OrganizationalUnit: []string{"Authenticator Attestation"},
				CommonName:         "CoseLimbo Fuzz Auth",
			},
			NotBefore:             nb,
			NotAfter:              na,
			KeyUsage:              x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  false,
		}
		cachedAttCerts.validCert, err = x509.CreateCertificate(cose.NewDeterministicReader("coselimbo-fuzz-leaf"), validLeaf, caCert, &attKey.PublicKey, caSigner)
		if err != nil {
			cachedAttCerts.err = err
			return
		}

		badLeaf := &x509.Certificate{
			SerialNumber:          big.NewInt(9003),
			Subject:               pkix.Name{CommonName: "Invalid CA Cert"},
			NotBefore:             nb,
			NotAfter:              na,
			KeyUsage:              x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		cachedAttCerts.badCert, err = x509.CreateCertificate(cose.NewDeterministicReader("coselimbo-fuzz-bad-leaf"), badLeaf, caCert, &attKey.PublicKey, caSigner)
		if err != nil {
			cachedAttCerts.err = err
			return
		}
		cachedAttCerts.corruptCert = append([]byte(nil), cachedAttCerts.validCert[:len(cachedAttCerts.validCert)/3]...)
	})
	return &cachedAttCerts, cachedAttCerts.err
}

type webauthnMutSpec struct {
	useEdDSA          bool
	fmtName           string // "none" | "packed" | "packed-x5c" | "fido-u2f" | "tpm"
	dupFmt            string
	dupAuthData       bool
	dupAttStmt        bool
	attStmtNonEmpty   bool
	packedAlgMismatch bool
	packedHighS       bool
	x5cMode           string // "" | "valid" | "corrupt" | "empty" | "missing" | "bad-cert"
	nonZeroAAGUID     bool
	tpmCertInfo       []byte
	tpmPubArea        []byte
	indefAttMap       bool
	indefAuthBstr     bool
	unsortedAttMap    bool
	attTagNum         uint64
	attTrailing       []byte

	// COSE_Key knobs
	coseKeyNonCanonWidth cbor.IntWidth
	coseKeyDupKeys       bool
	coseKeyCollideKeys   bool
	coseKeyAlgKtySwap    bool
	coseKeyOffCurve      bool
	coseKeyCoordLenMode  string // "" | "short31" | "long33"

	// authData knobs
	flags        byte
	requireUV    bool
	corruptRPID  bool
	authTrailing []byte

	// clientDataJSON knobs
	origin       string
	dupOrigin    bool
	dupChallenge bool
	extraCDField bool
	cdTrailing   []byte
}

func (s *webauthnMutSpec) clone() *webauthnMutSpec {
	cp := *s
	cp.attTrailing = append([]byte(nil), s.attTrailing...)
	cp.authTrailing = append([]byte(nil), s.authTrailing...)
	cp.cdTrailing = append([]byte(nil), s.cdTrailing...)
	cp.tpmCertInfo = append([]byte(nil), s.tpmCertInfo...)
	cp.tpmPubArea = append([]byte(nil), s.tpmPubArea...)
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

	var coseKey cbor.Raw
	if (s.useEdDSA || s.coseKeyAlgKtySwap) && s.fmtName != "fido-u2f" {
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

	var aaguid [16]byte
	if s.nonZeroAAGUID {
		aaguid = [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	}
	authData := make([]byte, 0, 32+1+4+16+2+len(credID)+len(coseKey)+len(s.authTrailing))
	authData = append(authData, rpIdHash[:]...)
	authData = append(authData, s.flags)
	authData = append(authData, 0, 0, 0, 0)
	authData = append(authData, aaguid[:]...)
	var idLen [2]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(credID)))
	authData = append(authData, idLen[:]...)
	authData = append(authData, credID...)
	authData = append(authData, coseKey...)
	authData = append(authData, s.authTrailing...)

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

	wireFmt := s.fmtName
	if wireFmt == "" {
		wireFmt = "none"
	}

	var attStmt cbor.Raw
	switch s.fmtName {
	case "packed":
		if s.useEdDSA {
			wireFmt = "none"
			attStmt = cbor.RawMap()
		} else {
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
		}
	case "packed-x5c":
		wireFmt = "packed"
		certs, err := getAttCerts()
		if err != nil {
			return nil, nil, err
		}
		sig, err := signFuzzPackedES256DER(certs.attKey, authData, cdJSON, s.packedHighS)
		if err != nil {
			return nil, nil, err
		}
		entries := []cbor.MapEntry{
			{Key: cbor.Text("alg"), Val: cbor.Int(cose.AlgES256)},
			{Key: cbor.Text("sig"), Val: cbor.Bytes(sig)},
		}
		if x5cVal := buildX5CField(certs, s.x5cMode); x5cVal != nil {
			entries = append(entries, cbor.MapEntry{Key: cbor.Text("x5c"), Val: x5cVal})
		}
		attStmt = cbor.CanonicalMap(entries...)
	case "fido-u2f":
		wireFmt = "fido-u2f"
		certs, err := getAttCerts()
		if err != nil {
			return nil, nil, err
		}
		uncomp := append([]byte{0x04}, xBytes...)
		uncomp = append(uncomp, yBytes...)
		cdHash := sha256.Sum256(cdJSON)
		vData := make([]byte, 0, 1+32+32+len(credID)+len(uncomp))
		vData = append(vData, 0x00)
		vData = append(vData, rpIdHash[:]...)
		vData = append(vData, cdHash[:]...)
		vData = append(vData, credID...)
		vData = append(vData, uncomp...)
		digest := sha256.Sum256(vData)
		sig, err := cose.SignP256DERDeterministic(certs.attKey, digest[:], false)
		if err != nil {
			return nil, nil, err
		}
		entries := []cbor.MapEntry{
			{Key: cbor.Text("sig"), Val: cbor.Bytes(sig)},
		}
		if x5cVal := buildX5CField(certs, s.x5cMode); x5cVal != nil {
			entries = append(entries, cbor.MapEntry{Key: cbor.Text("x5c"), Val: x5cVal})
		}
		attStmt = cbor.CanonicalMap(entries...)
	case "tpm":
		wireFmt = "tpm"
		certs, err := getAttCerts()
		if err != nil {
			return nil, nil, err
		}
		sig, err := signFuzzPackedES256DER(certs.attKey, authData, cdJSON, false)
		if err != nil {
			return nil, nil, err
		}
		entries := []cbor.MapEntry{
			{Key: cbor.Text("ver"), Val: cbor.Text("2.0")},
			{Key: cbor.Text("alg"), Val: cbor.Int(cose.AlgES256)},
			{Key: cbor.Text("sig"), Val: cbor.Bytes(sig)},
			{Key: cbor.Text("certInfo"), Val: cbor.Bytes(s.tpmCertInfo)},
			{Key: cbor.Text("pubArea"), Val: cbor.Bytes(s.tpmPubArea)},
		}
		if x5cVal := buildX5CField(certs, s.x5cMode); x5cVal != nil {
			entries = append(entries, cbor.MapEntry{Key: cbor.Text("x5c"), Val: x5cVal})
		}
		attStmt = cbor.CanonicalMap(entries...)
	default:
		wireFmt = "none"
		if s.attStmtNonEmpty {
			attStmt = cbor.CanonicalMap(
				cbor.MapEntry{Key: cbor.Text("sig"), Val: cbor.Bytes([]byte{0xde, 0xad})},
			)
		} else {
			attStmt = cbor.RawMap()
		}
	}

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
			{Key: cbor.Text("fmt"), Val: cbor.Text(wireFmt)},
		}
	} else {
		attEntries = []cbor.MapEntry{
			{Key: cbor.Text("fmt"), Val: cbor.Text(wireFmt)},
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

func buildX5CField(certs *waAttCertCache, mode string) cbor.Raw {
	switch mode {
	case "missing":
		return nil
	case "empty":
		return cbor.Array()
	case "corrupt":
		return cbor.Array(cbor.Bytes(certs.corruptCert))
	case "bad-cert":
		return cbor.Array(cbor.Bytes(certs.badCert))
	default: // "valid" or ""
		return cbor.Array(cbor.Bytes(certs.validCert))
	}
}

func signFuzzPackedES256DER(priv *ecdsa.PrivateKey, authData, cdJSON []byte, highS bool) ([]byte, error) {
	cdHash := sha256.Sum256(cdJSON)
	signed := make([]byte, len(authData)+len(cdHash))
	copy(signed, authData)
	copy(signed[len(authData):], cdHash[:])
	digest := sha256.Sum256(signed)
	return cose.SignP256DERDeterministic(priv, digest[:], highS)
}

func randomMalformTPMBlob(rng *rand.Rand, isCertInfo bool) []byte {
	templates := [][]byte{
		{},
		{0xff, 0x54, 0x43, 0x47},
		{0xff, 0x54, 0x43, 0x47, 0x80, 0x17, 0xff, 0xff, 0x01},
		{0xff, 0x54, 0x43, 0x47, 0x80, 0x17, 0x00, 0x02, 0xaa, 0xbb, 0xff, 0xff, 0x01},
		{0x00, 0x23, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00},
		{0x00, 0x01, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x0b, 0x00, 0x03, 0x00, 0x10, 0xff, 0xff},
	}
	if !isCertInfo {
		base := append([]byte(nil), templates[4+rng.Intn(2)]...)
		if rng.Intn(2) == 0 && len(base) > 3 {
			base = base[:rng.Intn(len(base))]
		}
		return base
	}
	base := append([]byte(nil), templates[rng.Intn(4)]...)
	if rng.Intn(3) == 0 {
		// Append random high-bit length bytes to stress binary readers.
		base = append(base, 0x80, 0x00, 0xff, 0xff, byte(rng.Intn(256)))
	}
	return base
}

func generateWebAuthnCandidate(rng *rand.Rand, seed int64, iter int, keys *cose.TestKeys) (Candidate, error) {
	spec := &webauthnMutSpec{
		flags:  webauthn.FlagUP | webauthn.FlagUV | webauthn.FlagAT,
		origin: webauthn.DefaultOrigin,
	}

	// Select attestation format across none, packed, packed-x5c, fido-u2f, tpm.
	switch rng.Intn(10) {
	case 0, 1:
		spec.fmtName = "fido-u2f"
		spec.x5cMode = "valid"
	case 2, 3:
		spec.fmtName = "packed-x5c"
		spec.x5cMode = "valid"
	case 4, 5:
		spec.fmtName = "tpm"
		spec.x5cMode = "valid"
		spec.tpmCertInfo = randomMalformTPMBlob(rng, true)
		spec.tpmPubArea = randomMalformTPMBlob(rng, false)
	case 6:
		spec.fmtName = "packed"
	default:
		spec.fmtName = "none"
		spec.useEdDSA = rng.Intn(3) == 0
	}

	numMuts := 1 + rng.Intn(3)
	var muts []string
	muts = append(muts, "fmt="+spec.fmtName)
	if spec.useEdDSA {
		muts = append(muts, "alg=Ed25519")
	}

	for m := 0; m < numMuts; m++ {
		op := rng.Intn(20)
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
				spec.flags = webauthn.FlagUV | webauthn.FlagAT
				muts = append(muts, "authdata-up0")
			case 1:
				spec.flags = webauthn.FlagUP | webauthn.FlagAT
				spec.requireUV = true
				muts = append(muts, "authdata-uv0-req")
			case 2:
				spec.authTrailing = []byte{0xde, 0xad}
				muts = append(muts, "authdata-trailing-2b")
			}
		case 14:
			if spec.fmtName == "packed" || spec.fmtName == "packed-x5c" {
				if rng.Intn(2) == 0 {
					spec.packedAlgMismatch = true
					muts = append(muts, "packed-alg-mismatch")
				} else {
					spec.packedHighS = true
					muts = append(muts, "packed-high-s")
				}
			} else if spec.fmtName == "none" {
				spec.attStmtNonEmpty = true
				muts = append(muts, "none-nonempty-attstmt")
			} else {
				spec.nonZeroAAGUID = true
				muts = append(muts, "nonzero-aaguid")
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
		case 18:
			modes := []string{"corrupt", "empty", "missing", "bad-cert"}
			xm := modes[rng.Intn(len(modes))]
			spec.x5cMode = xm
			muts = append(muts, "x5c="+xm)
		case 19:
			spec.nonZeroAAGUID = true
			muts = append(muts, "nonzero-aaguid")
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
	if s.fmtName != "none" {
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
