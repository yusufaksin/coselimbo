package cbor

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func TestCanonicalPrimitives(t *testing.T) {
	tests := []struct {
		name string
		got  Raw
		want string
	}{
		{"uint 0", Uint(0), "00"},
		{"uint 23", Uint(23), "17"},
		{"uint 24", Uint(24), "1818"},
		{"uint 1000", Uint(1000), "1903e8"},
		{"negint -1", Int(-1), "20"},
		{"negint -7 (ES256)", Int(-7), "26"},
		{"negint -8 (EdDSA)", Int(-8), "27"},
		{"negint -25", Int(-25), "3818"},
		{"bytes empty", Bytes(nil), "40"},
		{"bytes 0102", Bytes([]byte{0x01, 0x02}), "420102"},
		{"text a", Text("a"), "6161"},
		{"bool false", Bool(false), "f4"},
		{"bool true", Bool(true), "f5"},
		{"null", Null(), "f6"},
		{"undefined", Undefined(), "f7"},
		{"tag 18 array", Tag(18, Array(Int(1))), "d28101"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			want := mustHex(t, tc.want)
			if !bytes.Equal(tc.got, want) {
				t.Fatalf("got %x, want %x", tc.got, want)
			}
		})
	}
}

func TestNonCanonicalIntWidths(t *testing.T) {
	// 1 encoded as 1-byte (18 01), 2-byte (19 00 01), 4-byte (1a 00 00 00 01)
	if got, want := IntWithWidth(1, Width1Byte), mustHex(t, "1801"); !bytes.Equal(got, want) {
		t.Fatalf("1-byte width for 1: got %x, want %x", got, want)
	}
	if got, want := IntWithWidth(1, Width2Bytes), mustHex(t, "190001"); !bytes.Equal(got, want) {
		t.Fatalf("2-byte width for 1: got %x, want %x", got, want)
	}
	if got, want := IntWithWidth(1, Width4Bytes), mustHex(t, "1a00000001"); !bytes.Equal(got, want) {
		t.Fatalf("4-byte width for 1: got %x, want %x", got, want)
	}
	// -7 encoded as 2-byte (39 00 06)
	if got, want := IntWithWidth(-7, Width2Bytes), mustHex(t, "390006"); !bytes.Equal(got, want) {
		t.Fatalf("2-byte width for -7: got %x, want %x", got, want)
	}
}

func TestCanonicalVsRawMapOrderingAndDuplicates(t *testing.T) {
	// Duplicate keys preserved by RawMap
	dup := RawMap(
		MapEntry{Key: Int(1), Val: Int(-7)},
		MapEntry{Key: Int(1), Val: Int(-8)},
	)
	if want := mustHex(t, "a201260127"); !bytes.Equal(dup, want) {
		t.Fatalf("dup map: got %x, want %x", dup, want)
	}

	// RFC 8949 §4.2.1 bytewise lexicographic sorting:
	// 1 (0x01) < 10 (0x0a) < -1 (0x20) < "a" (0x61 0x61)
	canon := CanonicalMap(
		MapEntry{Key: Text("a"), Val: Int(4)},
		MapEntry{Key: Int(-1), Val: Int(3)},
		MapEntry{Key: Int(10), Val: Int(2)},
		MapEntry{Key: Int(1), Val: Int(1)},
	)
	wantCanon := RawMap(
		MapEntry{Key: Int(1), Val: Int(1)},
		MapEntry{Key: Int(10), Val: Int(2)},
		MapEntry{Key: Int(-1), Val: Int(3)},
		MapEntry{Key: Text("a"), Val: Int(4)},
	)
	if !bytes.Equal(canon, wantCanon) {
		t.Fatalf("canonical map order mismatch: got %x, want %x", canon, wantCanon)
	}
}

func TestIndefiniteLengthAndTrailingBytes(t *testing.T) {
	ib := IndefBytes([]byte{0xaa}, []byte{0xbb})
	if want := mustHex(t, "5f41aa41bbff"); !bytes.Equal(ib, want) {
		t.Fatalf("indef bytes: got %x, want %x", ib, want)
	}

	ia := IndefArray(Int(1), Int(2))
	if want := mustHex(t, "9f0102ff"); !bytes.Equal(ia, want) {
		t.Fatalf("indef array: got %x, want %x", ia, want)
	}

	im := IndefMap(MapEntry{Key: Int(1), Val: Int(-7)})
	if want := mustHex(t, "bf0126ff"); !bytes.Equal(im, want) {
		t.Fatalf("indef map: got %x, want %x", im, want)
	}

	tr := WithTrailingBytes(Int(1), []byte{0xde, 0xad})
	if want := mustHex(t, "01dead"); !bytes.Equal(tr, want) {
		t.Fatalf("trailing bytes: got %x, want %x", tr, want)
	}
}

func TestFloatEdgeCasesAndDeepNesting(t *testing.T) {
	if got, want := Float16NegZero(), mustHex(t, "f98000"); !bytes.Equal(got, want) {
		t.Fatalf("float16 -0.0: got %x, want %x", got, want)
	}
	if got, want := Float16CanonicalNaN(), mustHex(t, "f97e00"); !bytes.Equal(got, want) {
		t.Fatalf("float16 qNaN: got %x, want %x", got, want)
	}
	if got, want := Float16SignalingNaN(), mustHex(t, "f97d00"); !bytes.Equal(got, want) {
		t.Fatalf("float16 sNaN: got %x, want %x", got, want)
	}
	if got, want := Float64PayloadNaN(), mustHex(t, "fb7ff8000000000001"); !bytes.Equal(got, want) {
		t.Fatalf("float64 payload NaN: got %x, want %x", got, want)
	}

	nested := NestedArrays(64, Int(1))
	if len(nested) != 65 || nested[0] != 0x81 || nested[63] != 0x81 || nested[64] != 0x01 {
		t.Fatalf("unexpected nested array encoding len=%d", len(nested))
	}
}
