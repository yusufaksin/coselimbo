// Package cbor implements a zero-dependency CBOR (RFC 8949) wire-level encoder
// capable of producing both deterministic canonical CBOR and deliberately
// pathological encodings that standard libraries refuse to emit.
package cbor

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"
)

// MajorType represents a CBOR major type (high 3 bits of the initial byte).
type MajorType byte

const (
	MajorUint   MajorType = 0 // 0..2^64-1
	MajorNegInt MajorType = 1 // -1..-2^64
	MajorBytes  MajorType = 2 // byte string
	MajorText   MajorType = 3 // UTF-8 text string
	MajorArray  MajorType = 4 // array of data items
	MajorMap    MajorType = 5 // map of key/value pairs
	MajorTag    MajorType = 6 // semantic tag
	MajorSimple MajorType = 7 // floating-point numbers and simple values
)

// IntWidth selects the argument encoding width for CBOR head bytes.
type IntWidth int

const (
	WidthShortest IntWidth = 0 // RFC 8949 §4.2.1 preferred/shortest serialization
	Width1Byte    IntWidth = 1 // additional info 24 (1-byte uint8 argument)
	Width2Bytes   IntWidth = 2 // additional info 25 (2-byte uint16 argument)
	Width4Bytes   IntWidth = 4 // additional info 26 (4-byte uint32 argument)
	Width8Bytes   IntWidth = 8 // additional info 27 (8-byte uint64 argument)
)

// Raw holds already-encoded CBOR wire bytes so arbitrary valid or pathological
// items can be composed without re-normalization.
type Raw []byte

// Clone returns an independent copy of the underlying byte slice.
func (r Raw) Clone() Raw {
	out := make(Raw, len(r))
	copy(out, r)
	return out
}

// MapEntry represents a single encoded key-value pair in a CBOR map.
type MapEntry struct {
	Key Raw
	Val Raw
}

// Head encodes a CBOR initial byte and argument using the shortest (canonical)
// RFC 8949 §4.2.1 serialization.
func Head(major MajorType, arg uint64) Raw {
	return HeadWithWidth(major, arg, WidthShortest)
}

// HeadWithWidth encodes a CBOR initial byte and argument using the requested
// argument width. When width is larger than needed, it deliberately produces a
// non-canonical encoding (RFC 8949 §4.2.1 violation).
func HeadWithWidth(major MajorType, arg uint64, width IntWidth) Raw {
	prefix := byte(major) << 5

	if width == WidthShortest {
		switch {
		case arg <= 23:
			return Raw{prefix | byte(arg)}
		case arg <= 0xff:
			width = Width1Byte
		case arg <= 0xffff:
			width = Width2Bytes
		case arg <= 0xffffffff:
			width = Width4Bytes
		default:
			width = Width8Bytes
		}
	}

	switch width {
	case Width1Byte:
		if arg > 0xff {
			panic(fmt.Sprintf("cbor: arg %d exceeds 1-byte width", arg))
		}
		return Raw{prefix | 24, byte(arg)}
	case Width2Bytes:
		if arg > 0xffff {
			panic(fmt.Sprintf("cbor: arg %d exceeds 2-byte width", arg))
		}
		buf := make(Raw, 3)
		buf[0] = prefix | 25
		binary.BigEndian.PutUint16(buf[1:], uint16(arg))
		return buf
	case Width4Bytes:
		if arg > 0xffffffff {
			panic(fmt.Sprintf("cbor: arg %d exceeds 4-byte width", arg))
		}
		buf := make(Raw, 5)
		buf[0] = prefix | 26
		binary.BigEndian.PutUint32(buf[1:], uint32(arg))
		return buf
	case Width8Bytes:
		buf := make(Raw, 9)
		buf[0] = prefix | 27
		binary.BigEndian.PutUint64(buf[1:], arg)
		return buf
	default:
		panic(fmt.Sprintf("cbor: unsupported IntWidth %d", width))
	}
}

// Uint encodes an unsigned integer in shortest canonical form.
func Uint(v uint64) Raw {
	return Head(MajorUint, v)
}

// Int encodes a signed 64-bit integer in shortest canonical form.
func Int(v int64) Raw {
	if v >= 0 {
		return Head(MajorUint, uint64(v))
	}
	return Head(MajorNegInt, uint64(-1-v))
}

// Bytes encodes a definite-length byte string (major type 2).
func Bytes(b []byte) Raw {
	head := Head(MajorBytes, uint64(len(b)))
	out := make(Raw, len(head)+len(b))
	copy(out, head)
	copy(out[len(head):], b)
	return out
}

// Text encodes a definite-length UTF-8 text string (major type 3).
func Text(s string) Raw {
	head := Head(MajorText, uint64(len(s)))
	out := make(Raw, len(head)+len(s))
	copy(out, head)
	copy(out[len(head):], s)
	return out
}

// Array encodes a definite-length array (major type 4) of pre-encoded items.
func Array(items ...Raw) Raw {
	head := Head(MajorArray, uint64(len(items)))
	total := len(head)
	for _, it := range items {
		total += len(it)
	}
	out := make(Raw, 0, total)
	out = append(out, head...)
	for _, it := range items {
		out = append(out, it...)
	}
	return out
}

// RawMap encodes a definite-length map (major type 5) preserving the exact
// order and duplicates of entries. Use this for duplicate keys, type-colliding
// keys, or intentionally unsorted (non-canonical) map keys.
func RawMap(entries ...MapEntry) Raw {
	head := Head(MajorMap, uint64(len(entries)))
	total := len(head)
	for _, e := range entries {
		total += len(e.Key) + len(e.Val)
	}
	out := make(Raw, 0, total)
	out = append(out, head...)
	for _, e := range entries {
		out = append(out, e.Key...)
		out = append(out, e.Val...)
	}
	return out
}

// CanonicalMap encodes a definite-length map with keys sorted in RFC 8949 §4.2.1
// deterministic bytewise lexicographic order of their encoded representations.
func CanonicalMap(entries ...MapEntry) Raw {
	sorted := make([]MapEntry, len(entries))
	copy(sorted, entries)
	sort.SliceStable(sorted, func(i, j int) bool {
		return bytes.Compare(sorted[i].Key, sorted[j].Key) < 0
	})
	return RawMap(sorted...)
}

// Tag wraps a pre-encoded item in a CBOR semantic tag (major type 6).
func Tag(tagNum uint64, content Raw) Raw {
	head := Head(MajorTag, tagNum)
	out := make(Raw, len(head)+len(content))
	copy(out, head)
	copy(out[len(head):], content)
	return out
}

// Bool encodes a CBOR boolean (0xf5 for true, 0xf4 for false).
func Bool(v bool) Raw {
	if v {
		return Raw{0xf5}
	}
	return Raw{0xf4}
}

// Null encodes CBOR null (0xf6).
func Null() Raw {
	return Raw{0xf6}
}

// Undefined encodes CBOR undefined (0xf7).
func Undefined() Raw {
	return Raw{0xf7}
}

// Simple encodes a CBOR simple value (major type 7).
func Simple(v byte) Raw {
	if v <= 23 {
		return Raw{byte(MajorSimple)<<5 | v}
	}
	return Raw{byte(MajorSimple)<<5 | 24, v}
}
