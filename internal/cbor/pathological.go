package cbor

import (
	"encoding/binary"
	"math"
)

// UintWithWidth encodes an unsigned integer using an explicit (typically
// overlong/non-canonical) argument width.
func UintWithWidth(v uint64, width IntWidth) Raw {
	return HeadWithWidth(MajorUint, v, width)
}

// IntWithWidth encodes a signed integer using an explicit (typically
// overlong/non-canonical) argument width.
func IntWithWidth(v int64, width IntWidth) Raw {
	if v >= 0 {
		return HeadWithWidth(MajorUint, uint64(v), width)
	}
	return HeadWithWidth(MajorNegInt, uint64(-1-v), width)
}

// BytesWithWidth encodes a byte string whose length header uses an explicit
// (possibly non-canonical) argument width.
func BytesWithWidth(b []byte, width IntWidth) Raw {
	head := HeadWithWidth(MajorBytes, uint64(len(b)), width)
	out := make(Raw, len(head)+len(b))
	copy(out, head)
	copy(out[len(head):], b)
	return out
}

// TextWithWidth encodes a UTF-8 text string whose length header uses an
// explicit (possibly non-canonical) argument width.
func TextWithWidth(s string, width IntWidth) Raw {
	head := HeadWithWidth(MajorText, uint64(len(s)), width)
	out := make(Raw, len(head)+len(s))
	copy(out, head)
	copy(out[len(head):], s)
	return out
}

// TagWithWidth wraps content in a CBOR tag whose tag number uses an explicit
// (possibly non-canonical) argument width.
func TagWithWidth(tagNum uint64, width IntWidth, content Raw) Raw {
	head := HeadWithWidth(MajorTag, tagNum, width)
	out := make(Raw, len(head)+len(content))
	copy(out, head)
	copy(out[len(head):], content)
	return out
}

// IndefBytes encodes an indefinite-length byte string (0x5f ... 0xff) composed
// of definite-length byte string chunks (RFC 8949 §3.2.3).
func IndefBytes(chunks ...[]byte) Raw {
	out := Raw{0x5f}
	for _, ch := range chunks {
		out = append(out, Bytes(ch)...)
	}
	out = append(out, 0xff)
	return out
}

// IndefText encodes an indefinite-length text string (0x7f ... 0xff) composed
// of definite-length text string chunks.
func IndefText(chunks ...string) Raw {
	out := Raw{0x7f}
	for _, ch := range chunks {
		out = append(out, Text(ch)...)
	}
	out = append(out, 0xff)
	return out
}

// IndefArray encodes an indefinite-length array (0x9f ... 0xff).
func IndefArray(items ...Raw) Raw {
	out := Raw{0x9f}
	for _, it := range items {
		out = append(out, it...)
	}
	out = append(out, 0xff)
	return out
}

// IndefMap encodes an indefinite-length map (0xbf ... 0xff), preserving entry
// order and any duplicate keys.
func IndefMap(entries ...MapEntry) Raw {
	out := Raw{0xbf}
	for _, e := range entries {
		out = append(out, e.Key...)
		out = append(out, e.Val...)
	}
	out = append(out, 0xff)
	return out
}

// WithTrailingBytes appends trailing garbage bytes immediately after an
// otherwise valid CBOR item.
func WithTrailingBytes(item Raw, trailing []byte) Raw {
	out := make(Raw, len(item)+len(trailing))
	copy(out, item)
	copy(out[len(item):], trailing)
	return out
}

// NestedArrays wraps leaf inside depth levels of single-element CBOR arrays.
// Depth is clamped to [0, 512] to stay bounded and safe.
func NestedArrays(depth int, leaf Raw) Raw {
	if depth < 0 {
		depth = 0
	}
	if depth > 512 {
		depth = 512
	}
	out := make(Raw, 0, depth+len(leaf))
	for i := 0; i < depth; i++ {
		out = append(out, 0x81) // 1-element array
	}
	out = append(out, leaf...)
	return out
}

// NestedTags wraps leaf inside depth consecutive CBOR tags with tag number tagNum.
// Depth is clamped to [0, 512] to stay bounded and safe.
func NestedTags(depth int, tagNum uint64, leaf Raw) Raw {
	if depth < 0 {
		depth = 0
	}
	if depth > 512 {
		depth = 512
	}
	tagHead := Head(MajorTag, tagNum)
	out := make(Raw, 0, depth*len(tagHead)+len(leaf))
	for i := 0; i < depth; i++ {
		out = append(out, tagHead...)
	}
	out = append(out, leaf...)
	return out
}

// NestedMaps wraps leaf inside depth levels of single-entry maps with the given key.
// Depth is clamped to [0, 512] to stay bounded and safe.
func NestedMaps(depth int, key Raw, leaf Raw) Raw {
	if depth < 0 {
		depth = 0
	}
	if depth > 512 {
		depth = 512
	}
	out := make(Raw, 0, depth*(1+len(key))+len(leaf))
	for i := 0; i < depth; i++ {
		out = append(out, 0xa1) // 1-entry map
		out = append(out, key...)
	}
	out = append(out, leaf...)
	return out
}

// Float16Raw emits a raw IEEE 754 binary16 float (0xf9 + 2 bytes big-endian).
func Float16Raw(bits uint16) Raw {
	buf := make(Raw, 3)
	buf[0] = 0xf9
	binary.BigEndian.PutUint16(buf[1:], bits)
	return buf
}

// Float32Raw emits a raw IEEE 754 binary32 float (0xfa + 4 bytes big-endian).
func Float32Raw(bits uint32) Raw {
	buf := make(Raw, 5)
	buf[0] = 0xfa
	binary.BigEndian.PutUint32(buf[1:], bits)
	return buf
}

// Float64Raw emits a raw IEEE 754 binary64 float (0xfb + 8 bytes big-endian).
func Float64Raw(bits uint64) Raw {
	buf := make(Raw, 9)
	buf[0] = 0xfb
	binary.BigEndian.PutUint64(buf[1:], bits)
	return buf
}

// Float32 emits an IEEE 754 binary32 float without shrinking to float16.
func Float32(v float32) Raw {
	return Float32Raw(math.Float32bits(v))
}

// Float64 emits an IEEE 754 binary64 float without shrinking to float16/32.
func Float64(v float64) Raw {
	return Float64Raw(math.Float64bits(v))
}

// Float16NegZero encodes -0.0 as float16 (f9 80 00).
func Float16NegZero() Raw {
	return Float16Raw(0x8000)
}

// Float16CanonicalNaN encodes canonical quiet NaN as float16 (f9 7e 00).
func Float16CanonicalNaN() Raw {
	return Float16Raw(0x7e00)
}

// Float16SignalingNaN encodes a non-canonical signaling NaN as float16 (f9 7d 00).
func Float16SignalingNaN() Raw {
	return Float16Raw(0x7d00)
}

// Float16NegNaN encodes a negative quiet NaN as float16 (f9 fe 00).
func Float16NegNaN() Raw {
	return Float16Raw(0xfe00)
}

// Float32NegZero encodes -0.0 as non-canonical float32 (fa 80 00 00 00).
func Float32NegZero() Raw {
	return Float32Raw(0x80000000)
}

// Float64NegZero encodes -0.0 as non-canonical float64 (fb 80 00 00 00 00 00 00 00).
func Float64NegZero() Raw {
	return Float64Raw(0x8000000000000000)
}

// Float64PayloadNaN encodes a non-canonical float64 quiet NaN carrying a
// non-zero payload bit (fb 7f f8 00 00 00 00 00 01).
func Float64PayloadNaN() Raw {
	return Float64Raw(0x7ff8000000000001)
}
