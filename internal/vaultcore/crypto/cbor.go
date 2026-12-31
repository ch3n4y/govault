package crypto

import (
	"encoding/binary"
	"errors"
	"math"
)

// A minimal CBOR (RFC 8949) subset for COSE objects: integers, byte and
// text strings, arrays, maps, and the simple values false, true, and null.
// Indefinite lengths, tags, and floating point are rejected, so malformed
// or unexpected input fails closed instead of being half-parsed.

var errInvalidCBOR = errors.New("crypto: invalid CBOR")

type cborKind int

const (
	cborInt cborKind = iota
	cborBytes
	cborText
	cborArray
	cborMap
	cborBool
	cborNull
)

type cborPair struct {
	key cborValue
	val cborValue
}

type cborValue struct {
	kind  cborKind
	i     int64
	b     []byte
	s     string
	arr   []cborValue
	pairs []cborPair
}

func cborIntValue(i int64) cborValue    { return cborValue{kind: cborInt, i: i} }
func cborBytesValue(b []byte) cborValue { return cborValue{kind: cborBytes, b: b} }
func cborTextValue(s string) cborValue  { return cborValue{kind: cborText, s: s} }

// lookup returns the value for an integer map label.
func (v cborValue) lookup(label int64) (cborValue, bool) {
	if v.kind != cborMap {
		return cborValue{}, false
	}
	for _, p := range v.pairs {
		if p.key.kind == cborInt && p.key.i == label {
			return p.val, true
		}
	}
	return cborValue{}, false
}

// lookupText returns the value for a text map key.
func (v cborValue) lookupText(key string) (cborValue, bool) {
	if v.kind != cborMap {
		return cborValue{}, false
	}
	for _, p := range v.pairs {
		if p.key.kind == cborText && p.key.s == key {
			return p.val, true
		}
	}
	return cborValue{}, false
}

const cborMaxDepth = 16

// decodeCBOR parses exactly one CBOR item; trailing bytes are an error.
func decodeCBOR(data []byte) (cborValue, error) {
	d := &cborDecoder{data: data}
	v, err := d.decode(0)
	if err != nil {
		return cborValue{}, err
	}
	if d.off != len(data) {
		return cborValue{}, errInvalidCBOR
	}
	return v, nil
}

type cborDecoder struct {
	data []byte
	off  int
}

func (d *cborDecoder) decode(depth int) (cborValue, error) {
	if depth > cborMaxDepth || d.off >= len(d.data) {
		return cborValue{}, errInvalidCBOR
	}
	ib := d.data[d.off]
	d.off++
	major, ai := ib>>5, ib&0x1f
	switch major {
	case 0, 1:
		n, err := d.arg(ai)
		if err != nil {
			return cborValue{}, err
		}
		if major == 0 {
			if n > math.MaxInt64 {
				return cborValue{}, errInvalidCBOR
			}
			return cborIntValue(int64(n)), nil
		}
		if n > math.MaxInt64 {
			return cborValue{}, errInvalidCBOR
		}
		return cborIntValue(-1 - int64(n)), nil
	case 2, 3:
		n, err := d.arg(ai)
		if err != nil || n > uint64(len(d.data)-d.off) {
			return cborValue{}, errInvalidCBOR
		}
		raw := d.data[d.off : d.off+int(n)]
		d.off += int(n)
		if major == 2 {
			return cborBytesValue(append([]byte(nil), raw...)), nil
		}
		return cborTextValue(string(raw)), nil
	case 4:
		n, err := d.arg(ai)
		if err != nil || n > uint64(len(d.data)) {
			return cborValue{}, errInvalidCBOR
		}
		arr := make([]cborValue, 0, n)
		for i := uint64(0); i < n; i++ {
			elem, err := d.decode(depth + 1)
			if err != nil {
				return cborValue{}, err
			}
			arr = append(arr, elem)
		}
		return cborValue{kind: cborArray, arr: arr}, nil
	case 5:
		n, err := d.arg(ai)
		if err != nil || n > uint64(len(d.data)) {
			return cborValue{}, errInvalidCBOR
		}
		pairs := make([]cborPair, 0, n)
		for i := uint64(0); i < n; i++ {
			k, err := d.decode(depth + 1)
			if err != nil {
				return cborValue{}, err
			}
			v, err := d.decode(depth + 1)
			if err != nil {
				return cborValue{}, err
			}
			pairs = append(pairs, cborPair{key: k, val: v})
		}
		return cborValue{kind: cborMap, pairs: pairs}, nil
	case 7:
		switch ai {
		case 20:
			return cborValue{kind: cborBool}, nil
		case 21:
			return cborValue{kind: cborBool, i: 1}, nil
		case 22:
			return cborValue{kind: cborNull}, nil
		}
		return cborValue{}, errInvalidCBOR
	default: // major 6: tags are not used by the COSE objects we accept
		return cborValue{}, errInvalidCBOR
	}
}

// arg reads the argument of an initial byte with additional information ai.
// Indefinite lengths (31) and reserved values are rejected.
func (d *cborDecoder) arg(ai byte) (uint64, error) {
	switch {
	case ai < 24:
		return uint64(ai), nil
	case ai == 24:
		if len(d.data)-d.off < 1 {
			return 0, errInvalidCBOR
		}
		n := uint64(d.data[d.off])
		d.off++
		return n, nil
	case ai == 25:
		if len(d.data)-d.off < 2 {
			return 0, errInvalidCBOR
		}
		n := uint64(binary.BigEndian.Uint16(d.data[d.off:]))
		d.off += 2
		return n, nil
	case ai == 26:
		if len(d.data)-d.off < 4 {
			return 0, errInvalidCBOR
		}
		n := uint64(binary.BigEndian.Uint32(d.data[d.off:]))
		d.off += 4
		return n, nil
	case ai == 27:
		if len(d.data)-d.off < 8 {
			return 0, errInvalidCBOR
		}
		n := binary.BigEndian.Uint64(d.data[d.off:])
		d.off += 8
		return n, nil
	default:
		return 0, errInvalidCBOR
	}
}

// encodeCBOR serializes v in deterministic form: shortest-form arguments,
// map pairs in the order given.
func encodeCBOR(v cborValue) []byte {
	var out []byte
	out = appendCBOR(out, v)
	return out
}

func appendCBORHead(out []byte, major byte, n uint64) []byte {
	switch {
	case n < 24:
		return append(out, major<<5|byte(n))
	case n <= math.MaxUint8:
		return append(out, major<<5|24, byte(n))
	case n <= math.MaxUint16:
		return binary.BigEndian.AppendUint16(append(out, major<<5|25), uint16(n))
	case n <= math.MaxUint32:
		return binary.BigEndian.AppendUint32(append(out, major<<5|26), uint32(n))
	default:
		return binary.BigEndian.AppendUint64(append(out, major<<5|27), n)
	}
}

func appendCBOR(out []byte, v cborValue) []byte {
	switch v.kind {
	case cborInt:
		if v.i >= 0 {
			return appendCBORHead(out, 0, uint64(v.i))
		}
		return appendCBORHead(out, 1, uint64(-1-v.i))
	case cborBytes:
		out = appendCBORHead(out, 2, uint64(len(v.b)))
		return append(out, v.b...)
	case cborText:
		out = appendCBORHead(out, 3, uint64(len(v.s)))
		return append(out, v.s...)
	case cborArray:
		out = appendCBORHead(out, 4, uint64(len(v.arr)))
		for _, e := range v.arr {
			out = appendCBOR(out, e)
		}
		return out
	case cborMap:
		out = appendCBORHead(out, 5, uint64(len(v.pairs)))
		for _, p := range v.pairs {
			out = appendCBOR(out, p.key)
			out = appendCBOR(out, p.val)
		}
		return out
	case cborBool:
		if v.i != 0 {
			return append(out, 0xf5)
		}
		return append(out, 0xf4)
	default: // cborNull
		return append(out, 0xf6)
	}
}
