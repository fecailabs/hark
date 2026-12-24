package kcrypto

import (
	"encoding/binary"
	"math/bits"
)

var md4K2 = [16]int{0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15}
var md4K3 = [16]int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}
var md4S1 = [4]int{3, 7, 11, 19}
var md4S2 = [4]int{3, 5, 9, 13}
var md4S3 = [4]int{3, 9, 11, 15}

func md4(msg []byte) []byte {
	a, b, c, d := uint32(0x67452301), uint32(0xefcdab89), uint32(0x98badcfe), uint32(0x10325476)
	ml := uint64(len(msg)) * 8
	msg = append(msg, 0x80)
	for len(msg)%64 != 56 {
		msg = append(msg, 0)
	}
	var tail [8]byte
	binary.LittleEndian.PutUint64(tail[:], ml)
	msg = append(msg, tail[:]...)

	f := func(x, y, z uint32) uint32 { return (x & y) | (^x & z) }
	g := func(x, y, z uint32) uint32 { return (x & y) | (x & z) | (y & z) }
	h := func(x, y, z uint32) uint32 { return x ^ y ^ z }

	for off := 0; off < len(msg); off += 64 {
		var x [16]uint32
		for i := 0; i < 16; i++ {
			x[i] = binary.LittleEndian.Uint32(msg[off+i*4:])
		}
		aa, bb, cc, dd := a, b, c, d
		for i := 0; i < 16; i++ {
			a = bits.RotateLeft32(a+f(b, c, d)+x[i], md4S1[i&3])
			a, b, c, d = d, a, b, c
		}
		for i := 0; i < 16; i++ {
			a = bits.RotateLeft32(a+g(b, c, d)+x[md4K2[i]]+0x5a827999, md4S2[i&3])
			a, b, c, d = d, a, b, c
		}
		for i := 0; i < 16; i++ {
			a = bits.RotateLeft32(a+h(b, c, d)+x[md4K3[i]]+0x6ed9eba1, md4S3[i&3])
			a, b, c, d = d, a, b, c
		}
		a, b, c, d = a+aa, b+bb, c+cc, d+dd
	}
	out := make([]byte, 16)
	binary.LittleEndian.PutUint32(out[0:], a)
	binary.LittleEndian.PutUint32(out[4:], b)
	binary.LittleEndian.PutUint32(out[8:], c)
	binary.LittleEndian.PutUint32(out[12:], d)
	return out
}
