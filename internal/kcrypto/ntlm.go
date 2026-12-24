package kcrypto

import (
	"encoding/binary"
	"unicode/utf16"
)

func utf16le(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[i*2:], u)
	}
	return out
}

func NTLMHash(password string) []byte {
	return md4(utf16le(password))
}
