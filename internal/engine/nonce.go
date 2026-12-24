package engine

import (
	"crypto/rand"
	"encoding/binary"
)

func Nonce() int32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 1
	}
	return int32(binary.BigEndian.Uint32(b[:]) & 0x7fffffff)
}
