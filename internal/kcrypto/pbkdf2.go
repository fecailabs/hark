package kcrypto

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
)

func hmacSHA1(key, data []byte) []byte {
	h := hmac.New(sha1.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func pbkdf2SHA1(password, salt []byte, iter, keyLen int) []byte {
	hLen := sha1.Size
	blocks := (keyLen + hLen - 1) / hLen
	dk := make([]byte, 0, blocks*hLen)
	buf := make([]byte, len(salt)+4)
	copy(buf, salt)
	for i := 1; i <= blocks; i++ {
		binary.BigEndian.PutUint32(buf[len(salt):], uint32(i))
		u := hmacSHA1(password, buf)
		t := make([]byte, hLen)
		copy(t, u)
		for j := 1; j < iter; j++ {
			u = hmacSHA1(password, u)
			for k := range t {
				t[k] ^= u[k]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}
