package kcrypto

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"encoding/binary"
)

func usageLE(usage uint32) []byte {
	mapped := usage
	switch usage {
	case 3, 9:
		mapped = 8
	case 23:
		mapped = 13
	}
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, mapped)
	return b
}

func hmacMD5(key, data []byte) []byte {
	h := hmac.New(md5.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func RC4Encrypt(key []byte, usage uint32, plaintext []byte) ([]byte, error) {
	confounder := make([]byte, 8)
	if _, err := rand.Read(confounder); err != nil {
		return nil, err
	}
	return rc4EncryptWith(key, usage, confounder, plaintext)
}

func rc4EncryptWith(key []byte, usage uint32, confounder, plaintext []byte) ([]byte, error) {
	k1 := hmacMD5(key, usageLE(usage))
	data := make([]byte, 0, len(confounder)+len(plaintext))
	data = append(data, confounder...)
	data = append(data, plaintext...)
	checksum := hmacMD5(k1, data)
	k3 := hmacMD5(k1, checksum)
	cipher, err := rc4.NewCipher(k3)
	if err != nil {
		return nil, err
	}
	enc := make([]byte, len(data))
	cipher.XORKeyStream(enc, data)
	return append(checksum, enc...), nil
}
