package kcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
)

const (
	aesMacSize    = 12
	aesIterations = 4096
)

func aesBasicEncrypt(key, plaintext []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	n := len(plaintext)
	padded := n
	if r := n % aes.BlockSize; r != 0 {
		padded = n - r + aes.BlockSize
	}
	buf := make([]byte, padded)
	copy(buf, plaintext)
	ct := make([]byte, padded)
	cipher.NewCBCEncrypter(block, make([]byte, aes.BlockSize)).CryptBlocks(ct, buf)
	if n <= aes.BlockSize {
		return ct
	}
	lastLen := n % aes.BlockSize
	if lastLen == 0 {
		lastLen = aes.BlockSize
	}
	out := make([]byte, 0, n)
	out = append(out, ct[:len(ct)-2*aes.BlockSize]...)
	out = append(out, ct[len(ct)-aes.BlockSize:]...)
	out = append(out, ct[len(ct)-2*aes.BlockSize : len(ct)-aes.BlockSize][:lastLen]...)
	return out
}

func aesDerive(key, constant []byte, keySize int) []byte {
	block := nfold(constant, aes.BlockSize)
	out := make([]byte, 0, keySize)
	for len(out) < keySize {
		block = aesBasicEncrypt(key, block)
		out = append(out, block...)
	}
	return out[:keySize]
}

func aesStringToKey(password, salt string, keySize int) []byte {
	tkey := pbkdf2SHA1([]byte(password), []byte(salt), aesIterations, keySize)
	return aesDerive(tkey, []byte("kerberos"), keySize)
}

func aesUsageConstant(usage uint32, last byte) []byte {
	c := make([]byte, 5)
	binary.BigEndian.PutUint32(c, usage)
	c[4] = last
	return c
}

func aesEncryptWith(base []byte, usage uint32, plaintext, confounder []byte, keySize int) []byte {
	ke := aesDerive(base, aesUsageConstant(usage, 0xaa), keySize)
	ki := aesDerive(base, aesUsageConstant(usage, 0x55), keySize)
	data := make([]byte, 0, len(confounder)+len(plaintext))
	data = append(data, confounder...)
	data = append(data, plaintext...)
	ct := aesBasicEncrypt(ke, data)
	mac := hmacSHA1(ki, data)[:aesMacSize]
	return append(ct, mac...)
}

func AESEncrypt(base []byte, usage uint32, plaintext []byte, keySize int) ([]byte, error) {
	confounder := make([]byte, aes.BlockSize)
	if _, err := rand.Read(confounder); err != nil {
		return nil, err
	}
	return aesEncryptWith(base, usage, plaintext, confounder, keySize), nil
}
