package kcrypto

import (
	"errors"
	"time"

	"github.com/fecailabs/hark/internal/der"
)

const (
	etypeRC4HMAC = 23
	etypeAES128  = 17
	etypeAES256  = 18
	usageEncTS   = 1
)

var ErrUnsupportedEType = errors.New("kcrypto: unsupported encryption type")

func DeriveKey(etype int, password, salt string) ([]byte, error) {
	switch etype {
	case etypeRC4HMAC:
		return NTLMHash(password), nil
	case etypeAES128:
		return aesStringToKey(password, salt, 16), nil
	case etypeAES256:
		return aesStringToKey(password, salt, 32), nil
	}
	return nil, ErrUnsupportedEType
}

func PreAuthTimestamp(etype int, key []byte, now time.Time) ([]byte, error) {
	cipher, err := encryptTimestamp(etype, key, tsEncBody(now))
	if err != nil {
		return nil, err
	}
	return encryptedData(etype, cipher), nil
}

func encryptTimestamp(etype int, key, body []byte) ([]byte, error) {
	switch etype {
	case etypeRC4HMAC:
		return RC4Encrypt(key, usageEncTS, body)
	case etypeAES128:
		return AESEncrypt(key, usageEncTS, body, 16)
	case etypeAES256:
		return AESEncrypt(key, usageEncTS, body, 32)
	}
	return nil, ErrUnsupportedEType
}

func tsEncBody(now time.Time) []byte {
	return der.Sequence(
		der.Explicit(0, der.GeneralizedTime(now)),
		der.Explicit(1, der.Int(int64(now.Nanosecond()/1000))),
	)
}

func encryptedData(etype int, cipher []byte) []byte {
	return der.Sequence(
		der.Explicit(0, der.Int(int64(etype))),
		der.Explicit(2, der.OctetString(cipher)),
	)
}

func EncTimestamp(ntlm []byte, now time.Time) ([]byte, error) {
	return PreAuthTimestamp(etypeRC4HMAC, ntlm, now)
}

func encTimestampWith(ntlm []byte, now time.Time, confounder []byte) ([]byte, error) {
	cipher, err := rc4EncryptWith(ntlm, usageEncTS, confounder, tsEncBody(now))
	if err != nil {
		return nil, err
	}
	return encryptedData(etypeRC4HMAC, cipher), nil
}
