package kcrypto

import (
	"time"

	"github.com/fecailabs/hark/internal/der"
)

const (
	rc4EType   = 23
	usageEncTS = 1
)

func EncTimestamp(ntlm []byte, now time.Time) ([]byte, error) {
	cipher, err := RC4Encrypt(ntlm, usageEncTS, tsEncBody(now))
	if err != nil {
		return nil, err
	}
	return encryptedData(cipher), nil
}

func tsEncBody(now time.Time) []byte {
	return der.Sequence(
		der.Explicit(0, der.GeneralizedTime(now)),
		der.Explicit(1, der.Int(int64(now.Nanosecond()/1000))),
	)
}

func encryptedData(cipher []byte) []byte {
	return der.Sequence(
		der.Explicit(0, der.Int(rc4EType)),
		der.Explicit(2, der.OctetString(cipher)),
	)
}

func encTimestampWith(ntlm []byte, now time.Time, confounder []byte) ([]byte, error) {
	cipher, err := rc4EncryptWith(ntlm, usageEncTS, confounder, tsEncBody(now))
	if err != nil {
		return nil, err
	}
	return encryptedData(cipher), nil
}
