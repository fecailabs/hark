package kcrypto

import (
	"time"

	"github.com/fecailabs/hark/internal/der"
)

const (
	rc4EType        = 23
	usageEncTS      = 1
)

func EncTimestamp(ntlm []byte, now time.Time) ([]byte, error) {
	tsEnc := der.Sequence(
		der.Explicit(0, der.GeneralizedTime(now)),
		der.Explicit(1, der.Int(int64(now.Nanosecond()/1000))),
	)
	cipher, err := RC4Encrypt(ntlm, usageEncTS, tsEnc)
	if err != nil {
		return nil, err
	}
	return der.Sequence(
		der.Explicit(0, der.Int(rc4EType)),
		der.Explicit(2, der.OctetString(cipher)),
	), nil
}
