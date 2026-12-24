package krb

import "github.com/fecailabs/hark/internal/der"

func principalName(nameType int, parts ...string) []byte {
	var strings []byte
	for _, p := range parts {
		strings = append(strings, der.GeneralString(p)...)
	}
	return der.Sequence(
		der.Explicit(0, der.Int(int64(nameType))),
		der.Explicit(1, der.Sequence(strings)),
	)
}
