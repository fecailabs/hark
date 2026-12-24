package krb

import (
	"time"

	"github.com/fecailabs/hark/internal/der"
)

var kdcOptions = []byte{0x50, 0x81, 0x00, 0x10}

var defaultTill = time.Date(2037, 9, 13, 2, 48, 5, 0, time.UTC)

type ASReq struct {
	Realm    string
	Username string
	ETypes   []int
	PAData   [][]byte
	Nonce    int32
	Till     time.Time
}

func PAData(paType int, value []byte) []byte {
	return der.Sequence(
		der.Explicit(1, der.Int(int64(paType))),
		der.Explicit(2, der.OctetString(value)),
	)
}

func (r ASReq) Encode() []byte {
	till := r.Till
	if till.IsZero() {
		till = defaultTill
	}
	var etypes []byte
	for _, e := range r.ETypes {
		etypes = append(etypes, der.Int(int64(e))...)
	}
	body := der.Sequence(
		der.Explicit(0, der.BitString(0, kdcOptions)),
		der.Explicit(1, principalName(NTPrincipal, r.Username)),
		der.Explicit(2, der.GeneralString(r.Realm)),
		der.Explicit(3, principalName(NTSrvInst, "krbtgt", r.Realm)),
		der.Explicit(5, der.GeneralizedTime(till)),
		der.Explicit(7, der.Int(int64(r.Nonce))),
		der.Explicit(8, der.Sequence(etypes)),
	)
	fields := [][]byte{
		der.Explicit(1, der.Int(Pvno)),
		der.Explicit(2, der.Int(MsgASReq)),
	}
	if len(r.PAData) > 0 {
		var pa []byte
		for _, p := range r.PAData {
			pa = append(pa, p...)
		}
		fields = append(fields, der.Explicit(3, der.Sequence(pa)))
	}
	fields = append(fields, der.Explicit(4, body))
	return der.Application(appASReq, der.Sequence(fields...))
}
