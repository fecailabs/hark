package krb

import (
	"bytes"
	"testing"

	"github.com/fecailabs/hark/internal/der"
)

func synthError(code int) []byte {
	return der.Application(appError, der.Sequence(
		der.Explicit(0, der.Int(Pvno)),
		der.Explicit(1, der.Int(MsgError)),
		der.Explicit(5, der.Int(0)),
		der.Explicit(6, der.Int(int64(code))),
		der.Explicit(9, der.GeneralString("CORP.LOCAL")),
	))
}

func synthASRep(etype int, cipher []byte) []byte {
	encData := der.Sequence(
		der.Explicit(0, der.Int(int64(etype))),
		der.Explicit(2, der.OctetString(cipher)),
	)
	return der.Application(appASRep, der.Sequence(
		der.Explicit(0, der.Int(Pvno)),
		der.Explicit(1, der.Int(MsgASRep)),
		der.Explicit(6, encData),
	))
}

func TestParseErrorReply(t *testing.T) {
	r, err := ParseReply(synthError(ErrPreAuthRequired))
	if err != nil {
		t.Fatal(err)
	}
	if !r.IsError || r.ErrorCode != ErrPreAuthRequired {
		t.Fatalf("got %+v", r)
	}
	if ErrorName(r.ErrorCode) != "KDC_ERR_PREAUTH_REQUIRED" {
		t.Fatalf("name = %s", ErrorName(r.ErrorCode))
	}
}

func TestParseUnknownPrincipal(t *testing.T) {
	r, err := ParseReply(synthError(ErrPrincipalUnknown))
	if err != nil {
		t.Fatal(err)
	}
	if r.ErrorCode != ErrPrincipalUnknown {
		t.Fatalf("code = %d", r.ErrorCode)
	}
}

func TestParseASRep(t *testing.T) {
	cipher := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}
	r, err := ParseReply(synthASRep(ETypeRC4HMAC, cipher))
	if err != nil {
		t.Fatal(err)
	}
	if !r.IsASRep {
		t.Fatalf("not as-rep: %+v", r)
	}
	if r.EType != ETypeRC4HMAC {
		t.Fatalf("etype = %d", r.EType)
	}
	if !bytes.Equal(r.Cipher, cipher) {
		t.Fatalf("cipher = %x", r.Cipher)
	}
}

func TestParseUnknownReply(t *testing.T) {
	if _, err := ParseReply([]byte{0x30, 0x03, 0x02, 0x01, 0x05}); err != ErrUnknownReply {
		t.Fatalf("want ErrUnknownReply, got %v", err)
	}
}
