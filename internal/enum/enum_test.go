package enum

import (
	"strings"
	"testing"

	"github.com/fecailabs/hark/internal/krb"
)

func TestClassifyPreAuthRequired(t *testing.T) {
	o := classify("jdoe", "CORP.LOCAL", krb.Reply{IsError: true, ErrorCode: krb.ErrPreAuthRequired})
	if !o.Exists || o.Roastable || o.Locked {
		t.Fatalf("got %+v", o)
	}
}

func TestClassifyUnknown(t *testing.T) {
	o := classify("nope", "CORP.LOCAL", krb.Reply{IsError: true, ErrorCode: krb.ErrPrincipalUnknown})
	if o.Exists {
		t.Fatalf("unknown principal should not exist: %+v", o)
	}
}

func TestClassifyLocked(t *testing.T) {
	o := classify("bob", "CORP.LOCAL", krb.Reply{IsError: true, ErrorCode: krb.ErrClientRevoked})
	if !o.Exists || !o.Locked {
		t.Fatalf("got %+v", o)
	}
}

func TestClassifyRoastable(t *testing.T) {
	cipher := make([]byte, 40)
	for i := range cipher {
		cipher[i] = byte(i)
	}
	o := classify("svc", "CORP.LOCAL", krb.Reply{IsASRep: true, EType: krb.ETypeRC4HMAC, Cipher: cipher})
	if !o.Exists || !o.Roastable {
		t.Fatalf("got %+v", o)
	}
	if !strings.HasPrefix(o.Hash, "$krb5asrep$23$svc@CORP.LOCAL:") {
		t.Fatalf("hash = %q", o.Hash)
	}
}

func TestAsrepHashAESUnsupported(t *testing.T) {
	if asrepHash("svc", "CORP.LOCAL", krb.ETypeAES256, make([]byte, 40)) != "" {
		t.Fatal("aes should not produce an 18200 hash")
	}
}
