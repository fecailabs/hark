package attack

import (
	"testing"

	"github.com/fecailabs/hark/internal/krb"
)

func TestClassifySuccess(t *testing.T) {
	o := classify("jdoe", "Password1", krb.Reply{IsASRep: true})
	if !o.Success || !o.ValidUser {
		t.Fatalf("got %+v", o)
	}
}

func TestClassifyWrongPassword(t *testing.T) {
	o := classify("jdoe", "bad", krb.Reply{IsError: true, ErrorCode: krb.ErrPreAuthFailed})
	if o.Success || !o.ValidUser {
		t.Fatalf("got %+v", o)
	}
}

func TestClassifyLocked(t *testing.T) {
	o := classify("jdoe", "bad", krb.Reply{IsError: true, ErrorCode: krb.ErrClientRevoked})
	if !o.Locked || !o.ValidUser {
		t.Fatalf("got %+v", o)
	}
}

func TestClassifyUnknownUser(t *testing.T) {
	o := classify("ghost", "x", krb.Reply{IsError: true, ErrorCode: krb.ErrPrincipalUnknown})
	if !o.Unknown || o.ValidUser {
		t.Fatalf("got %+v", o)
	}
}
