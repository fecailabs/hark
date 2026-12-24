package kcrypto

import (
	"testing"
	"time"

	"github.com/fecailabs/hark/internal/der"
)

func TestEncTimestampStructure(t *testing.T) {
	ntlm := NTLMHash("Password1")
	value, err := EncTimestamp(ntlm, time.Date(2026, 12, 24, 9, 30, 15, 500000000, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	seq, _, err := der.Parse(value)
	if err != nil {
		t.Fatal(err)
	}
	etypeField, err := seq.Child(der.ContextTag(0))
	if err != nil {
		t.Fatal(err)
	}
	etype, _ := etypeField.Inner()
	if der.ReadInt(etype.Content) != rc4EType {
		t.Fatalf("etype = %d", der.ReadInt(etype.Content))
	}
	cipherField, err := seq.Child(der.ContextTag(2))
	if err != nil {
		t.Fatal(err)
	}
	cipher, _ := cipherField.Inner()
	if len(cipher.Content) < 24 {
		t.Fatalf("cipher too short: %d", len(cipher.Content))
	}
}
