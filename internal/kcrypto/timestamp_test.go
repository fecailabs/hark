package kcrypto

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/fecailabs/hark/internal/der"
)

func TestEncTimestampKnownAnswer(t *testing.T) {
	ntlm := NTLMHash("Password1")
	now := time.Date(2026, 12, 24, 9, 30, 15, 123456000, time.UTC)
	confounder := []byte{0, 1, 2, 3, 4, 5, 6, 7}

	body := tsEncBody(now)
	wantBody := "301aa011180f32303236313232343039333031355aa105020301e240"
	if got := hex.EncodeToString(body); got != wantBody {
		t.Fatalf("ts body = %s, want %s", got, wantBody)
	}

	padata, err := encTimestampWith(ntlm, now, confounder)
	if err != nil {
		t.Fatal(err)
	}
	wantPadata := "303da003020117a2360434f588959e16ce20d1d17ec5fd8bc1fefe620813bddda87bbc50c40823b94dc46bf94b7c85f154691b0d757a3a0c796d7e11a5e467"
	if got := hex.EncodeToString(padata); got != wantPadata {
		t.Fatalf("padata = %s, want %s", got, wantPadata)
	}
}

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
	if der.ReadInt(etype.Content) != etypeRC4HMAC {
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
