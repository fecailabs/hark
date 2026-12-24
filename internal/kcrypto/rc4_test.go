package kcrypto

import (
	"bytes"
	"crypto/rc4"
	"testing"
)

func TestRC4EncryptRoundTrip(t *testing.T) {
	key := NTLMHash("Password1")
	plaintext := []byte("the quick brown fox")
	enc, err := RC4Encrypt(key, usageEncTS, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if len(enc) != 16+8+len(plaintext) {
		t.Fatalf("length = %d", len(enc))
	}
	checksum := enc[:16]
	body := enc[16:]
	k1 := hmacMD5(key, usageLE(usageEncTS))
	k3 := hmacMD5(k1, checksum)
	cipher, err := rc4.NewCipher(k3)
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, len(body))
	cipher.XORKeyStream(data, body)
	if !bytes.Equal(data[8:], plaintext) {
		t.Fatalf("recovered = %q", data[8:])
	}
	if !bytes.Equal(hmacMD5(k1, data), checksum) {
		t.Fatal("checksum mismatch")
	}
}

func TestUsageMapping(t *testing.T) {
	cases := map[uint32][]byte{
		1:  {0x01, 0x00, 0x00, 0x00},
		3:  {0x08, 0x00, 0x00, 0x00},
		9:  {0x08, 0x00, 0x00, 0x00},
		23: {0x0d, 0x00, 0x00, 0x00},
	}
	for usage, want := range cases {
		if got := usageLE(usage); !bytes.Equal(got, want) {
			t.Fatalf("usageLE(%d) = %x, want %x", usage, got, want)
		}
	}
}
