package kcrypto

import (
	"bytes"
	"crypto/rc4"
	"encoding/hex"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRC4EncryptKnownAnswer(t *testing.T) {
	confounder := []byte{0, 1, 2, 3, 4, 5, 6, 7}
	cases := []struct {
		name      string
		password  string
		nthash    string
		usage     uint32
		plaintext string
		cipher    string
	}{
		{
			name:      "usage1 nonempty",
			password:  "Password1",
			nthash:    "64f12cddaa88057e06a81b54e73b949b",
			usage:     1,
			plaintext: "74686520717569636b2062726f776e20666f78",
			cipher:    "98edc2e6f9bd87ae564892a8bbb4277157fc5d7fa9629d1b3497fd7b5660679695a574e6cb101cd3553506",
		},
		{
			name:      "usage1 empty",
			password:  "P@ssw0rd!",
			nthash:    "217e50203a5aba59cefa863c724bf61b",
			usage:     1,
			plaintext: "",
			cipher:    "999443207b0f140916760685057d9b6c0e7da61077500d07",
		},
		{
			name:      "usage3 translated",
			password:  "Password1",
			nthash:    "64f12cddaa88057e06a81b54e73b949b",
			usage:     3,
			plaintext: "68656c6c6f206b65726265726f7320776f726c64",
			cipher:    "1e0b72660936575d049dcdd58c0fed97ea8aeb6110a50f4446ebcfd63294561aec977cd4ad205b6fa161a55a",
		},
		{
			name:      "usage23 translated",
			password:  "Summer2024",
			nthash:    "349c161a3eb493c6347292a58528f923",
			usage:     23,
			plaintext: "6162636465666768696a",
			cipher:    "c59c2523e4c807e756334be882f6d1e52baa70029c7e9854c17767e074cc0b3c8412",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			key := NTLMHash(c.password)
			if got := hex.EncodeToString(key); got != c.nthash {
				t.Fatalf("nthash = %s, want %s", got, c.nthash)
			}
			got, err := rc4EncryptWith(key, c.usage, confounder, mustHex(t, c.plaintext))
			if err != nil {
				t.Fatal(err)
			}
			if h := hex.EncodeToString(got); h != c.cipher {
				t.Fatalf("cipher = %s, want %s", h, c.cipher)
			}
		})
	}
}

func TestHMACMD5RFC2202(t *testing.T) {
	cases := []struct {
		key    []byte
		data   []byte
		digest string
	}{
		{bytes.Repeat([]byte{0x0b}, 16), []byte("Hi There"), "9294727a3638bb1c13f48ef8158bfc9d"},
		{[]byte("Jefe"), []byte("what do ya want for nothing?"), "750c783e6ab0b503eaa86e310a5db738"},
		{bytes.Repeat([]byte{0xaa}, 16), bytes.Repeat([]byte{0xdd}, 50), "56be34521d144c88dbb8c733f0e8b3f6"},
	}
	for _, c := range cases {
		if got := hex.EncodeToString(hmacMD5(c.key, c.data)); got != c.digest {
			t.Fatalf("hmacMD5 = %s, want %s", got, c.digest)
		}
	}
}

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
