package kcrypto

import (
	"encoding/hex"
	"testing"
)

func TestMD4Vectors(t *testing.T) {
	cases := map[string]string{
		"":                                "31d6cfe0d16ae931b73c59d7e0c089c0",
		"a":                               "bde52cb31de33e46245e05fbdbd6fb24",
		"abc":                             "a448017aaf21d8525fc10ae87aa6729d",
		"message digest":                  "d9130a8164549fe818874806e1c7014b",
		"abcdefghijklmnopqrstuvwxyz":      "d79e1c308aa5bbcdeea8ed63df412da9",
		"12345678901234567890123456789012345678901234567890123456789012345678901234567890": "e33b4ddc9c38f2199c3e7b164fcc0536",
	}
	for in, want := range cases {
		got := hex.EncodeToString(md4([]byte(in)))
		if got != want {
			t.Fatalf("md4(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestNTLMHash(t *testing.T) {
	cases := map[string]string{
		"password": "8846f7eaee8fb117ad06bdd830b7586c",
		"":         "31d6cfe0d16ae931b73c59d7e0c089c0",
		"Password1": "64f12cddaa88057e06a81b54e73b949b",
	}
	for pw, want := range cases {
		got := hex.EncodeToString(NTLMHash(pw))
		if got != want {
			t.Fatalf("NTLMHash(%q) = %s, want %s", pw, got, want)
		}
	}
}
