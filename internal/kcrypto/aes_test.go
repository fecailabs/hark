package kcrypto

import (
	"encoding/hex"
	"testing"
	"time"
)

func TestNFoldRFC3961(t *testing.T) {
	cases := []struct {
		in   string
		n    int
		want string
	}{
		{"012345", 8, "be072631276b1955"},
		{"password", 7, "78a07b6caf85fa"},
		{"Rough Consensus, and Running Code", 8, "bb6ed30870b7f0e0"},
		{"password", 21, "59e4a8ca7c0385c3c37b3f6d2000247cb6e6bd5b3e"},
		{"MASSACHVSETTS INSTITVTE OF TECHNOLOGY", 24, "db3b0d8f0b061e603282b308a50841229ad798fab9540c1b"},
	}
	for _, c := range cases {
		if got := hex.EncodeToString(nfold([]byte(c.in), c.n)); got != c.want {
			t.Fatalf("nfold(%q,%d) = %s, want %s", c.in, c.n, got, c.want)
		}
	}
}

func TestPBKDF2RFC6070(t *testing.T) {
	cases := []struct {
		pass, salt string
		iter, dk   int
		want       string
	}{
		{"password", "salt", 1, 20, "0c60c80f961f0e71f3a9b524af6012062fe037a6"},
		{"password", "salt", 2, 20, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"},
		{"password", "salt", 4096, 20, "4b007901b765489abead49d926f721d065a429c1"},
		{"password", "ATHENA.MIT.EDUraeburn", 1, 16, "cdedb5281bb2f801565a1122b2563515"},
	}
	for _, c := range cases {
		got := hex.EncodeToString(pbkdf2SHA1([]byte(c.pass), []byte(c.salt), c.iter, c.dk))
		if got != c.want {
			t.Fatalf("pbkdf2(%q,%q,%d,%d) = %s, want %s", c.pass, c.salt, c.iter, c.dk, got, c.want)
		}
	}
}

func TestAESStringToKeyRFC3962(t *testing.T) {
	cases := []struct {
		keySize int
		want    string
	}{
		{16, "42263c6e89f4fc28b8df68ee09799f15"},
		{32, "fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161"},
	}
	for _, c := range cases {
		tkey := pbkdf2SHA1([]byte("password"), []byte("ATHENA.MIT.EDUraeburn"), 1, c.keySize)
		got := hex.EncodeToString(aesDerive(tkey, []byte("kerberos"), c.keySize))
		if got != c.want {
			t.Fatalf("string-to-key(%d) = %s, want %s", c.keySize, got, c.want)
		}
	}
}

func TestAESDefaultSaltStringToKey(t *testing.T) {
	cases := []struct {
		etype int
		want  string
	}{
		{etypeAES128, "abfe5a052a0d085e95cac5a44358f027"},
		{etypeAES256, "f1766cede2db0ddf6cb5841cfa13121782a64713243cf7283147b9e48c0223f3"},
	}
	for _, c := range cases {
		key, err := DeriveKey(c.etype, "Summer2024", "FECAI.LABjdoe")
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(key); got != c.want {
			t.Fatalf("DeriveKey(%d) = %s, want %s", c.etype, got, c.want)
		}
	}
}

func TestAESPreAuthKnownAnswer(t *testing.T) {
	now := time.Date(2026, 12, 24, 9, 30, 15, 123456000, time.UTC)
	confounder := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	cases := []struct {
		etype   int
		keySize int
		padata  string
	}{
		{etypeAES128, 16, "3041a003020111a23a04381817b07dcaf616b897dc0e7abe252966ebb75f1d11a1ea31ea8953e347ac1efe1c10dc30d6559fbe27349b67b72ded300e66e8bb45d1d131"},
		{etypeAES256, 32, "3041a003020112a23a04382bd32db9a4d0d6d8537979a125f2c14e66d28f87158383190018ed547c31f5112ce18008b2ae1155f7d8b2195c726e6aa4c1d3f0a95aff68"},
	}
	for _, c := range cases {
		key, err := DeriveKey(c.etype, "Summer2024", "FECAI.LABjdoe")
		if err != nil {
			t.Fatal(err)
		}
		cipher := aesEncryptWith(key, usageEncTS, tsEncBody(now), confounder, c.keySize)
		padata := encryptedData(c.etype, cipher)
		if got := hex.EncodeToString(padata); got != c.padata {
			t.Fatalf("etype %d padata = %s, want %s", c.etype, got, c.padata)
		}
	}
}
