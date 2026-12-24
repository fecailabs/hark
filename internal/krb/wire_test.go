package krb

import (
	"encoding/hex"
	"testing"
	"time"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestASReqAcceptedByReference(t *testing.T) {
	req := ASReq{
		Realm:    "FECAI.LAB",
		Username: "jdoe",
		ETypes:   []int{ETypeRC4HMAC},
		Nonce:    0x12345678,
		Till:     time.Date(2037, 9, 13, 2, 48, 5, 0, time.UTC),
	}
	want := "6a7b3079a103020105a20302010aa46d306ba00703050050810010a111300fa003020101a10830061b046a646f65a20b1b0946454341492e4c4142a31e301ca003020102a11530131b066b72627467741b0946454341492e4c4142a511180f32303337303931333032343830355aa706020412345678a8053003020117"
	if got := hex.EncodeToString(req.Encode()); got != want {
		t.Fatalf("AS-REQ = %s, want %s", got, want)
	}
}

func TestParseReferenceErrors(t *testing.T) {
	cases := []struct {
		name string
		code int
		hex  string
	}{
		{"preauth required", ErrPreAuthRequired, "7e563054a003020105a10302011ea411180f32303236313232343039333031355aa503020101a603020119a90b1b0946454341492e4c4142aa1e301ca003020102a11530131b066b72627467741b0946454341492e4c4142"},
		{"principal unknown", ErrPrincipalUnknown, "7e563054a003020105a10302011ea411180f32303236313232343039333031355aa503020101a603020106a90b1b0946454341492e4c4142aa1e301ca003020102a11530131b066b72627467741b0946454341492e4c4142"},
		{"client revoked", ErrClientRevoked, "7e563054a003020105a10302011ea411180f32303236313232343039333031355aa503020101a603020112a90b1b0946454341492e4c4142aa1e301ca003020102a11530131b066b72627467741b0946454341492e4c4142"},
		{"preauth failed", ErrPreAuthFailed, "7e563054a003020105a10302011ea411180f32303236313232343039333031355aa503020101a603020118a90b1b0946454341492e4c4142aa1e301ca003020102a11530131b066b72627467741b0946454341492e4c4142"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reply, err := ParseReply(mustHex(t, c.hex))
			if err != nil {
				t.Fatal(err)
			}
			if !reply.IsError || reply.IsASRep {
				t.Fatalf("not classified as error: %+v", reply)
			}
			if reply.ErrorCode != c.code {
				t.Fatalf("code = %d, want %d", reply.ErrorCode, c.code)
			}
		})
	}
}

func TestParseReferenceASRep(t *testing.T) {
	asrep := "6b81b23081afa003020105a10302010ba30b1b0946454341492e4c4142a4143012a003020101a10b30091b07726f6173746d65a5536151304fa003020105a10b1b0946454341492e4c4142a21e301ca003020102a11530131b066b72627467741b0946454341492e4c4142a31b3019a003020117a2120410aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa62b3029a003020117a2220420000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	reply, err := ParseReply(mustHex(t, asrep))
	if err != nil {
		t.Fatal(err)
	}
	if !reply.IsASRep || reply.IsError {
		t.Fatalf("not classified as AS-REP: %+v", reply)
	}
	if reply.EType != ETypeRC4HMAC {
		t.Fatalf("etype = %d, want %d", reply.EType, ETypeRC4HMAC)
	}
	wantCipher := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	if got := hex.EncodeToString(reply.Cipher); got != wantCipher {
		t.Fatalf("cipher = %s, want %s", got, wantCipher)
	}
}
