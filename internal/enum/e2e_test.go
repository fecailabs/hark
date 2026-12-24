package enum

import (
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"testing"
	"time"

	"github.com/fecailabs/hark/internal/der"
	"github.com/fecailabs/hark/internal/krb"
)

const (
	refPreAuthRequired  = "7e563054a003020105a10302011ea411180f32303236313232343039333031355aa503020101a603020119a90b1b0946454341492e4c4142aa1e301ca003020102a11530131b066b72627467741b0946454341492e4c4142"
	refPrincipalUnknown = "7e563054a003020105a10302011ea411180f32303236313232343039333031355aa503020101a603020106a90b1b0946454341492e4c4142aa1e301ca003020102a11530131b066b72627467741b0946454341492e4c4142"
	refClientRevoked    = "7e563054a003020105a10302011ea411180f32303236313232343039333031355aa503020101a603020112a90b1b0946454341492e4c4142aa1e301ca003020102a11530131b066b72627467741b0946454341492e4c4142"
	refASRep            = "6b81b23081afa003020105a10302010ba30b1b0946454341492e4c4142a4143012a003020101a10b30091b07726f6173746d65a5536151304fa003020105a10b1b0946454341492e4c4142a21e301ca003020102a11530131b066b72627467741b0946454341492e4c4142a31b3019a003020117a2120410aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa62b3029a003020117a2220420000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
)

func mockKDC(t *testing.T, replyHex string) (string, chan []byte) {
	t.Helper()
	reply, err := hex.DecodeString(replyHex)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		hdr := make([]byte, 4)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint32(hdr))
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}
		got <- body
		out := make([]byte, 4)
		binary.BigEndian.PutUint32(out, uint32(len(reply)))
		conn.Write(out)
		conn.Write(reply)
	}()
	return ln.Addr().String(), got
}

func runOne(t *testing.T, replyHex, user string) (Outcome, []byte) {
	t.Helper()
	addr, got := mockKDC(t, replyHex)
	var out Outcome
	Run(Options{
		Address:     addr,
		Realm:       "FECAI.LAB",
		Users:       []string{user},
		ETypes:      []int{krb.ETypeRC4HMAC},
		Timeout:     2 * time.Second,
		Concurrency: 1,
	}, func(o Outcome) { out = o })
	select {
	case req := <-got:
		return out, req
	case <-time.After(2 * time.Second):
		t.Fatal("kdc received no request")
		return out, nil
	}
}

func TestEndToEndUserenum(t *testing.T) {
	cases := []struct {
		name   string
		reply  string
		user   string
		check  func(Outcome) bool
		expect string
	}{
		{"exists", refPreAuthRequired, "admin", func(o Outcome) bool { return o.Exists && !o.Roastable && !o.Locked }, "exists"},
		{"unknown", refPrincipalUnknown, "nobody", func(o Outcome) bool { return !o.Exists }, "unknown"},
		{"locked", refClientRevoked, "svc", func(o Outcome) bool { return o.Exists && o.Locked }, "locked"},
		{"roastable", refASRep, "roastme", func(o Outcome) bool { return o.Exists && o.Roastable && o.Hash != "" }, "roastable"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, req := runOne(t, c.reply, c.user)
			if out.Err != nil {
				t.Fatalf("unexpected error: %v", out.Err)
			}
			if !c.check(out) {
				t.Fatalf("%s: outcome = %+v", c.expect, out)
			}
			top, _, err := der.Parse(req)
			if err != nil {
				t.Fatalf("request is not valid DER: %v", err)
			}
			if top.Tag != 0x6a {
				t.Fatalf("request tag = %#x, want AS-REQ 0x6a", top.Tag)
			}
		})
	}
}
