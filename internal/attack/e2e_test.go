package attack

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

const refPreAuthFailed = "7e563054a003020105a10302011ea411180f32303236313232343039333031355aa503020101a603020118a90b1b0946454341492e4c4142aa1e301ca003020102a11530131b066b72627467741b0946454341492e4c4142"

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

func bodyETypes(t *testing.T, req []byte) []int {
	t.Helper()
	top, _, err := der.Parse(req)
	if err != nil {
		t.Fatal(err)
	}
	seq, err := top.Inner()
	if err != nil {
		t.Fatal(err)
	}
	bodyField, err := seq.Child(der.ContextTag(4))
	if err != nil {
		t.Fatal(err)
	}
	body, err := bodyField.Inner()
	if err != nil {
		t.Fatal(err)
	}
	etypeField, err := body.Child(der.ContextTag(8))
	if err != nil {
		t.Fatal(err)
	}
	etypeSeq, err := etypeField.Inner()
	if err != nil {
		t.Fatal(err)
	}
	children, err := etypeSeq.Children()
	if err != nil {
		t.Fatal(err)
	}
	var out []int
	for _, c := range children {
		out = append(out, int(der.ReadInt(c.Content)))
	}
	return out
}

func padataEType(t *testing.T, req []byte) int {
	t.Helper()
	top, _, _ := der.Parse(req)
	seq, _ := top.Inner()
	paField, err := seq.Child(der.ContextTag(3))
	if err != nil {
		t.Fatal(err)
	}
	paList, _ := paField.Inner()
	entries, _ := paList.Children()
	for _, pd := range entries {
		typeField, err := pd.Child(der.ContextTag(1))
		if err != nil {
			continue
		}
		typeVal, _ := typeField.Inner()
		if int(der.ReadInt(typeVal.Content)) != 2 {
			continue
		}
		valField, _ := pd.Child(der.ContextTag(2))
		val, _ := valField.Inner()
		encData, _, err := der.Parse(val.Content)
		if err != nil {
			t.Fatal(err)
		}
		etypeField, _ := encData.Child(der.ContextTag(0))
		etype, _ := etypeField.Inner()
		return int(der.ReadInt(etype.Content))
	}
	t.Fatal("no PA-ENC-TIMESTAMP padata found")
	return 0
}

func TestEndToEndAESPreAuth(t *testing.T) {
	addr, got := mockKDC(t, refPreAuthFailed)
	var out Outcome
	Run(Options{
		Address:     addr,
		Realm:       "FECAI.LAB",
		EType:       krb.ETypeAES256,
		Timeout:     2 * time.Second,
		Concurrency: 1,
	}, []Target{{User: "jdoe", Passwords: []string{"Summer2024"}}}, func(o Outcome) { out = o })

	if out.Err != nil {
		t.Fatalf("unexpected error: %v", out.Err)
	}
	if !out.ValidUser || out.Success || out.Locked {
		t.Fatalf("classify = %+v, want valid user wrong password", out)
	}

	var req []byte
	select {
	case req = <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("kdc received no request")
	}
	etypes := bodyETypes(t, req)
	if len(etypes) != 1 || etypes[0] != krb.ETypeAES256 {
		t.Fatalf("req-body etypes = %v, want [18]", etypes)
	}
	if got := padataEType(t, req); got != krb.ETypeAES256 {
		t.Fatalf("pa-enc-timestamp etype = %d, want 18", got)
	}
}
