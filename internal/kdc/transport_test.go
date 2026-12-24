package kdc

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestSendFraming(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	reply := []byte{0x7e, 0x05, 0xde, 0xad, 0xbe, 0xef, 0x00}
	var got []byte
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		header := make([]byte, 4)
		if _, err := io.ReadFull(conn, header); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(header)
		body := make([]byte, n)
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}
		got = body
		out := make([]byte, 4)
		binary.BigEndian.PutUint32(out, uint32(len(reply)))
		conn.Write(out)
		conn.Write(reply)
	}()

	request := []byte{0x6a, 0x01, 0x02, 0x03}
	resp, err := Send(ln.Addr().String(), 2*time.Second, request)
	if err != nil {
		t.Fatal(err)
	}
	<-done
	if !bytes.Equal(got, request) {
		t.Fatalf("server received %x, want %x", got, request)
	}
	if !bytes.Equal(resp, reply) {
		t.Fatalf("client received %x, want %x", resp, reply)
	}
}

func TestResolveExplicit(t *testing.T) {
	cases := map[string]string{
		"10.0.0.10":       "10.0.0.10:88",
		"dc01.corp.local": "dc01.corp.local:88",
		"10.0.0.10:8888":  "10.0.0.10:8888",
	}
	for in, want := range cases {
		got, err := Resolve("corp.local", in)
		if err != nil {
			t.Fatalf("Resolve(%q): %v", in, err)
		}
		if got != want {
			t.Fatalf("Resolve(%q) = %q, want %q", in, got, want)
		}
	}
}
