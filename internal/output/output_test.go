package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestJSONFlush(t *testing.T) {
	var buf bytes.Buffer
	p := New(&buf, false, true)
	p.Emit(Record{Mode: "userenum", User: "a", Realm: "CORP.LOCAL", Outcome: "valid"})
	p.Emit(Record{Mode: "userenum", User: "b", Realm: "CORP.LOCAL", Outcome: "invalid"})
	if buf.Len() != 0 {
		t.Fatal("json mode should not write before flush")
	}
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	var records []Record
	if err := json.Unmarshal(buf.Bytes(), &records); err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || records[0].User != "a" {
		t.Fatalf("records = %+v", records)
	}
}

func TestTextLine(t *testing.T) {
	var buf bytes.Buffer
	p := New(&buf, false, false)
	p.Emit(Record{User: "jdoe", Realm: "CORP.LOCAL", Outcome: "valid"})
	out := buf.String()
	if !strings.Contains(out, "VALID USER") || !strings.Contains(out, "jdoe@CORP.LOCAL") {
		t.Fatalf("line = %q", out)
	}
	if !strings.HasPrefix(out, "[+]") {
		t.Fatalf("expected [+] prefix, got %q", out)
	}
}

func TestEmptyJSONFlush(t *testing.T) {
	var buf bytes.Buffer
	p := New(&buf, false, true)
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(buf.String()) != "[]" {
		t.Fatalf("empty flush = %q", buf.String())
	}
}
