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

func TestSummaryCounts(t *testing.T) {
	var buf bytes.Buffer
	p := New(&buf, false, false)
	outcomes := []string{"valid", "valid", "roastable", "locked", "invalid", "error", "success", "failed"}
	for _, o := range outcomes {
		p.Emit(Record{User: "u", Outcome: o})
	}
	s := p.Totals()
	if s.Total != 8 {
		t.Fatalf("total = %d, want 8", s.Total)
	}
	if s.Valid != 2 || s.Roastable != 1 || s.Locked != 1 || s.Invalid != 1 || s.Errors != 1 || s.Success != 1 || s.Failed != 1 {
		t.Fatalf("summary = %+v", s)
	}
}

func TestSummaryLine(t *testing.T) {
	s := Summary{Total: 5, Valid: 2, Roastable: 1}
	got := s.Line()
	want := "5 sent, 2 valid, 1 roastable"
	if got != want {
		t.Fatalf("line = %q, want %q", got, want)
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
