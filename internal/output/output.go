package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
)

type Record struct {
	Mode     string `json:"mode"`
	User     string `json:"user"`
	Realm    string `json:"realm"`
	Password string `json:"password,omitempty"`
	Outcome  string `json:"outcome"`
	Code     string `json:"code,omitempty"`
	Hash     string `json:"hash,omitempty"`
	Note     string `json:"note,omitempty"`
}

type Summary struct {
	Total     int `json:"total"`
	Valid     int `json:"valid,omitempty"`
	Roastable int `json:"roastable,omitempty"`
	Locked    int `json:"locked,omitempty"`
	Success   int `json:"success,omitempty"`
	Invalid   int `json:"invalid,omitempty"`
	Failed    int `json:"failed,omitempty"`
	Errors    int `json:"errors,omitempty"`
}

func (s *Summary) Add(r Record) {
	s.Total++
	switch r.Outcome {
	case "valid":
		s.Valid++
	case "roastable":
		s.Roastable++
	case "locked":
		s.Locked++
	case "success":
		s.Success++
	case "invalid":
		s.Invalid++
	case "failed":
		s.Failed++
	case "error":
		s.Errors++
	}
}

func (s Summary) Line() string {
	parts := []string{fmt.Sprintf("%d sent", s.Total)}
	for _, kv := range []struct {
		label string
		n     int
	}{
		{"valid", s.Valid}, {"roastable", s.Roastable}, {"locked", s.Locked},
		{"success", s.Success}, {"invalid", s.Invalid}, {"failed", s.Failed}, {"errors", s.Errors},
	} {
		if kv.n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", kv.n, kv.label))
		}
	}
	return strings.Join(parts, ", ")
}

type Printer struct {
	w       io.Writer
	color   bool
	asJSON  bool
	mu      sync.Mutex
	records []Record
	summary Summary
}

func New(w io.Writer, color, asJSON bool) *Printer {
	return &Printer{w: w, color: color, asJSON: asJSON}
}

func (p *Printer) Emit(r Record) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.summary.Add(r)
	if p.asJSON {
		p.records = append(p.records, r)
		return
	}
	fmt.Fprintln(p.w, p.line(r))
}

func (p *Printer) Totals() Summary {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.summary
}

func (p *Printer) Flush() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.asJSON {
		return nil
	}
	if p.records == nil {
		p.records = []Record{}
	}
	enc := json.NewEncoder(p.w)
	enc.SetIndent("", "  ")
	return enc.Encode(p.records)
}

func (p *Printer) Info(format string, args ...any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.asJSON {
		return
	}
	fmt.Fprintf(p.w, format+"\n", args...)
}

func (p *Printer) line(r Record) string {
	switch r.Outcome {
	case "valid", "success", "roastable":
		return p.mark("+", colorGreen, r)
	case "locked", "roastable-note":
		return p.mark("!", colorYellow, r)
	case "error":
		return p.mark("!", colorYellow, r)
	default:
		return p.mark("-", colorDim, r)
	}
}

const (
	colorGreen  = "\x1b[32;1m"
	colorYellow = "\x1b[33;1m"
	colorDim    = "\x1b[90m"
	colorReset  = "\x1b[0m"
)

func (p *Printer) mark(sign, col string, r Record) string {
	label := describe(r)
	if p.color {
		return col + "[" + sign + "] " + colorReset + label
	}
	return "[" + sign + "] " + label
}

func describe(r Record) string {
	id := r.User
	if r.Realm != "" {
		id = r.User + "@" + r.Realm
	}
	switch r.Outcome {
	case "valid":
		return "VALID USER   " + id
	case "roastable":
		return "ROASTABLE    " + id + "  " + r.Hash
	case "locked":
		return "LOCKED       " + id
	case "success":
		return "VALID LOGIN  " + id + ":" + r.Password
	case "failed":
		return "invalid      " + id + ":" + r.Password
	case "invalid":
		return "unknown      " + id
	case "error":
		return "error        " + id + "  " + r.Note
	default:
		return id
	}
}
