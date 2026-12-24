package der

import (
	"bytes"
	"testing"
	"time"
)

func TestEncodeLength(t *testing.T) {
	cases := map[int][]byte{
		0:    {0x00},
		127:  {0x7f},
		128:  {0x81, 0x80},
		255:  {0x81, 0xff},
		256:  {0x82, 0x01, 0x00},
		1025: {0x82, 0x04, 0x01},
	}
	for n, want := range cases {
		if got := encodeLength(n); !bytes.Equal(got, want) {
			t.Fatalf("encodeLength(%d) = %x, want %x", n, got, want)
		}
	}
}

func TestIntContentMinimal(t *testing.T) {
	cases := map[int64][]byte{
		0:    {0x00},
		5:    {0x05},
		127:  {0x7f},
		128:  {0x00, 0x80},
		255:  {0x00, 0xff},
		256:  {0x01, 0x00},
		-1:   {0xff},
		-128: {0x80},
	}
	for v, want := range cases {
		if got := intContent(v); !bytes.Equal(got, want) {
			t.Fatalf("intContent(%d) = %x, want %x", v, got, want)
		}
	}
}

func TestIntRoundTrip(t *testing.T) {
	for _, v := range []int64{0, 1, 5, 23, 127, 128, 255, 65535, 2147483647, -1, -200} {
		el, _, err := Parse(Int(v))
		if err != nil {
			t.Fatalf("parse Int(%d): %v", v, err)
		}
		if el.Tag != tagInteger {
			t.Fatalf("Int(%d) tag = %#x", v, el.Tag)
		}
		if got := ReadInt(el.Content); got != v {
			t.Fatalf("ReadInt round trip %d = %d", v, got)
		}
	}
}

func TestSequenceChildren(t *testing.T) {
	seq := Sequence(Int(5), GeneralString("corp.local"), Explicit(2, Int(10)))
	el, rest, err := Parse(seq)
	if err != nil {
		t.Fatal(err)
	}
	if len(rest) != 0 {
		t.Fatalf("trailing bytes: %x", rest)
	}
	if el.Tag != tagSequence {
		t.Fatalf("tag = %#x", el.Tag)
	}
	children, err := el.Children()
	if err != nil {
		t.Fatal(err)
	}
	if len(children) != 3 {
		t.Fatalf("children = %d, want 3", len(children))
	}
	if ReadInt(children[0].Content) != 5 {
		t.Fatalf("first child not 5")
	}
	if string(children[1].Content) != "corp.local" {
		t.Fatalf("second child = %q", children[1].Content)
	}
	if children[2].Tag != ContextTag(2) {
		t.Fatalf("third child tag = %#x", children[2].Tag)
	}
	inner, err := children[2].Inner()
	if err != nil {
		t.Fatal(err)
	}
	if ReadInt(inner.Content) != 10 {
		t.Fatalf("inner not 10")
	}
}

func TestChildLookup(t *testing.T) {
	seq := Sequence(Explicit(1, Int(5)), Explicit(6, Int(25)))
	el, _, err := Parse(seq)
	if err != nil {
		t.Fatal(err)
	}
	c, err := el.Child(ContextTag(6))
	if err != nil {
		t.Fatal(err)
	}
	inner, err := c.Inner()
	if err != nil {
		t.Fatal(err)
	}
	if ReadInt(inner.Content) != 25 {
		t.Fatalf("want 25")
	}
	if _, err := el.Child(ContextTag(3)); err != ErrNotFound {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestGeneralizedTime(t *testing.T) {
	when := time.Date(2026, 12, 24, 9, 30, 15, 0, time.UTC)
	el, _, err := Parse(GeneralizedTime(when))
	if err != nil {
		t.Fatal(err)
	}
	if string(el.Content) != "20261224093015Z" {
		t.Fatalf("time = %q", el.Content)
	}
}

func TestApplicationTag(t *testing.T) {
	app := Application(10, Sequence(Int(5)))
	if app[0] != 0x6a {
		t.Fatalf("application 10 tag = %#x, want 0x6a", app[0])
	}
}
