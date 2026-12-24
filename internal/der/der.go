package der

import "errors"

var ErrTruncated = errors.New("der: truncated element")
var ErrNotConstructed = errors.New("der: element is not constructed")

type Element struct {
	Tag     byte
	Content []byte
	Full    []byte
}

func encodeLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var buf []byte
	for n > 0 {
		buf = append([]byte{byte(n & 0xff)}, buf...)
		n >>= 8
	}
	return append([]byte{0x80 | byte(len(buf))}, buf...)
}

func tlv(tag byte, content []byte) []byte {
	out := make([]byte, 0, 1+1+len(content))
	out = append(out, tag)
	out = append(out, encodeLength(len(content))...)
	out = append(out, content...)
	return out
}

func Parse(b []byte) (Element, []byte, error) {
	if len(b) < 2 {
		return Element{}, nil, ErrTruncated
	}
	tag := b[0]
	first := b[1]
	var length, header int
	if first < 0x80 {
		length = int(first)
		header = 2
	} else {
		count := int(first & 0x7f)
		if count == 0 || len(b) < 2+count {
			return Element{}, nil, ErrTruncated
		}
		for i := 0; i < count; i++ {
			length = length<<8 | int(b[2+i])
		}
		header = 2 + count
	}
	if length < 0 || len(b) < header+length {
		return Element{}, nil, ErrTruncated
	}
	e := Element{
		Tag:     tag,
		Content: b[header : header+length],
		Full:    b[:header+length],
	}
	return e, b[header+length:], nil
}

func (e Element) Constructed() bool {
	return e.Tag&0x20 != 0
}

func (e Element) Children() ([]Element, error) {
	if !e.Constructed() {
		return nil, ErrNotConstructed
	}
	var out []Element
	rest := e.Content
	for len(rest) > 0 {
		child, next, err := Parse(rest)
		if err != nil {
			return nil, err
		}
		out = append(out, child)
		rest = next
	}
	return out, nil
}
