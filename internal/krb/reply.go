package krb

import (
	"errors"

	"github.com/fecailabs/hark/internal/der"
)

var ErrUnknownReply = errors.New("krb: unrecognised reply")

const (
	tagAppError = 0x60 | appError
	tagAppASRep = 0x60 | appASRep
)

type Reply struct {
	IsError   bool
	ErrorCode int
	IsASRep   bool
	EType     int
	Cipher    []byte
}

func ParseReply(b []byte) (Reply, error) {
	top, _, err := der.Parse(b)
	if err != nil {
		return Reply{}, err
	}
	switch top.Tag {
	case tagAppError:
		return parseError(top)
	case tagAppASRep:
		return parseASRep(top)
	}
	return Reply{}, ErrUnknownReply
}

func parseError(top der.Element) (Reply, error) {
	seq, err := top.Inner()
	if err != nil {
		return Reply{}, err
	}
	field, err := seq.Child(der.ContextTag(6))
	if err != nil {
		return Reply{}, err
	}
	code, err := field.Inner()
	if err != nil {
		return Reply{}, err
	}
	return Reply{IsError: true, ErrorCode: int(der.ReadInt(code.Content))}, nil
}

func parseASRep(top der.Element) (Reply, error) {
	seq, err := top.Inner()
	if err != nil {
		return Reply{}, err
	}
	r := Reply{IsASRep: true}
	encField, err := seq.Child(der.ContextTag(6))
	if err != nil {
		return r, nil
	}
	encData, err := encField.Inner()
	if err != nil {
		return r, nil
	}
	if etype, err := encData.Child(der.ContextTag(0)); err == nil {
		if v, err := etype.Inner(); err == nil {
			r.EType = int(der.ReadInt(v.Content))
		}
	}
	if cipher, err := encData.Child(der.ContextTag(2)); err == nil {
		if v, err := cipher.Inner(); err == nil {
			r.Cipher = v.Content
		}
	}
	return r, nil
}
