package der

import (
	"encoding/binary"
	"time"
)

const (
	tagInteger        = 0x02
	tagBitString      = 0x03
	tagOctetString    = 0x04
	tagGeneralString  = 0x1b
	tagGeneralizedTim = 0x18
	tagSequence       = 0x30
)

func intContent(v int64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(v))
	i := 0
	if v >= 0 {
		for i < 7 && b[i] == 0x00 && b[i+1]&0x80 == 0 {
			i++
		}
	} else {
		for i < 7 && b[i] == 0xff && b[i+1]&0x80 != 0 {
			i++
		}
	}
	return b[i:]
}

func Int(v int64) []byte {
	return tlv(tagInteger, intContent(v))
}

func GeneralString(s string) []byte {
	return tlv(tagGeneralString, []byte(s))
}

func OctetString(b []byte) []byte {
	return tlv(tagOctetString, b)
}

func GeneralizedTime(t time.Time) []byte {
	return tlv(tagGeneralizedTim, []byte(t.UTC().Format("20060102150405Z")))
}

func BitString(unused byte, bits []byte) []byte {
	content := make([]byte, 0, 1+len(bits))
	content = append(content, unused)
	content = append(content, bits...)
	return tlv(tagBitString, content)
}

func Sequence(elements ...[]byte) []byte {
	var content []byte
	for _, e := range elements {
		content = append(content, e...)
	}
	return tlv(tagSequence, content)
}

func Explicit(class int, inner []byte) []byte {
	return tlv(0xa0|byte(class), inner)
}

func Application(number int, inner []byte) []byte {
	return tlv(0x60|byte(number), inner)
}
