package der

import "errors"

var ErrNotFound = errors.New("der: tag not found")

func ReadInt(content []byte) int64 {
	if len(content) == 0 {
		return 0
	}
	var v int64
	if content[0]&0x80 != 0 {
		v = -1
	}
	for _, b := range content {
		v = v<<8 | int64(b)
	}
	return v
}

func (e Element) Child(tag byte) (Element, error) {
	children, err := e.Children()
	if err != nil {
		return Element{}, err
	}
	for _, c := range children {
		if c.Tag == tag {
			return c, nil
		}
	}
	return Element{}, ErrNotFound
}

func (e Element) Inner() (Element, error) {
	child, _, err := Parse(e.Content)
	return child, err
}

func ContextTag(class int) byte {
	return 0xa0 | byte(class)
}
