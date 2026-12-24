package kdc

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
)

const maxReply = 1 << 20

var ErrEmptyReply = errors.New("kdc: empty reply")
var ErrReplyTooLarge = errors.New("kdc: reply exceeds limit")

func Send(address string, timeout time.Duration, request []byte) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	prefix := make([]byte, 4)
	binary.BigEndian.PutUint32(prefix, uint32(len(request)))
	if _, err := conn.Write(prefix); err != nil {
		return nil, err
	}
	if _, err := conn.Write(request); err != nil {
		return nil, err
	}
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header)
	if length == 0 {
		return nil, ErrEmptyReply
	}
	if length > maxReply {
		return nil, ErrReplyTooLarge
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
