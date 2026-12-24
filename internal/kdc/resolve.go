package kdc

import (
	"errors"
	"net"
	"strconv"
	"strings"
)

var ErrNoKDC = errors.New("kdc: no key distribution center found for realm")

func Resolve(realm, dc string) (string, error) {
	if dc != "" {
		if _, _, err := net.SplitHostPort(dc); err == nil {
			return dc, nil
		}
		return net.JoinHostPort(dc, "88"), nil
	}
	_, records, err := net.LookupSRV("kerberos", "tcp", realm)
	if err != nil {
		return "", err
	}
	if len(records) == 0 {
		return "", ErrNoKDC
	}
	host := strings.TrimSuffix(records[0].Target, ".")
	return net.JoinHostPort(host, strconv.Itoa(int(records[0].Port))), nil
}
