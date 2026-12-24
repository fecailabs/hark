package kcrypto

func gcd(a, b int) int {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

func lcm(a, b int) int {
	return a / gcd(a, b) * b
}

func rotateRight(b []byte, nbits int) []byte {
	n := len(b)
	shiftBytes := (nbits / 8) % n
	remain := nbits % 8
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		a := b[((i-shiftBytes)%n+n)%n]
		c := b[((i-shiftBytes-1)%n+n)%n]
		out[i] = byte((a >> uint(remain)) | byte((int(c)<<uint(8-remain))&0xff))
	}
	return out
}

func addOnesComplement(a, b []byte) []byte {
	n := len(a)
	v := make([]int, n)
	for i := 0; i < n; i++ {
		v[i] = int(a[i]) + int(b[i])
	}
	for {
		carry := false
		for _, x := range v {
			if x&^0xff != 0 {
				carry = true
				break
			}
		}
		if !carry {
			break
		}
		nv := make([]int, n)
		for i := 0; i < n; i++ {
			nv[i] = (v[(i+1)%n] >> 8) + (v[i] & 0xff)
		}
		v = nv
	}
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = byte(v[i])
	}
	return out
}

func nfold(in []byte, outBytes int) []byte {
	inLen := len(in)
	total := lcm(outBytes, inLen)
	big := make([]byte, 0, total)
	for i := 0; i < total/inLen; i++ {
		big = append(big, rotateRight(in, 13*i)...)
	}
	acc := make([]byte, outBytes)
	for p := 0; p < total; p += outBytes {
		acc = addOnesComplement(acc, big[p:p+outBytes])
	}
	return acc
}
