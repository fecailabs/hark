package enum

import (
	"encoding/hex"
	"fmt"

	"github.com/fecailabs/hark/internal/krb"
)

func asrepHash(user, realm string, etype int, cipher []byte) string {
	if etype != krb.ETypeRC4HMAC || len(cipher) < 16 {
		return ""
	}
	return fmt.Sprintf("$krb5asrep$%d$%s@%s:%s$%s",
		etype, user, realm,
		hex.EncodeToString(cipher[:16]),
		hex.EncodeToString(cipher[16:]))
}
