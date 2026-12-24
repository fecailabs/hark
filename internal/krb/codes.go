package krb

const (
	Pvno       = 5
	MsgASReq   = 10
	MsgASRep   = 11
	MsgTGSReq  = 12
	MsgTGSRep  = 13
	MsgError   = 30
	appASReq   = 10
	appASRep   = 11
	appError   = 30
	appTGSRep  = 13
)

const (
	NTPrincipal = 1
	NTSrvInst   = 2
)

const (
	ETypeDESCBCMD5 = 3
	ETypeRC4HMAC   = 23
	ETypeAES128    = 17
	ETypeAES256    = 18
)

const (
	PADataTGSReq       = 1
	PADataEncTimestamp = 2
	PADataPACRequest   = 128
)

const (
	ErrNone              = 0
	ErrPrincipalUnknown  = 6
	ErrSPrincipalUnknown = 7
	ErrPolicy            = 12
	ErrETypeNoSupp       = 14
	ErrClientRevoked     = 18
	ErrKeyExpired        = 23
	ErrPreAuthFailed     = 24
	ErrPreAuthRequired   = 25
	ErrSkew              = 37
	ErrWrongRealm        = 68
)

var errorNames = map[int]string{
	ErrNone:              "KDC_ERR_NONE",
	ErrPrincipalUnknown:  "KDC_ERR_C_PRINCIPAL_UNKNOWN",
	ErrSPrincipalUnknown: "KDC_ERR_S_PRINCIPAL_UNKNOWN",
	ErrPolicy:            "KDC_ERR_POLICY",
	ErrETypeNoSupp:       "KDC_ERR_ETYPE_NOSUPP",
	ErrClientRevoked:     "KDC_ERR_CLIENT_REVOKED",
	ErrKeyExpired:        "KDC_ERR_KEY_EXPIRED",
	ErrPreAuthFailed:     "KDC_ERR_PREAUTH_FAILED",
	ErrPreAuthRequired:   "KDC_ERR_PREAUTH_REQUIRED",
	ErrSkew:              "KRB_AP_ERR_SKEW",
	ErrWrongRealm:        "KDC_ERR_WRONG_REALM",
}

func ErrorName(code int) string {
	if name, ok := errorNames[code]; ok {
		return name
	}
	return "KDC_ERR_UNKNOWN"
}

func ETypeFromName(name string) (int, bool) {
	switch name {
	case "rc4", "rc4hmac", "arcfour":
		return ETypeRC4HMAC, true
	case "aes128":
		return ETypeAES128, true
	case "aes256":
		return ETypeAES256, true
	}
	return 0, false
}
