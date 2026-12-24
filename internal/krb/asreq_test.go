package krb

import (
	"testing"

	"github.com/fecailabs/hark/internal/der"
)

func TestASReqStructure(t *testing.T) {
	req := ASReq{
		Realm:    "CORP.LOCAL",
		Username: "jdoe",
		ETypes:   []int{ETypeAES256, ETypeRC4HMAC},
		Nonce:    12345,
	}
	top, rest, err := der.Parse(req.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if len(rest) != 0 {
		t.Fatalf("trailing bytes")
	}
	if top.Tag != 0x6a {
		t.Fatalf("as-req application tag = %#x, want 0x6a", top.Tag)
	}
	seq, err := top.Inner()
	if err != nil {
		t.Fatal(err)
	}
	mustInt := func(tag byte, want int64) {
		f, err := seq.Child(der.ContextTag(int(tag)))
		if err != nil {
			t.Fatalf("field [%d]: %v", tag, err)
		}
		v, err := f.Inner()
		if err != nil {
			t.Fatal(err)
		}
		if der.ReadInt(v.Content) != want {
			t.Fatalf("field [%d] = %d, want %d", tag, der.ReadInt(v.Content), want)
		}
	}
	mustInt(1, Pvno)
	mustInt(2, MsgASReq)

	bodyField, err := seq.Child(der.ContextTag(4))
	if err != nil {
		t.Fatal(err)
	}
	body, err := bodyField.Inner()
	if err != nil {
		t.Fatal(err)
	}
	realm, err := body.Child(der.ContextTag(2))
	if err != nil {
		t.Fatal(err)
	}
	rv, _ := realm.Inner()
	if string(rv.Content) != "CORP.LOCAL" {
		t.Fatalf("realm = %q", rv.Content)
	}
	cnameField, err := body.Child(der.ContextTag(1))
	if err != nil {
		t.Fatal(err)
	}
	cname, _ := cnameField.Inner()
	nameStrings, err := cname.Child(der.ContextTag(1))
	if err != nil {
		t.Fatal(err)
	}
	ns, _ := nameStrings.Inner()
	parts, _ := ns.Inner()
	if string(parts.Content) != "jdoe" {
		t.Fatalf("cname = %q", parts.Content)
	}
	etypeField, err := body.Child(der.ContextTag(8))
	if err != nil {
		t.Fatal(err)
	}
	etypes, _ := etypeField.Inner()
	kids, err := etypes.Children()
	if err != nil {
		t.Fatal(err)
	}
	if len(kids) != 2 || der.ReadInt(kids[0].Content) != ETypeAES256 {
		t.Fatalf("etypes wrong")
	}
}

func TestASReqWithPAData(t *testing.T) {
	req := ASReq{
		Realm:    "CORP.LOCAL",
		Username: "jdoe",
		ETypes:   []int{ETypeRC4HMAC},
		Nonce:    7,
		PAData:   [][]byte{PAData(PADataEncTimestamp, []byte{0x01, 0x02})},
	}
	top, _, err := der.Parse(req.Encode())
	if err != nil {
		t.Fatal(err)
	}
	seq, _ := top.Inner()
	if _, err := seq.Child(der.ContextTag(3)); err != nil {
		t.Fatalf("padata field missing: %v", err)
	}
}
