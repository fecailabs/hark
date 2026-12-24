package cli

import (
	"flag"
	"strings"

	"github.com/fecailabs/hark/internal/enum"
	"github.com/fecailabs/hark/internal/kdc"
	"github.com/fecailabs/hark/internal/krb"
	"github.com/fecailabs/hark/internal/output"
)

func userenum(args []string) int {
	fs := flag.NewFlagSet("userenum", flag.ContinueOnError)
	var c common
	c.register(fs)
	var userFile, user string
	fs.StringVar(&userFile, "U", "", "")
	fs.StringVar(&user, "u", "", "")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	c.startup()
	if err := c.validate(); err != nil {
		return fail("%v", err)
	}
	users, err := accounts(userFile, user)
	if err != nil {
		return fail("%v", err)
	}
	realm := strings.ToUpper(c.domain)
	address, err := kdc.Resolve(realm, c.dc)
	if err != nil {
		return fail("resolve kdc: %v", err)
	}
	w, closer, err := c.writer()
	if err != nil {
		return fail("%v", err)
	}
	defer closer()
	printer := output.New(w, c.color(), c.json)

	enum.Run(enum.Options{
		Address:     address,
		Realm:       realm,
		Users:       users,
		ETypes:      c.etypes(),
		Timeout:     c.timeoutDuration(),
		Concurrency: c.conc,
		Delay:       c.delay,
	}, func(o enum.Outcome) {
		printer.Emit(record(realm, o))
	})
	if err := printer.Flush(); err != nil {
		return fail("%v", err)
	}
	c.summarize(printer)
	return 0
}

func record(realm string, o enum.Outcome) output.Record {
	r := output.Record{Mode: "userenum", User: o.User, Realm: realm}
	switch {
	case o.Err != nil:
		r.Outcome = "error"
		r.Note = o.Err.Error()
	case o.Roastable:
		r.Outcome = "roastable"
		r.Hash = o.Hash
		r.Code = "AS-REP"
	case o.Locked:
		r.Outcome = "locked"
		r.Code = krb.ErrorName(o.Code)
	case o.Exists:
		r.Outcome = "valid"
		r.Code = krb.ErrorName(o.Code)
	default:
		r.Outcome = "invalid"
		r.Code = krb.ErrorName(o.Code)
	}
	return r
}
