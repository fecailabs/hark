package cli

import (
	"flag"
	"strings"

	"github.com/fecailabs/hark/internal/attack"
	"github.com/fecailabs/hark/internal/kdc"
	"github.com/fecailabs/hark/internal/krb"
	"github.com/fecailabs/hark/internal/output"
)

func spray(args []string) int {
	fs := flag.NewFlagSet("spray", flag.ContinueOnError)
	var c common
	c.register(fs)
	var userFile, user, passFile, pass string
	var cont bool
	var safe int
	fs.StringVar(&userFile, "U", "", "")
	fs.StringVar(&user, "u", "", "")
	fs.StringVar(&passFile, "P", "", "")
	fs.StringVar(&pass, "p", "", "")
	fs.BoolVar(&cont, "continue", false, "")
	fs.IntVar(&safe, "safe", 0, "")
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
	pwlist, err := passwords(passFile, pass)
	if err != nil {
		return fail("%v", err)
	}
	return runAttack("spray", &c, users, pwlist, cont, safe)
}

func runAttack(mode string, c *common, users, pwlist []string, cont bool, safe int) int {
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

	targets := make([]attack.Target, 0, len(users))
	for _, u := range users {
		targets = append(targets, attack.Target{User: u, Passwords: pwlist})
	}
	attack.Run(attack.Options{
		Address:     address,
		Realm:       realm,
		EType:       c.preauthEType(),
		Salt:        c.salt,
		Timeout:     c.timeoutDuration(),
		Concurrency: c.conc,
		Delay:       c.delay,
		Safe:        safe,
		Continue:    cont,
	}, targets, func(o attack.Outcome) {
		printer.Emit(attackRecord(mode, realm, o))
	})
	if err := printer.Flush(); err != nil {
		return fail("%v", err)
	}
	c.summarize(printer)
	return 0
}

func attackRecord(mode, realm string, o attack.Outcome) output.Record {
	r := output.Record{Mode: mode, User: o.User, Realm: realm, Password: o.Password}
	switch {
	case o.Err != nil:
		r.Outcome = "error"
		r.Note = o.Err.Error()
	case o.Success:
		r.Outcome = "success"
	case o.Locked:
		r.Outcome = "locked"
		r.Code = krb.ErrorName(o.Code)
	case o.Unknown:
		r.Outcome = "invalid"
		r.Code = krb.ErrorName(o.Code)
	default:
		r.Outcome = "failed"
		r.Code = krb.ErrorName(o.Code)
	}
	return r
}
