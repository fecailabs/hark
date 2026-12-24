package cli

import "flag"

func brute(args []string) int {
	fs := flag.NewFlagSet("brute", flag.ContinueOnError)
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
	return runAttack("brute", &c, users, pwlist, cont, safe)
}
