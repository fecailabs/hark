package cli

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/fecailabs/hark/internal/banner"
	"github.com/fecailabs/hark/internal/input"
	"github.com/fecailabs/hark/internal/krb"
	"github.com/fecailabs/hark/internal/output"
)

type common struct {
	domain  string
	dc      string
	out     string
	etype   string
	salt    string
	timeout int
	conc    int
	delay   time.Duration
	json    bool
	nocolor bool
	quiet   bool
}

func (c *common) register(fs *flag.FlagSet) {
	fs.StringVar(&c.domain, "d", "", "")
	fs.StringVar(&c.domain, "domain", "", "")
	fs.StringVar(&c.dc, "dc", "", "")
	fs.StringVar(&c.out, "o", "", "")
	fs.StringVar(&c.etype, "e", "", "")
	fs.StringVar(&c.salt, "salt", "", "")
	fs.IntVar(&c.timeout, "t", 5000, "")
	fs.IntVar(&c.conc, "c", 10, "")
	fs.DurationVar(&c.delay, "delay", 0, "")
	fs.BoolVar(&c.json, "json", false, "")
	fs.BoolVar(&c.nocolor, "nc", false, "")
	fs.BoolVar(&c.quiet, "q", false, "")
}

func (c *common) color() bool {
	return !c.nocolor
}

func (c *common) startup() {
	if !c.quiet {
		fmt.Fprint(os.Stderr, banner.Render(version, c.color()))
		fmt.Fprintln(os.Stderr)
	}
}

func (c *common) timeoutDuration() time.Duration {
	return time.Duration(c.timeout) * time.Millisecond
}

func (c *common) summarize(p *output.Printer) {
	if c.quiet {
		return
	}
	line := p.Totals().Line()
	if c.color() {
		fmt.Fprintf(os.Stderr, "\x1b[32;1m[*]\x1b[0m %s\n", line)
		return
	}
	fmt.Fprintf(os.Stderr, "[*] %s\n", line)
}

func (c *common) preauthEType() int {
	if c.etype == "" {
		return krb.ETypeRC4HMAC
	}
	return c.etypes()[0]
}

func (c *common) etypes() []int {
	if c.etype == "" {
		return []int{krb.ETypeAES256, krb.ETypeAES128, krb.ETypeRC4HMAC}
	}
	var out []int
	for _, name := range strings.Split(c.etype, ",") {
		if e, ok := krb.ETypeFromName(strings.TrimSpace(name)); ok {
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return []int{krb.ETypeRC4HMAC}
	}
	return out
}

func (c *common) writer() (io.Writer, func(), error) {
	if c.out == "" {
		return os.Stdout, func() {}, nil
	}
	f, err := os.Create(c.out)
	if err != nil {
		return nil, nil, err
	}
	return f, func() { f.Close() }, nil
}

func (c *common) validate() error {
	if c.domain == "" {
		return fmt.Errorf("a domain is required (-d)")
	}
	return nil
}

func accounts(userFile, user string) ([]string, error) {
	var users []string
	if userFile != "" {
		lines, err := input.Lines(userFile)
		if err != nil {
			return nil, err
		}
		users = append(users, lines...)
	}
	if user != "" {
		users = append(users, user)
	}
	users = input.Dedup(users)
	if len(users) == 0 {
		return nil, fmt.Errorf("no accounts given (-U or -u)")
	}
	return users, nil
}

func passwords(passFile, pass string) ([]string, error) {
	var list []string
	if passFile != "" {
		lines, err := input.Lines(passFile)
		if err != nil {
			return nil, err
		}
		list = append(list, lines...)
	}
	if pass != "" {
		list = append(list, pass)
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("no passwords given (-P or -p)")
	}
	return list, nil
}

func fail(format string, args ...any) int {
	fmt.Fprintf(os.Stderr, "hark: "+format+"\n", args...)
	return 1
}
