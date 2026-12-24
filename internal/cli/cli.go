package cli

import (
	"fmt"
	"os"

	"github.com/fecailabs/hark/internal/banner"
)

const version = "0.1.0"

const usage = `usage: hark <mode> [options]

modes:
  userenum   discover valid domain accounts through Kerberos pre-auth
  spray      test one password against many accounts
  brute      test many passwords against one or more accounts

run "hark <mode> -h" for the options of a mode

common options:
  -d, --domain <REALM>   Kerberos realm / AD domain
      --dc <HOST>        key distribution center host or address
  -o <FILE>              write results to a file
  -json                  write results as JSON
  -nc                    disable coloured output
  -q                     suppress the banner
  -version               print the version and exit
`

func Run(args []string) int {
	color := true
	quiet := false
	rest := make([]string, 0, len(args))
	for _, a := range args {
		switch a {
		case "-nc", "--no-color":
			color = false
		case "-q", "--quiet":
			quiet = true
		case "-version", "--version":
			fmt.Println(version)
			return 0
		default:
			rest = append(rest, a)
		}
	}
	if !quiet {
		fmt.Fprint(os.Stderr, banner.Render(version, color))
		fmt.Fprintln(os.Stderr)
	}
	if len(rest) == 0 || rest[0] == "-h" || rest[0] == "--help" {
		fmt.Fprint(os.Stderr, usage)
		if len(rest) == 0 {
			return 2
		}
		return 0
	}
	fmt.Fprintf(os.Stderr, "hark: unknown mode %q\n", rest[0])
	fmt.Fprint(os.Stderr, usage)
	return 2
}
