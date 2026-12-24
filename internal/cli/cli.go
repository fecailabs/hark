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
  -U <FILE>              read account names from a file
  -u <NAME>              a single account name
  -P <FILE>              read passwords from a file
  -p <PASS>              a single password
  -c <N>                 concurrent attempts (default 10)
  -t <MS>                network timeout in milliseconds (default 5000)
  --delay <D>            pause between attempts per worker
  -e <ETYPE>             preferred encryption type: rc4, aes128, aes256
  -json                  write results as JSON
  -o <FILE>              write output to a file
  -nc                    disable coloured output
  -q                     suppress the banner
  -version               print the version and exit
`

func Run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, banner.Render(version, true))
		fmt.Fprintln(os.Stderr)
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	switch args[0] {
	case "-version", "--version":
		fmt.Println(version)
		return 0
	case "-h", "--help", "help":
		fmt.Fprint(os.Stderr, banner.Render(version, true))
		fmt.Fprintln(os.Stderr)
		fmt.Fprint(os.Stderr, usage)
		return 0
	case "userenum":
		return userenum(args[1:])
	case "spray":
		return spray(args[1:])
	case "brute":
		return brute(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "hark: unknown mode %q\n\n", args[0])
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
}
