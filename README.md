# hark

```
    __               __
   / /_  ____ ______/ /__
  / __ \/ __ `/ ___/ //_/
 / / / / /_/ / /  / ,<
/_/ /_/\__,_/_/   /_/|_|

                   github.com/fecailabs
```

hark is a fast Kerberos pre-authentication tool for Active Directory. It asks a domain
controller who exists and who does not, then tests passwords against the accounts it
finds, reading the truth from the KDC's own error codes rather than from a login prompt.
It enumerates valid accounts without touching a single password, sprays one password
across many accounts, and brute forces passwords against a chosen account. Written in Go
with no third party dependencies, it ships as one static binary and speaks Kerberos on the
wire itself.

## Installation

Requires Go 1.23 or newer.

```bash
git clone https://github.com/fecailabs/hark
cd hark
go build -o hark .
```

Or:

```bash
go install github.com/fecailabs/hark@latest
```

## Usage

Enumerate valid accounts from a user list, with no authentication attempt:

```bash
hark userenum -d corp.local --dc 10.0.0.10 -U users.txt
```

Spray a single password across every account, slowly, to stay under lockout:

```bash
hark spray -d corp.local --dc dc01.corp.local -U users.txt -p 'Autumn2026!' --delay 2s
```

Brute force a password list against one account:

```bash
hark brute -d corp.local --dc 10.0.0.10 -u svc-sql -P passwords.txt
```

Enumerate, then write the hits as JSON to a file:

```bash
hark userenum -d corp.local --dc 10.0.0.10 -U users.txt -json -o valid.json
```

## Options

| Option | Description |
|--------|-------------|
| `-d, --domain <REALM>` | Kerberos realm or AD domain, such as `corp.local` |
| `--dc <HOST>` | Key distribution center host or address (default: resolve from the realm) |
| `-U <FILE>` | Read account names from a file, one per line |
| `-u <NAME>` | A single account name |
| `-P <FILE>` | Read passwords from a file, one per line |
| `-p <PASS>` | A single password |
| `-c <N>` | Concurrent attempts (default: 10) |
| `-t <MS>` | Network timeout in milliseconds (default: 5000) |
| `--delay <D>` | Pause between attempts per worker, such as `2s` |
| `--safe <N>` | Stop testing an account after N failures to avoid lockout |
| `-e <ETYPE>` | Encryption type: `rc4`, `aes128` or `aes256`. In spray and brute this selects the pre-authentication cipher (default: `rc4`); in userenum it sets the requested types |
| `--salt <SALT>` | Override the AES string-to-key salt (default: realm in upper case followed by the account name) |
| `--continue` | In spray and brute, keep going after the first valid pair |
| `-json` | Write results as JSON |
| `-o <FILE>` | Write output to a file |
| `-nc` | Disable coloured output |
| `-q` | Suppress the banner |
| `-version` | Print the version and exit |

## How it works

Every mode sends an unauthenticated AS-REQ to the KDC and reads the reply.

In `userenum` the request carries no pre-authentication. A reply of
`KDC_ERR_PREAUTH_REQUIRED` means the account exists; `KDC_ERR_C_PRINCIPAL_UNKNOWN` means it
does not. An account that answers with a full AS-REP needs no pre-authentication at all and
is reported as roastable, since its ticket can be cracked offline.

In `spray` and `brute` the request carries an encrypted timestamp. An AS-REP means the
password is correct; `KDC_ERR_PREAUTH_FAILED` means the account exists but the password is
wrong; `KDC_ERR_CLIENT_REVOKED` means the account is locked or disabled. No session is ever
opened, so the attempts do not appear as interactive logons.

The timestamp is encrypted with the selected type. `rc4` keys from the NT hash and needs no
salt. `aes128` and `aes256` derive the key from the password and a salt; the salt defaults to
the upper-case realm followed by the account name, which matches a standard directory, and
`--salt` overrides it for accounts that use a different one.

Work is spread across accounts up to the concurrency limit, but attempts against a single
account always run one at a time, in order, so the `--safe` lockout guard and the stop on
lockout stay meaningful. Each run ends with a one-line summary on standard error; results on
standard output stay clean for piping or `-o`.

## Correctness

The wire format and cryptography are pinned against known-answer vectors in the test suite:

- RC4-HMAC pre-authentication output is verified for key usages 1, 3 and 23, covering the
  Microsoft key-usage translation.
- AES128 and AES256 pre-authentication output, including the n-fold, PBKDF2 string-to-key and
  AES-CTS steps, is verified byte for byte, and the AES key derivation is matched against the
  RFC 3962 Appendix B test values.
- The full `PA-ENC-TIMESTAMP` structure is matched byte for byte for every type.
- A generated AS-REQ round-trips through an independent ASN.1 decoder, and `KRB-ERROR` and
  AS-REP messages are parsed and classified correctly.

MD4 and NTLM are checked against the RFC 1320 and published NT-hash vectors, HMAC-MD5 against
RFC 2202, n-fold against RFC 3961, and PBKDF2 against RFC 6070. End-to-end tests drive the
full path, including AES pre-authentication, over a local TCP socket, and the suite passes
under the race detector.

## Legal notice

hark is intended for authorised security testing and educational use only. Kerberos
pre-authentication failures and account lockouts are recorded by the domain controller. Do
not use hark against any domain you do not own or do not have explicit written permission
to test. Unauthorised use may be illegal in your jurisdiction.

## License

MIT. See [LICENSE](LICENSE).
