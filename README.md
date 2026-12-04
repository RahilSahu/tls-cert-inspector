# TLS Certificate Inspector
![tests](https://github.com/RahilSahu/tls-cert-inspector/actions/workflows/tests.yml/badge.svg)

A small, zero-dependency Python tool that connects to a host, completes
a TLS handshake, and reports the certificate details that matter in a
security review: expiry, issuer, subject, SANs, TLS version, and common
problems.

## What it flags

- Expired certificates, and certificates that are not valid yet
- Certificates expiring within 30 days
- Self-signed certificates (subject equals issuer)
- Verification failures, for example a hostname mismatch, with the
  underlying reason, while still describing the certificate presented
- Obsolete TLS versions (TLS 1.0 or 1.1)
- Certificates with no Subject Alternative Names
- Certificates that do not cover the host you asked for: the SANs are
  checked against the requested hostname using RFC 6125 rules, so a
  wildcard that only matches one label (`*.example.com` does not cover
  `example.com` or `a.b.example.com`) is caught even when the chain
  itself verifies

## Installation

There is nothing to install. Clone the repository and run the script
with Python 3.9 or newer:

```bash
git clone https://github.com/RahilSahu/tls-cert-inspector.git
cd tls-cert-inspector
```

The tool uses only the Python standard library, so there are no
third-party packages to add and no virtual environment to manage.

## Usage

```bash
python3 tls_inspect.py example.com
python3 tls_inspect.py example.com:8443
python3 tls_inspect.py 203.0.113.10 --server-name example.com --json
```

The expiry warning fires when a certificate has 30 days or fewer
left. Use `--warn-days` to change that horizon, for example to get a
90-day heads-up on a fleet you only review quarterly:

```bash
python3 tls_inspect.py example.com --warn-days 90
```

Example output:

```text
Host:           example.com:443
TLS version:    TLSv1.3
Subject:        commonName=example.com
Issuer:         organizationName=Example CA, commonName=Example CA Root
Expires:        2026-12-31 (213 days left)
SANs (2):       example.com, www.example.com
No problems found.
```

Exit code is 1 when a problem is found, which makes it easy to drop
into a monitoring script that alerts before a certificate expires.

## Requirements

Python 3.9 or newer. No packages to install.

## Tests

```bash
python3 -m unittest discover -s tests
```

## Responsible use

Only inspect hosts you own or are authorised to test. The tool performs
one normal TLS handshake, the same as a browser connecting to the site.

## Output

Plain text by default: host and port, TLS version, subject, issuer,
expiry date with the number of days left, the SAN list, and either
the list of problems found or a clear no-problems line, as in the
example above. With `--json`, the same report is printed as a JSON
object.

## Project structure

```text
tls_inspect.py               the tool itself, one self-contained file
tests/test_tls_inspect.py    offline unit tests, run in CI on every push
CONTRIBUTING.md              how to propose a change
SECURITY.md                  how to report a security issue in this tool
LICENSE                      MIT license
```

## Development

The ground rules live in CONTRIBUTING.md: Python 3.9 or newer,
standard library only (pull requests must not add dependencies), all
tests passing, and new behaviour covered by new tests. The same test
command runs in GitHub Actions on every push and pull request through
`.github/workflows/tests.yml`, on Python 3.12. To report a security
issue in the tool itself, follow SECURITY.md instead of opening a
public issue.

## Author

Rahil Sahu, Penetration Tester and Application Security Engineer.

- GitHub: [@RahilSahu](https://github.com/RahilSahu)
- Portfolio: https://rahilsahu-portfolio.netlify.app

## License

MIT, see LICENSE.
