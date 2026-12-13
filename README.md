# anaro0txrecon

[![tests](https://github.com/anaro0t/anaro0txrecon/actions/workflows/tests.yml/badge.svg)](https://github.com/anaro0t/anaro0txrecon/actions/workflows/tests.yml)

Async recon toolkit for the command line — **stdlib only**, no third-party dependencies.

```
    ⟢ anaro0txrecon
    dns · subdomains · ports · http · whois · wayback · certs
```

| module | what it does |
| --- | --- |
| `dns` | A, AAAA, NS, MX, TXT, CNAME, SOA, CAA records via a built-in DNS client |
| `subdomains` | wordlist brute-force (305 names) + optional crt.sh passive names, with wildcard detection |
| `ports` | async TCP connect scan with service names and banner grabbing |
| `http` | status, title, server, tech fingerprints, redirect chain and TLS cert dates |
| `whois` | registration data over TCP/43 (IANA `refer:` discovery) + ASN / org via Team Cymru DNS |
| `wayback` | historical URLs from the Wayback Machine CDX API |
| `certs` | subdomains from Certificate Transparency via crt.sh, optional DNS verification |
| `scan` | runs dns, whois, subdomains, ports and http in one pass (dns/whois/subdomains start together) |

## Install

From GitHub:

```powershell
python -m pip install "git+https://github.com/anaro0t/anaro0txrecon.git"
anaro0txrecon --version
```

Pinned to the latest release:

```powershell
python -m pip install "git+https://github.com/anaro0t/anaro0txrecon.git@v0.1.2"
```

For development, install the local checkout in editable mode:

```powershell
cd "C:\Users\anany\Documents\Default Project"
python -m pip install -e .
```

No dependencies are downloaded. If the `Scripts` folder is not on your `PATH`, either add it or run:

```powershell
python -m anaro0txrecon --help
```

## Usage

```
anaro0txrecon COMMAND TARGET [options]
```

A bare target is treated as `scan`:

```powershell
anaro0txrecon example.com                     # full scan
anaro0txrecon scan example.com --ports top100 --max-hosts 40
```

### Commands

```powershell
anaro0txrecon dns example.com
anaro0txrecon subdomains example.com --passive          # + crt.sh names
anaro0txrecon subdomains example.com --wordlist names.txt --concurrency 100
anaro0txrecon ports example.com --ports 1-1024 --no-banner
anaro0txrecon ports example.com --ports full              # 1-65535 (slow)
anaro0txrecon http example.com --max-hosts 50 --follow
anaro0txrecon whois example.com --raw
anaro0txrecon wayback example.com --limit 500
anaro0txrecon certs example.com --verify
```

### Common options

| flag | default | meaning |
| --- | --- | --- |
| `--timeout SEC` | `3.0` | per-operation network timeout |
| `--concurrency N` | `50` | parallel tasks |
| `--resolver LIST` | `1.1.1.1,8.8.8.8` | DNS servers, or `system` (OS resolver for A/AAAA; other record types still use public DNS) |
| `--json` | off | print only machine-readable JSON |
| `-o FILE` | — | write the JSON result to a file |
| `--no-color` | auto | disable ANSI colors (auto-off when piped) |
| `-v`, `--verbose` | off | extra detail |

### JSON output

Every command returns one object; `-o report.json` writes it and `--json` prints it:

```powershell
anaro0txrecon scan example.com --json -o report.json
```

```json
{
  "target": "example.com",
  "dns": { "A": ["..."], "MX": ["0 ."], "TXT": ["..."] },
  "whois": { "domain": { "registrar": "...", "expires": "..." }, "asn": [] },
  "subdomains": { "wildcard": [], "found": [{ "host": "www.example.com", "ips": ["..."], "source": "bruteforce" }] },
  "ports": { "open": [{ "ip": "...", "port": 443, "service": "https", "banner": "" }] },
  "http": { "results": [{ "url": "https://example.com/", "status": 200, "title": "Example Domain", "tech": ["cloudflare"] }] }
}
```

## How it works

* `anaro0txrecon/net.py` implements the DNS wire protocol over UDP with a TCP fallback on truncation, follows CNAME chains, reads Team Cymru TXT records, speaks raw HTTP/1.1 over `asyncio` (including chunked bodies), and reads TLS certificate fields from DER.
* Every scan is fully async with a semaphore cap; DNS, WHOIS and subdomain enumeration run concurrently, so a full run on a mid-sized domain takes a few seconds.
* Wildcard DNS is detected with three random labels; candidates that only resolve to the wildcard address set are hidden (use `--show-wildcard` to keep them).
* Certificate and Wayback results are filtered/limited so noisy third-party SANs and huge archives stay manageable.
* Terminal output strips control characters from server-controlled data (banners, titles, DNS records, archived URLs) so a hostile host cannot inject escape sequences.

## Tests

```powershell
python -m unittest discover -s tests -v
```

The tests are fully offline (DNS packet codec, chunked-body decoding, HTTP parser, localhost redirects, port spec parser, target normalisation incl. IDN/IPv6, wordlist, output sanitising).

## Notes

* WHOIS servers rate-limit. Expect occasional `query failed` lines and slow responses.
* The Wayback CDX API can take up to a minute for heavily archived domains; `wayback` retries once and times out at 90s per attempt.
* TLS details are best-effort: the certificate is parsed with a small DER heuristic, without `cryptography`.
* HTTPS probing deliberately does **not** validate certificates (`CERT_NONE`). A `200` proves the port speaks HTTP/TLS, not that the chain is trusted.

## Legal

Only run this against systems you own or have explicit written permission to test. Unauthorized scanning may be illegal in your jurisdiction. You are responsible for your traffic.

MIT licensed.
