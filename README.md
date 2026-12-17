# Silhouette

**Advanced infrastructure fingerprinting and security profiling tool**

[![Go Version](https://img.shields.io/badge/Go-1.21+-00ADD8?style=flat&logo=go)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/sahachamod/Silhouette?style=flat)](https://github.com/sahachamod/Silhouette/releases)

## About

Silhouette builds a complete security profile of a target's infrastructure from a single URL. It combines 13 specialized modules covering WAF detection, CDN fingerprinting, technology stack profiling, WAF bypass testing with 135+ encoded variants, origin IP discovery behind CDN/WAF, and more. Written in Go for speed and single-binary portability.

Designed for penetration testers, red teamers, and security auditors.

## Features

| Module | Description |
|--------|-------------|
| `waf` | WAF detection and fingerprinting (Cloudflare, AWS WAF, Akamai, ModSecurity, Sucuri, etc.) |
| `cdn` | CDN and reverse proxy identification |
| `tls` | TLS certificate and configuration intelligence |
| `stack` | Technology stack detection with SPA-aware false positive elimination |
| `firewall` | Firewall rule inference and gap analysis |
| `bypass` | WAF bypass engine with 135+ encoded variants across 12 attack categories |
| `jsintel` | JavaScript source intelligence extraction |
| `dns` | DNS record analysis and email security audit |
| `cloud` | Cloud provider and region detection |
| `cors` | CORS misconfiguration testing |
| `portscan` | TCP port scanning (60 common + extended ports) |
| `subdomain` | Subdomain enumeration via CT logs and brute force |
| `origin` | Real origin IP discovery behind CDN/WAF (MX, SPF, cert matching, CrimeFlare, Shodan/Censys) |

## Installation

### From source

```bash
git clone https://github.com/sahachamod/Silhouette.git
cd Silhouette
go build -o silhouette .
sudo mv silhouette /usr/local/bin/
```

### With go install

```bash
go install github.com/sahachamod/Silhouette@latest
```

### Install man page (optional)

```bash
sudo install -m 644 silhouette.1 /usr/share/man/man1/
```

## Usage

```bash
# Full scan (all 13 modules)
silhouette -t https://example.com

# Run specific modules
silhouette -t https://example.com -m waf,bypass,origin

# Origin discovery with Shodan API key
silhouette -t https://example.com -m origin --shodan-key YOUR_KEY

# Save results to file
silhouette -t https://example.com -o json -f results.json
silhouette -t https://example.com -o html -f report.html

# Route through a proxy (e.g. Burp Suite)
silhouette -t https://example.com --proxy http://127.0.0.1:8080

# Custom rate limiting (ms between requests)
silhouette -t https://example.com --rate-limit 200

# Skip TLS verification
silhouette -t https://example.com -k
```

## Flags

| Flag | Default | Description |
|------|---------|-------------|
| `-t, --target` | *(required)* | Target URL |
| `-m, --modules` | `all` | Modules to run (comma-separated) |
| `-o, --output` | `text` | Output format: `text`, `json`, `html` |
| `-f, --file` | &mdash; | Save output to file |
| `-v, --verbose` | `false` | Verbose output |
| `-q, --quiet` | `false` | Quiet mode (minimal output) |
| `-A, --user-agent` | Chrome UA | Custom User-Agent string |
| `--proxy` | &mdash; | HTTP/SOCKS proxy URL |
| `-k, --insecure` | `false` | Skip TLS certificate verification |
| `--timeout` | `15` | Request timeout in seconds |
| `--threads` | `5` | Maximum concurrent module threads |
| `--rate-limit` | `100` | Minimum milliseconds between requests |
| `--shodan-key` | &mdash; | Shodan API key (origin module) |
| `--censys-id` | &mdash; | Censys API ID (origin module) |
| `--censys-secret` | &mdash; | Censys API secret (origin module) |

## WAF Bypass Engine

The bypass module tests **25 base payloads** across 12 attack categories, then generates **135+ encoded variants** against any payload the WAF blocks, plus **20 header-based bypass techniques**.

**Attack categories:** SQLi, XSS, LFI, RCE, XXE, SSRF, SSTI, NoSQLi, CRLF, LDAP Injection, Open Redirect, Log4j/ShellShock

**Encoding techniques:**

- URL encoding, double-URL encoding, triple-URL encoding
- Unicode (`%uXXXX`), hex encoding, HTML entity (hex and decimal)
- Overlong UTF-8, UTF-16 encoding
- Case mixing, inline SQL comments, MySQL version comments
- Whitespace substitution (tab, LF, CR, vertical tab, form feed, NBSP)
- Null byte injection, HTTP Parameter Pollution (HPP)
- JavaScript obfuscation (fromCharCode, atob, Function constructor, template literals)
- Shell tricks (IFS, brace expansion, printf hex, base64 decode, rev)

**Header bypasses:** IP spoofing (8 headers), URL rewrite (3 techniques), method override, content-type mismatch, transfer-encoding tricks.

## Origin IP Discovery

The origin module uses a multi-technique pipeline to uncover the real server IP behind a CDN or WAF:

1. **MX record analysis** &mdash; mail servers often share hosting with the web server
2. **SPF record parsing** &mdash; extracts IP ranges from SPF `ip4:` directives
3. **Subdomain enumeration** &mdash; resolves subdomains that may bypass CDN
4. **HTTP header leaks** &mdash; checks for origin IP in response headers
5. **Direct connection** &mdash; connects to the resolved IP with the Host header set
6. **TLS certificate matching** &mdash; verifies candidate IPs serve the correct certificate
7. **Sibling IP scanning** &mdash; checks adjacent IPs in the same /24 subnet
8. **CrimeFlare lookup** &mdash; queries leaked Cloudflare origin databases
9. **Favicon hash (MurmurHash3)** &mdash; generates Shodan `http.favicon.hash` search query
10. **Certificate fingerprint (SHA-256)** &mdash; generates Censys/Shodan cert search query
11. **Hosting provider range scan** &mdash; NS-based provider detection + crt.sh cross-reference
12. **Shodan API search** &mdash; SSL cert CN and favicon hash search (requires `--shodan-key`)
13. **Censys API search** &mdash; authenticated certificate search (requires `--censys-id` and `--censys-secret`)

## Output Formats

| Format | Description |
|--------|-------------|
| `text` | Colored terminal output with box-drawing layout and severity grouping |
| `json` | Machine-readable structured output for scripting and tool integration |
| `html` | Dark-themed standalone HTML report for sharing and archiving |

## Environment Variables

| Variable | Description |
|----------|-------------|
| `SHODAN_API_KEY` | Shodan API key (alternative to `--shodan-key`) |
| `CENSYS_API_ID` | Censys API ID (alternative to `--censys-id`) |
| `CENSYS_API_SECRET` | Censys API secret (alternative to `--censys-secret`) |

## Legal Disclaimer

This tool is intended for **authorized penetration testing and security research only**. Always obtain proper authorization before scanning any target. Unauthorized scanning may violate applicable laws. The authors are not responsible for misuse of this tool.

## License

MIT License &mdash; Copyright (c) 2026 Sahan Chamod

See [LICENSE](LICENSE) for the full text.

## Author

**Sahan Chamod** &mdash; [@sahachamod](https://github.com/sahachamod)
