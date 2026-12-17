# Silhouette

**Infrastructure Fingerprinting & Security Profiling Tool**

Silhouette builds a complete security profile of a target's infrastructure from a single URL. It identifies WAFs, CDNs, reverse proxies, technology stacks, TLS configurations, and firewall rules — all in one focused scan.

Designed for penetration testers, red teamers, and security auditors.

## Features

### WAF Detection & Fingerprinting
- Passive detection through response headers, cookies, and body patterns
- Active detection via differential response analysis with categorized payloads
- Identifies 20+ WAF vendors: Cloudflare, AWS WAF, Akamai, Imperva, ModSecurity, F5 BIG-IP, Sucuri, Fortinet, Barracuda, and more
- Coverage gap analysis — shows which attack categories bypass the WAF

### CDN / Reverse Proxy Detection
- Header-based CDN identification (15+ providers)
- DNS CNAME chain analysis
- Proxy layer detection via `Via` headers
- Cache behavior analysis

### TLS Intelligence
- Full certificate chain analysis
- Subject Alternative Name (SAN) extraction — discovers related domains
- Certificate Transparency log mining via crt.sh
- Identifies internal/dev/staging hostnames leaked in certificates
- TLS version and cipher suite assessment
- Certificate misconfiguration detection (expired, weak keys, self-signed)

### Technology Stack Profiling
- Web server identification and version extraction
- Language/runtime detection (PHP, Python, Node.js, Java, .NET)
- Framework and CMS detection (WordPress, Drupal, Laravel, Django, Next.js, etc.)
- API gateway identification (Kong, AWS API Gateway, Envoy, Traefik)
- Security header scoring (A-F grade)
- Sensitive path discovery (.git, .env, server-status, actuator, etc.)

### Firewall Rule Inference
- HTTP method filtering detection
- Sensitive path blocking analysis
- Header-based filtering (X-Forwarded-For, Host header, Origin)
- User-Agent filtering (security tool signatures)
- Content-type filtering
- Overall filtering posture assessment

## Installation

### From Source

```bash
git clone https://github.com/darkcipher/silhouette.git
cd silhouette
make build
sudo make install
```

### Kali Linux Quick Install

```bash
git clone https://github.com/darkcipher/silhouette.git
cd silhouette
chmod +x scripts/install-kali.sh
./scripts/install-kali.sh
```

### Pre-built Binaries

```bash
# Build for all platforms
make build-all
```

## Usage

### Basic Scan

```bash
silhouette -t https://example.com
```

### JSON Output

```bash
silhouette -t https://example.com -o json -f report.json
```

### Select Specific Modules

```bash
# WAF and TLS only
silhouette -t https://example.com -m waf,tls

# Stack profiling only
silhouette -t https://example.com -m stack
```

### Through a Proxy (Burp Suite)

```bash
silhouette -t https://example.com --proxy http://127.0.0.1:8080 -k
```

### Custom User-Agent

```bash
silhouette -t https://example.com -A "Googlebot/2.1"
```

### Rate Limited Scan

```bash
silhouette -t https://example.com --rate-limit 500
```

## All Options

```
Flags:
  -t, --target string       Target URL (required)
  -m, --modules string      Modules: all,waf,cdn,tls,stack,firewall (default "all")
  -o, --output string       Output format: text, json (default "text")
  -f, --file string         Write output to file
  -A, --user-agent string   User-Agent string
      --proxy string        HTTP/SOCKS proxy URL
  -k, --insecure            Skip TLS certificate verification
      --timeout int         Request timeout in seconds (default 10)
      --threads int         Concurrent module threads (default 5)
      --rate-limit int      Min milliseconds between requests (default 100)
  -v, --verbose             Verbose output
  -q, --quiet               Quiet mode
  -h, --help                Help
```

## Example Output

```
  ╔═══════════════════════════════════════════════════╗
  ║          SILHOUETTE — Scan Results                ║
  ╚═══════════════════════════════════════════════════╝

  ── Target Information ──────────────────────────────
   Target   : https://example.com
   IP       : 93.184.216.34
   Duration : 12.45 seconds
   Requests : 47

  ── Quick Summary ──────────────────────────────────
   WAF       : Cloudflare
   CDN       : Cloudflare
   Server    : cloudflare
   TLS       : TLS 1.3
   Findings  : 34

  ── WAF ────────────────────────────────────────────
   ● Cloudflare: Detected (Passive) [Certain]
     Header server: cloudflare
     ‣ Header cf-ray: 8a1b2c3d4e5f-LAX
   ● Active Blocking Detected: 8/10 payloads blocked [Certain]
     Blocked payload types: SQLi Basic, SQLi UNION, XSS Basic, ...
   ● WAF Coverage Gap: 2 payload types not blocked [Medium]
     Unblocked categories: LDAP Injection, SSRF Probe

  ── TLS ────────────────────────────────────────────
   ● TLS Version: TLS 1.3 [Certain]
   ● Certificate Subject: example.com [Certain]
   ● Subdomains from CT Logs: 23 unique hostnames found [Certain]
   ...
```

## Modules

| Module     | Description                                      |
|------------|--------------------------------------------------|
| `waf`      | WAF detection, fingerprinting, coverage analysis |
| `cdn`      | CDN and reverse proxy identification             |
| `tls`      | Certificate and TLS configuration intelligence   |
| `stack`    | Technology stack and security header profiling    |
| `firewall` | Firewall rule inference and gap analysis         |

## Legal Disclaimer

This tool is intended for authorized security testing and research only. Always obtain proper authorization before scanning any target. The authors are not responsible for any misuse of this tool.

## License

MIT License — see [LICENSE](LICENSE) for details.
