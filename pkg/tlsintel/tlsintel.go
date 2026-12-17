package tlsintel

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/darkcipher/silhouette/pkg/scanner"
)

type Analyzer struct {
	target  string
	timeout time.Duration
	verbose bool
}

type ctLogEntry struct {
	IssuerCAID     int    `json:"issuer_ca_id"`
	IssuerName     string `json:"issuer_name"`
	CommonName     string `json:"common_name"`
	NameValue      string `json:"name_value"`
	ID             int64  `json:"id"`
	EntryTimestamp string `json:"entry_timestamp"`
	NotBefore      string `json:"not_before"`
	NotAfter       string `json:"not_after"`
}

func New(target string, timeout time.Duration, verbose bool) *Analyzer {
	return &Analyzer{target: target, timeout: timeout, verbose: verbose}
}

func (a *Analyzer) Analyze(ctx context.Context) scanner.ModuleResult {
	start := time.Now()
	result := scanner.ModuleResult{Module: "tls"}

	parsed, err := url.Parse(a.target)
	if err != nil {
		result.Error = fmt.Sprintf("invalid URL: %v", err)
		result.Duration = time.Since(start).Seconds()
		return result
	}

	if parsed.Scheme != "https" {
		result.Findings = append(result.Findings, scanner.Finding{
			Category:   "tls",
			Name:       "No TLS",
			Value:      "Target is not HTTPS",
			Confidence: scanner.ConfCertain,
			Details:    "Target URL uses HTTP, skipping TLS analysis",
		})
		result.Duration = time.Since(start).Seconds()
		return result
	}

	host := parsed.Hostname()
	port := parsed.Port()
	if port == "" {
		port = "443"
	}

	certFindings := a.analyzeCertificate(ctx, host, port)
	result.Findings = append(result.Findings, certFindings...)

	ctFindings := a.queryCTLogs(ctx, host)
	result.Findings = append(result.Findings, ctFindings...)

	result.Duration = time.Since(start).Seconds()
	return result
}

func (a *Analyzer) analyzeCertificate(ctx context.Context, host, port string) []scanner.Finding {
	var findings []scanner.Finding

	dialer := &net.Dialer{Timeout: a.timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(host, port), &tls.Config{
		InsecureSkipVerify: true,
	})
	if err != nil {
		findings = append(findings, scanner.Finding{
			Category:   "tls",
			Name:       "Connection Failed",
			Value:      err.Error(),
			Confidence: scanner.ConfCertain,
		})
		return findings
	}
	defer conn.Close()

	state := conn.ConnectionState()

	findings = append(findings, scanner.Finding{
		Category:   "tls",
		Name:       "TLS Version",
		Value:      tlsVersionString(state.Version),
		Confidence: scanner.ConfCertain,
	})

	findings = append(findings, scanner.Finding{
		Category:   "tls",
		Name:       "Cipher Suite",
		Value:      tls.CipherSuiteName(state.CipherSuite),
		Confidence: scanner.ConfCertain,
	})

	if len(state.PeerCertificates) == 0 {
		findings = append(findings, scanner.Finding{
			Category:   "tls",
			Name:       "No Certificates",
			Confidence: scanner.ConfCertain,
			Details:    "Server presented no certificates",
		})
		return findings
	}

	cert := state.PeerCertificates[0]

	findings = append(findings, scanner.Finding{
		Category:   "tls",
		Name:       "Certificate Subject",
		Value:      cert.Subject.CommonName,
		Confidence: scanner.ConfCertain,
		Evidence:   []string{fmt.Sprintf("Organization: %s", strings.Join(cert.Subject.Organization, ", "))},
	})

	findings = append(findings, scanner.Finding{
		Category:   "tls",
		Name:       "Certificate Issuer",
		Value:      cert.Issuer.CommonName,
		Confidence: scanner.ConfCertain,
		Evidence:   []string{fmt.Sprintf("Organization: %s", strings.Join(cert.Issuer.Organization, ", "))},
	})

	fingerprint := sha256.Sum256(cert.Raw)
	findings = append(findings, scanner.Finding{
		Category:   "tls",
		Name:       "Certificate Fingerprint (SHA-256)",
		Value:      fmt.Sprintf("%x", fingerprint),
		Confidence: scanner.ConfCertain,
	})

	findings = append(findings, scanner.Finding{
		Category:   "tls",
		Name:       "Certificate Validity",
		Value:      fmt.Sprintf("%s to %s", cert.NotBefore.Format("2006-01-02"), cert.NotAfter.Format("2006-01-02")),
		Confidence: scanner.ConfCertain,
	})

	if time.Now().After(cert.NotAfter) {
		findings = append(findings, scanner.Finding{
			Category:   "tls_issue",
			Name:       "Certificate Expired",
			Value:      fmt.Sprintf("Expired on %s", cert.NotAfter.Format("2006-01-02")),
			Confidence: scanner.ConfCertain,
			Details:    "The server certificate has expired",
		})
	}

	daysUntilExpiry := int(time.Until(cert.NotAfter).Hours() / 24)
	if daysUntilExpiry > 0 && daysUntilExpiry < 30 {
		findings = append(findings, scanner.Finding{
			Category:   "tls_issue",
			Name:       "Certificate Expiring Soon",
			Value:      fmt.Sprintf("Expires in %d days", daysUntilExpiry),
			Confidence: scanner.ConfCertain,
		})
	}

	if cert.IsCA {
		findings = append(findings, scanner.Finding{
			Category:   "tls_issue",
			Name:       "Self-Signed / CA Certificate",
			Confidence: scanner.ConfHigh,
			Details:    "The leaf certificate has the CA flag set",
		})
	}

	if len(cert.DNSNames) > 0 {
		var relatedDomains []string
		baseDomain := extractBaseDomain(host)

		for _, san := range cert.DNSNames {
			sanBase := extractBaseDomain(san)
			if sanBase != baseDomain && san != host {
				relatedDomains = append(relatedDomains, san)
			}
		}

		findings = append(findings, scanner.Finding{
			Category:   "tls",
			Name:       "Subject Alternative Names",
			Value:      fmt.Sprintf("%d domains", len(cert.DNSNames)),
			Confidence: scanner.ConfCertain,
			Evidence:   cert.DNSNames,
		})

		if len(relatedDomains) > 0 {
			findings = append(findings, scanner.Finding{
				Category:   "tls_intel",
				Name:       "Related Domains (from SANs)",
				Value:      fmt.Sprintf("%d cross-domain SANs", len(relatedDomains)),
				Confidence: scanner.ConfHigh,
				Details:    "Domains on the same certificate often share infrastructure",
				Evidence:   relatedDomains,
			})
		}

		for _, san := range cert.DNSNames {
			lower := strings.ToLower(san)
			if strings.Contains(lower, "staging") || strings.Contains(lower, "stage") ||
				strings.Contains(lower, "dev.") || strings.Contains(lower, "test.") ||
				strings.Contains(lower, "internal") || strings.Contains(lower, "admin") ||
				strings.Contains(lower, "api-dev") || strings.Contains(lower, "preprod") {
				findings = append(findings, scanner.Finding{
					Category:   "tls_intel",
					Name:       "Internal/Dev Hostname in SAN",
					Value:      san,
					Confidence: scanner.ConfHigh,
					Details:    "Non-production hostname exposed in certificate SAN field",
				})
			}
		}
	}

	findings = append(findings, scanner.Finding{
		Category:   "tls",
		Name:       "Certificate Chain Length",
		Value:      fmt.Sprintf("%d certificates", len(state.PeerCertificates)),
		Confidence: scanner.ConfCertain,
	})

	keySize := 0
	switch pub := cert.PublicKey.(type) {
	case interface{ Size() int }:
		keySize = pub.Size() * 8
	}
	if keySize > 0 {
		findings = append(findings, scanner.Finding{
			Category:   "tls",
			Name:       "Public Key",
			Value:      fmt.Sprintf("%s %d-bit", cert.PublicKeyAlgorithm, keySize),
			Confidence: scanner.ConfCertain,
		})
		if keySize < 2048 && cert.PublicKeyAlgorithm.String() == "RSA" {
			findings = append(findings, scanner.Finding{
				Category:   "tls_issue",
				Name:       "Weak Key Size",
				Value:      fmt.Sprintf("RSA %d-bit (minimum 2048 recommended)", keySize),
				Confidence: scanner.ConfCertain,
			})
		}
	}

	if state.Version < tls.VersionTLS12 {
		findings = append(findings, scanner.Finding{
			Category:   "tls_issue",
			Name:       "Outdated TLS Version",
			Value:      tlsVersionString(state.Version),
			Confidence: scanner.ConfCertain,
			Details:    "TLS 1.2 or higher is recommended",
		})
	}

	return findings
}

func (a *Analyzer) queryCTLogs(ctx context.Context, host string) []scanner.Finding {
	var findings []scanner.Finding

	ctxTimeout, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	apiURL := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json&deduplicate=Y", url.QueryEscape(extractBaseDomain(host)))

	req, err := http.NewRequestWithContext(ctxTimeout, "GET", apiURL, nil)
	if err != nil {
		return findings
	}
	req.Header.Set("User-Agent", "silhouette/1.0")

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		findings = append(findings, scanner.Finding{
			Category:   "ct_logs",
			Name:       "CT Log Query",
			Value:      "Failed",
			Confidence: scanner.ConfLow,
			Details:    "Could not query Certificate Transparency logs (crt.sh may be unavailable)",
		})
		return findings
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil || resp.StatusCode != 200 {
		return findings
	}

	var entries []ctLogEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return findings
	}

	subdomains := make(map[string]bool)
	issuers := make(map[string]int)

	for _, entry := range entries {
		names := strings.Split(entry.NameValue, "\n")
		for _, name := range names {
			name = strings.TrimSpace(strings.ToLower(name))
			if name != "" && name != "*."+extractBaseDomain(host) {
				subdomains[name] = true
			}
		}
		issuers[entry.IssuerName]++
	}

	subList := make([]string, 0, len(subdomains))
	for sub := range subdomains {
		subList = append(subList, sub)
	}

	if len(subList) > 0 {
		display := subList
		if len(display) > 50 {
			display = display[:50]
		}
		findings = append(findings, scanner.Finding{
			Category:   "ct_logs",
			Name:       "Subdomains from CT Logs",
			Value:      fmt.Sprintf("%d unique hostnames found", len(subList)),
			Confidence: scanner.ConfCertain,
			Details:    "Hostnames discovered via Certificate Transparency logs",
			Evidence:   display,
		})
	}

	for issuer, count := range issuers {
		findings = append(findings, scanner.Finding{
			Category:   "ct_logs",
			Name:       "Certificate Issuer History",
			Value:      fmt.Sprintf("%s (%d certs)", issuer, count),
			Confidence: scanner.ConfCertain,
		})
	}

	for sub := range subdomains {
		lower := strings.ToLower(sub)
		if strings.Contains(lower, "staging") || strings.Contains(lower, "dev.") ||
			strings.Contains(lower, "test.") || strings.Contains(lower, "internal") ||
			strings.Contains(lower, "admin.") || strings.Contains(lower, "vpn.") ||
			strings.Contains(lower, "jenkins") || strings.Contains(lower, "gitlab") ||
			strings.Contains(lower, "jira") || strings.Contains(lower, "grafana") {
			findings = append(findings, scanner.Finding{
				Category:   "ct_intel",
				Name:       "Interesting Subdomain",
				Value:      sub,
				Confidence: scanner.ConfHigh,
				Details:    "Potentially sensitive subdomain discovered via CT logs",
			})
		}
	}

	return findings
}

func tlsVersionString(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("Unknown (0x%04x)", v)
	}
}

func extractBaseDomain(host string) string {
	host = strings.TrimPrefix(host, "*.")
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}
	return strings.Join(parts[len(parts)-2:], ".")
}
