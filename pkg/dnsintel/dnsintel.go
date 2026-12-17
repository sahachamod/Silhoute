package dnsintel

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/darkcipher/silhouette/pkg/scanner"
)

type Analyzer struct {
	target  string
	verbose bool
}

func New(target string, verbose bool) *Analyzer {
	return &Analyzer{target: target, verbose: verbose}
}

func (a *Analyzer) Analyze(ctx context.Context) scanner.ModuleResult {
	start := time.Now()
	result := scanner.ModuleResult{Module: "dns"}

	parsed, err := url.Parse(a.target)
	if err != nil {
		result.Error = fmt.Sprintf("invalid URL: %v", err)
		result.Duration = time.Since(start).Seconds()
		return result
	}

	host := parsed.Hostname()

	result.Findings = append(result.Findings, a.resolveRecords(host)...)
	result.Findings = append(result.Findings, a.analyzeMX(host)...)
	result.Findings = append(result.Findings, a.analyzeNS(host)...)
	result.Findings = append(result.Findings, a.analyzeTXT(host)...)
	result.Findings = append(result.Findings, a.analyzeCNAME(host)...)
	result.Findings = append(result.Findings, a.reverseResolve(host)...)
	result.Findings = append(result.Findings, a.checkZoneTransfer(host)...)

	result.Duration = time.Since(start).Seconds()
	return result
}

func (a *Analyzer) resolveRecords(host string) []scanner.Finding {
	var findings []scanner.Finding

	ips, err := net.LookupHost(host)
	if err != nil {
		findings = append(findings, scanner.Finding{
			Category:   "dns",
			Name:       "DNS Resolution Failed",
			Value:      err.Error(),
			Confidence: scanner.ConfCertain,
		})
		return findings
	}

	var v4, v6 []string
	for _, ip := range ips {
		if strings.Contains(ip, ":") {
			v6 = append(v6, ip)
		} else {
			v4 = append(v4, ip)
		}
	}

	if len(v4) > 0 {
		findings = append(findings, scanner.Finding{
			Category:   "dns",
			Name:       "A Records (IPv4)",
			Value:      fmt.Sprintf("%d addresses", len(v4)),
			Confidence: scanner.ConfCertain,
			Evidence:   v4,
		})

		if len(v4) > 1 {
			findings = append(findings, scanner.Finding{
				Category:   "dns_intel",
				Name:       "Multiple A Records",
				Value:      fmt.Sprintf("%d IPs", len(v4)),
				Confidence: scanner.ConfHigh,
				Details:    "Multiple A records suggest load balancing or CDN",
			})
		}
	}

	if len(v6) > 0 {
		findings = append(findings, scanner.Finding{
			Category:   "dns",
			Name:       "AAAA Records (IPv6)",
			Value:      fmt.Sprintf("%d addresses", len(v6)),
			Confidence: scanner.ConfCertain,
			Evidence:   v6,
		})
	}

	return findings
}

func (a *Analyzer) analyzeMX(host string) []scanner.Finding {
	var findings []scanner.Finding

	baseDomain := extractBaseDomain(host)

	mxRecords, err := net.LookupMX(baseDomain)
	if err != nil || len(mxRecords) == 0 {
		return findings
	}

	var mxList []string
	var provider string
	for _, mx := range mxRecords {
		mxHost := strings.TrimSuffix(mx.Host, ".")
		mxList = append(mxList, fmt.Sprintf("%s (priority: %d)", mxHost, mx.Pref))

		lower := strings.ToLower(mxHost)
		switch {
		case strings.Contains(lower, "google") || strings.Contains(lower, "gmail"):
			provider = "Google Workspace"
		case strings.Contains(lower, "outlook") || strings.Contains(lower, "microsoft"):
			provider = "Microsoft 365"
		case strings.Contains(lower, "protonmail") || strings.Contains(lower, "proton"):
			provider = "ProtonMail"
		case strings.Contains(lower, "zoho"):
			provider = "Zoho Mail"
		case strings.Contains(lower, "mimecast"):
			provider = "Mimecast"
		case strings.Contains(lower, "barracuda"):
			provider = "Barracuda Email Security"
		case strings.Contains(lower, "pphosted") || strings.Contains(lower, "proofpoint"):
			provider = "Proofpoint"
		}
	}

	findings = append(findings, scanner.Finding{
		Category:   "dns",
		Name:       "MX Records",
		Value:      fmt.Sprintf("%d mail servers", len(mxRecords)),
		Confidence: scanner.ConfCertain,
		Evidence:   mxList,
	})

	if provider != "" {
		findings = append(findings, scanner.Finding{
			Category:   "dns_intel",
			Name:       "Email Provider",
			Value:      provider,
			Confidence: scanner.ConfHigh,
			Details:    "Email service provider identified from MX records",
		})
	}

	return findings
}

func (a *Analyzer) analyzeNS(host string) []scanner.Finding {
	var findings []scanner.Finding

	baseDomain := extractBaseDomain(host)

	nsRecords, err := net.LookupNS(baseDomain)
	if err != nil || len(nsRecords) == 0 {
		return findings
	}

	var nsList []string
	var dnsProvider string
	for _, ns := range nsRecords {
		nsHost := strings.TrimSuffix(ns.Host, ".")
		nsList = append(nsList, nsHost)

		lower := strings.ToLower(nsHost)
		switch {
		case strings.Contains(lower, "cloudflare"):
			dnsProvider = "Cloudflare DNS"
		case strings.Contains(lower, "awsdns"):
			dnsProvider = "AWS Route 53"
		case strings.Contains(lower, "google"):
			dnsProvider = "Google Cloud DNS"
		case strings.Contains(lower, "azure"):
			dnsProvider = "Azure DNS"
		case strings.Contains(lower, "digitalocean"):
			dnsProvider = "DigitalOcean DNS"
		case strings.Contains(lower, "nsone") || strings.Contains(lower, "ns1."):
			dnsProvider = "NS1"
		case strings.Contains(lower, "dynect") || strings.Contains(lower, "dyn.com"):
			dnsProvider = "Dyn (Oracle)"
		case strings.Contains(lower, "domaincontrol"):
			dnsProvider = "GoDaddy DNS"
		case strings.Contains(lower, "registrar-servers"):
			dnsProvider = "Namecheap DNS"
		}
	}

	findings = append(findings, scanner.Finding{
		Category:   "dns",
		Name:       "NS Records",
		Value:      fmt.Sprintf("%d nameservers", len(nsRecords)),
		Confidence: scanner.ConfCertain,
		Evidence:   nsList,
	})

	if dnsProvider != "" {
		findings = append(findings, scanner.Finding{
			Category:   "dns_intel",
			Name:       "DNS Provider",
			Value:      dnsProvider,
			Confidence: scanner.ConfHigh,
		})
	}

	return findings
}

func (a *Analyzer) analyzeTXT(host string) []scanner.Finding {
	var findings []scanner.Finding

	baseDomain := extractBaseDomain(host)

	txtRecords, err := net.LookupTXT(baseDomain)
	if err != nil || len(txtRecords) == 0 {
		return findings
	}

	var spfRecord string
	var verifications []string
	var otherTXT []string

	for _, txt := range txtRecords {
		switch {
		case strings.HasPrefix(txt, "v=spf1"):
			spfRecord = txt
		case strings.Contains(txt, "google-site-verification"):
			verifications = append(verifications, "Google Search Console")
		case strings.Contains(txt, "MS="):
			verifications = append(verifications, "Microsoft 365")
		case strings.Contains(txt, "facebook-domain-verification"):
			verifications = append(verifications, "Facebook")
		case strings.Contains(txt, "apple-domain-verification"):
			verifications = append(verifications, "Apple")
		case strings.Contains(txt, "atlassian-domain-verification"):
			verifications = append(verifications, "Atlassian")
		case strings.Contains(txt, "docusign"):
			verifications = append(verifications, "DocuSign")
		case strings.Contains(txt, "v=DMARC1") || strings.HasPrefix(txt, "v=DMARC"):
			// handled separately
		default:
			if len(txt) < 200 {
				otherTXT = append(otherTXT, txt)
			}
		}
	}

	if spfRecord != "" {
		analysis := analyzeSPF(spfRecord)
		findings = append(findings, scanner.Finding{
			Category:   "dns_email",
			Name:       "SPF Record",
			Value:      spfRecord,
			Confidence: scanner.ConfCertain,
			Details:    analysis,
		})
	} else {
		findings = append(findings, scanner.Finding{
			Category:   "dns_issue",
			Name:       "No SPF Record",
			Confidence: scanner.ConfCertain,
			Details:    "Missing SPF record — domain is vulnerable to email spoofing",
		})
	}

	dmarcRecords, err := net.LookupTXT("_dmarc." + baseDomain)
	if err == nil {
		for _, txt := range dmarcRecords {
			if strings.Contains(txt, "v=DMARC") {
				analysis := analyzeDMARC(txt)
				findings = append(findings, scanner.Finding{
					Category:   "dns_email",
					Name:       "DMARC Record",
					Value:      txt,
					Confidence: scanner.ConfCertain,
					Details:    analysis,
				})
				break
			}
		}
	} else {
		findings = append(findings, scanner.Finding{
			Category:   "dns_issue",
			Name:       "No DMARC Record",
			Confidence: scanner.ConfCertain,
			Details:    "Missing DMARC record — no policy for handling spoofed emails",
		})
	}

	if len(verifications) > 0 {
		findings = append(findings, scanner.Finding{
			Category:   "dns_intel",
			Name:       "Domain Verifications",
			Value:      fmt.Sprintf("%d services", len(verifications)),
			Confidence: scanner.ConfCertain,
			Details:    "Third-party services that have verified ownership of this domain",
			Evidence:   verifications,
		})
	}

	if len(otherTXT) > 0 {
		findings = append(findings, scanner.Finding{
			Category:   "dns",
			Name:       "TXT Records",
			Value:      fmt.Sprintf("%d records", len(otherTXT)),
			Confidence: scanner.ConfCertain,
			Evidence:   otherTXT,
		})
	}

	return findings
}

func (a *Analyzer) analyzeCNAME(host string) []scanner.Finding {
	var findings []scanner.Finding

	cname, err := net.LookupCNAME(host)
	if err != nil || cname == "" || cname == host+"." {
		return findings
	}

	cname = strings.TrimSuffix(cname, ".")
	findings = append(findings, scanner.Finding{
		Category:   "dns",
		Name:       "CNAME Record",
		Value:      cname,
		Confidence: scanner.ConfCertain,
		Evidence:   []string{fmt.Sprintf("%s → %s", host, cname)},
	})

	return findings
}

func (a *Analyzer) reverseResolve(host string) []scanner.Finding {
	var findings []scanner.Finding

	ips, err := net.LookupHost(host)
	if err != nil || len(ips) == 0 {
		return findings
	}

	for _, ip := range ips {
		if strings.Contains(ip, ":") {
			continue
		}

		names, err := net.LookupAddr(ip)
		if err != nil || len(names) == 0 {
			continue
		}

		var cleaned []string
		for _, n := range names {
			cleaned = append(cleaned, strings.TrimSuffix(n, "."))
		}

		findings = append(findings, scanner.Finding{
			Category:   "dns_intel",
			Name:       "Reverse DNS (PTR)",
			Value:      fmt.Sprintf("%s → %s", ip, strings.Join(cleaned, ", ")),
			Confidence: scanner.ConfCertain,
			Details:    "Reverse DNS can reveal hosting provider or shared hosting neighbors",
		})
	}

	return findings
}

func (a *Analyzer) checkZoneTransfer(host string) []scanner.Finding {
	var findings []scanner.Finding

	baseDomain := extractBaseDomain(host)
	nsRecords, err := net.LookupNS(baseDomain)
	if err != nil || len(nsRecords) == 0 {
		return findings
	}

	managedNS := []string{"cloudflare.com", "awsdns", "google", "azure", "domaincontrol", "registrar-servers"}

	for _, ns := range nsRecords {
		nsHost := strings.TrimSuffix(ns.Host, ".")
		lower := strings.ToLower(nsHost)

		isManaged := false
		for _, mn := range managedNS {
			if strings.Contains(lower, mn) {
				isManaged = true
				break
			}
		}
		if isManaged {
			continue
		}

		conn, err := net.DialTimeout("tcp", nsHost+":53", 5*time.Second)
		if err != nil {
			continue
		}
		conn.Close()

		findings = append(findings, scanner.Finding{
			Category:   "dns_recon",
			Name:       "DNS TCP Open (Non-Managed NS)",
			Value:      nsHost + ":53",
			Confidence: scanner.ConfMedium,
			Details:    "TCP port 53 is open on a self-hosted nameserver — zone transfer (AXFR) testing recommended",
		})
	}

	return findings
}

func analyzeSPF(record string) string {
	var notes []string

	if strings.Contains(record, "+all") {
		notes = append(notes, "WEAK: +all allows any server to send as this domain")
	} else if strings.Contains(record, "~all") {
		notes = append(notes, "Soft fail (~all): spoofed emails may still be delivered")
	} else if strings.Contains(record, "-all") {
		notes = append(notes, "Strict (-all): unauthorized senders will be rejected")
	} else if strings.Contains(record, "?all") {
		notes = append(notes, "Neutral (?all): no policy enforcement on unknown senders")
	}

	includes := strings.Count(record, "include:")
	if includes > 10 {
		notes = append(notes, fmt.Sprintf("WARNING: %d includes — may exceed DNS lookup limit (10)", includes))
	}

	return strings.Join(notes, "; ")
}

func analyzeDMARC(record string) string {
	var notes []string

	if strings.Contains(record, "p=none") {
		notes = append(notes, "MONITORING ONLY: p=none — spoofed emails are not blocked")
	} else if strings.Contains(record, "p=quarantine") {
		notes = append(notes, "p=quarantine — spoofed emails sent to spam")
	} else if strings.Contains(record, "p=reject") {
		notes = append(notes, "STRICT: p=reject — spoofed emails are rejected")
	}

	if strings.Contains(record, "sp=none") {
		notes = append(notes, "Subdomain policy: none (subdomains unprotected)")
	}

	if strings.Contains(record, "pct=") {
		notes = append(notes, "Partial enforcement — pct value limits policy application")
	}

	return strings.Join(notes, "; ")
}

func extractBaseDomain(host string) string {
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}
	return strings.Join(parts[len(parts)-2:], ".")
}
