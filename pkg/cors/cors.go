package cors

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/darkcipher/silhouette/pkg/httpclient"
	"github.com/darkcipher/silhouette/pkg/scanner"
)

type Tester struct {
	client  *httpclient.Client
	target  string
	verbose bool
}

type corsTest struct {
	Name        string
	Origin      string
	Description string
	Severity    string
}

func New(client *httpclient.Client, target string, verbose bool) *Tester {
	return &Tester{client: client, target: target, verbose: verbose}
}

func (t *Tester) Test(ctx context.Context) scanner.ModuleResult {
	start := time.Now()
	result := scanner.ModuleResult{Module: "cors"}

	parsed, err := url.Parse(t.target)
	if err != nil {
		result.Error = fmt.Sprintf("invalid URL: %v", err)
		result.Duration = time.Since(start).Seconds()
		return result
	}

	targetHost := parsed.Hostname()
	baseDomain := extractBaseDomain(targetHost)

	tests := []corsTest{
		{
			Name:        "Null Origin",
			Origin:      "null",
			Description: "null origin accepted — exploitable via sandboxed iframe",
			Severity:    "High",
		},
		{
			Name:        "Arbitrary Origin",
			Origin:      "https://evil.com",
			Description: "Arbitrary external origin reflected — full CORS bypass",
			Severity:    "Critical",
		},
		{
			Name:        "Subdomain Wildcard",
			Origin:      "https://anything." + baseDomain,
			Description: "Any subdomain accepted — exploitable if any subdomain has XSS",
			Severity:    "Medium",
		},
		{
			Name:        "Origin Prefix Match",
			Origin:      "https://" + targetHost + ".evil.com",
			Description: "Origin prefix matching — attacker registers lookalike domain",
			Severity:    "High",
		},
		{
			Name:        "Origin Suffix Match",
			Origin:      "https://evil" + targetHost,
			Description: "Origin suffix matching without dot boundary — domain confusion",
			Severity:    "High",
		},
		{
			Name:        "HTTP Downgrade",
			Origin:      "http://" + targetHost,
			Description: "HTTP origin accepted for HTTPS resource — MitM can exploit",
			Severity:    "Medium",
		},
		{
			Name:        "Backtick Bypass",
			Origin:      "https://evil.com`." + baseDomain,
			Description: "Backtick in origin bypasses some regex-based validations",
			Severity:    "High",
		},
		{
			Name:        "Underscore Bypass",
			Origin:      "https://evil_." + baseDomain,
			Description: "Underscore character bypasses some origin validation",
			Severity:    "Medium",
		},
	}

	var vulns int

	for _, test := range tests {
		select {
		case <-ctx.Done():
			result.Duration = time.Since(start).Seconds()
			return result
		default:
		}

		headers := map[string]string{
			"Origin": test.Origin,
		}

		resp, err := t.client.Get(ctx, t.target, headers)
		if err != nil {
			continue
		}

		acao := resp.Headers.Get("Access-Control-Allow-Origin")
		acac := resp.Headers.Get("Access-Control-Allow-Credentials")

		if acao == "" {
			continue
		}

		reflected := acao == test.Origin || acao == "*"
		credentials := strings.ToLower(acac) == "true"

		if reflected {
			vulns++
			severity := test.Severity
			if credentials {
				severity = "Critical"
			}

			evidence := []string{
				fmt.Sprintf("Origin sent: %s", test.Origin),
				fmt.Sprintf("ACAO: %s", acao),
			}
			if credentials {
				evidence = append(evidence, "ACAC: true (credentials allowed)")
			}

			detail := test.Description
			if credentials {
				detail += " — WITH credentials (cookies/auth sent cross-origin)"
			}

			result.Findings = append(result.Findings, scanner.Finding{
				Category:   "cors_vuln",
				Name:       test.Name,
				Value:      fmt.Sprintf("VULNERABLE [%s]", severity),
				Confidence: scanner.ConfCertain,
				Details:    detail,
				Evidence:   evidence,
			})
		}
	}

	preflightFindings := t.testPreflight(ctx)
	result.Findings = append(result.Findings, preflightFindings...)

	wildcardFindings := t.checkWildcard(ctx)
	result.Findings = append(result.Findings, wildcardFindings...)

	if vulns == 0 {
		result.Findings = append(result.Findings, scanner.Finding{
			Category:   "cors",
			Name:       "CORS Policy",
			Value:      "Properly Configured",
			Confidence: scanner.ConfHigh,
			Details:    fmt.Sprintf("Tested %d bypass techniques — no misconfigurations found", len(tests)),
		})
	} else {
		result.Findings = append(result.Findings, scanner.Finding{
			Category:   "cors_summary",
			Name:       "CORS Misconfigurations",
			Value:      fmt.Sprintf("%d vulnerabilities found", vulns),
			Confidence: scanner.ConfCertain,
		})
	}

	result.Duration = time.Since(start).Seconds()
	return result
}

func (t *Tester) testPreflight(ctx context.Context) []scanner.Finding {
	var findings []scanner.Finding

	headers := map[string]string{
		"Origin":                         "https://evil.com",
		"Access-Control-Request-Method":  "PUT",
		"Access-Control-Request-Headers": "X-Custom-Header, Authorization",
	}

	resp, err := t.client.Do(ctx, "OPTIONS", t.target, headers, "")
	if err != nil {
		return findings
	}

	acam := resp.Headers.Get("Access-Control-Allow-Methods")
	acah := resp.Headers.Get("Access-Control-Allow-Headers")
	maxAge := resp.Headers.Get("Access-Control-Max-Age")

	if acam != "" {
		methods := strings.Split(acam, ",")
		var dangerous []string
		for _, m := range methods {
			m = strings.TrimSpace(strings.ToUpper(m))
			if m == "PUT" || m == "DELETE" || m == "PATCH" {
				dangerous = append(dangerous, m)
			}
		}

		if len(dangerous) > 0 {
			findings = append(findings, scanner.Finding{
				Category:   "cors_config",
				Name:       "Dangerous Methods Allowed",
				Value:      strings.Join(dangerous, ", "),
				Confidence: scanner.ConfHigh,
				Details:    "Modifying HTTP methods are permitted in CORS preflight",
				Evidence:   []string{fmt.Sprintf("ACAM: %s", acam)},
			})
		}
	}

	if acah != "" {
		if strings.Contains(strings.ToLower(acah), "authorization") {
			findings = append(findings, scanner.Finding{
				Category:   "cors_config",
				Name:       "Authorization Header Allowed",
				Value:      "Cross-origin Authorization header permitted",
				Confidence: scanner.ConfHigh,
				Evidence:   []string{fmt.Sprintf("ACAH: %s", acah)},
			})
		}
	}

	if maxAge != "" {
		findings = append(findings, scanner.Finding{
			Category:   "cors_config",
			Name:       "Preflight Cache",
			Value:      maxAge + " seconds",
			Confidence: scanner.ConfCertain,
		})
	}

	return findings
}

func (t *Tester) checkWildcard(ctx context.Context) []scanner.Finding {
	var findings []scanner.Finding

	resp, err := t.client.Get(ctx, t.target, nil)
	if err != nil {
		return findings
	}

	acao := resp.Headers.Get("Access-Control-Allow-Origin")
	acac := resp.Headers.Get("Access-Control-Allow-Credentials")

	if acao == "*" {
		if strings.ToLower(acac) == "true" {
			findings = append(findings, scanner.Finding{
				Category:   "cors_vuln",
				Name:       "Wildcard with Credentials",
				Value:      "VULNERABLE [Critical]",
				Confidence: scanner.ConfCertain,
				Details:    "ACAO: * with ACAC: true — browsers block this, but middleware may misconfigure",
			})
		} else {
			findings = append(findings, scanner.Finding{
				Category:   "cors_config",
				Name:       "Wildcard ACAO",
				Value:      "ACAO: * (open to all origins)",
				Confidence: scanner.ConfCertain,
				Details:    "Public resource — ensure no sensitive data is served",
			})
		}
	}

	return findings
}

func extractBaseDomain(host string) string {
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}
	return strings.Join(parts[len(parts)-2:], ".")
}
