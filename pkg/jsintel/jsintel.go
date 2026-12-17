package jsintel

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/darkcipher/silhouette/pkg/httpclient"
	"github.com/darkcipher/silhouette/pkg/scanner"
)

type Analyzer struct {
	client  *httpclient.Client
	target  string
	verbose bool
}

var (
	scriptSrcRe   = regexp.MustCompile(`<script[^>]+src=["']([^"']+)["']`)
	apiEndpointRe = regexp.MustCompile(`["'` + "`" + `](/api/[a-zA-Z0-9/_\-]+)["'` + "`" + `]`)
	urlPatternRe  = regexp.MustCompile(`["'` + "`" + `](https?://[a-zA-Z0-9._\-]+(?:/[a-zA-Z0-9._\-/]*)?)["'` + "`" + `]`)
	pathPatternRe = regexp.MustCompile(`["'` + "`" + `](/[a-zA-Z0-9]+(?:/[a-zA-Z0-9._\-]+){1,8})["'` + "`" + `]`)

	awsKeyRe       = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	awsSecretRe    = regexp.MustCompile(`(?i)aws[_\-]?secret[_\-]?access[_\-]?key\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})`)
	gcpKeyRe       = regexp.MustCompile(`AIza[0-9A-Za-z_\-]{35}`)
	genericKeyRe   = regexp.MustCompile(`(?i)(?:api[_\-]?key|apikey|secret|token|password|passwd|authorization)\s*[:=]\s*["']([a-zA-Z0-9_\-]{16,64})["']`)
	jwtRe          = regexp.MustCompile(`eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+`)
	privateKeyRe   = regexp.MustCompile(`-----BEGIN (?:RSA |EC )?PRIVATE KEY-----`)
	emailRe        = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	internalIPRe   = regexp.MustCompile(`(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})`)
	domainRe       = regexp.MustCompile(`(?i)(?:staging|dev|test|internal|admin|debug|qa|uat|preprod)[.\-][a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	mapboxTokenRe  = regexp.MustCompile(`pk\.eyJ1[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+`)
	slackTokenRe   = regexp.MustCompile(`xox[bpors]\-[0-9]{10,13}\-[0-9]{10,13}\-[a-zA-Z0-9]{24,34}`)
	githubTokenRe  = regexp.MustCompile(`(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}`)
	stripeKeyRe    = regexp.MustCompile(`(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{20,}`)
	firebaseRe     = regexp.MustCompile(`[a-z0-9\-]+\.firebaseio\.com`)
	s3BucketRe     = regexp.MustCompile(`[a-z0-9.\-]+\.s3(?:\.[a-z0-9\-]+)?\.amazonaws\.com`)
	graphqlRe      = regexp.MustCompile(`(?i)(?:query|mutation|subscription)\s*[{(]`)
	sourceMapRe    = regexp.MustCompile(`//[#@]\s*sourceMappingURL\s*=\s*(\S+\.map)`)
)

func New(client *httpclient.Client, target string, verbose bool) *Analyzer {
	return &Analyzer{client: client, target: target, verbose: verbose}
}

func (a *Analyzer) Analyze(ctx context.Context) scanner.ModuleResult {
	start := time.Now()
	result := scanner.ModuleResult{Module: "jsintel"}

	resp, err := a.client.Get(ctx, a.target, nil)
	if err != nil {
		result.Error = fmt.Sprintf("failed to fetch target: %v", err)
		result.Duration = time.Since(start).Seconds()
		return result
	}

	jsURLs := a.extractJSUrls(string(resp.Body))
	result.Findings = append(result.Findings, scanner.Finding{
		Category:   "js_discovery",
		Name:       "JavaScript Files Found",
		Value:      fmt.Sprintf("%d files", len(jsURLs)),
		Confidence: scanner.ConfCertain,
		Evidence:   jsURLs,
	})

	var allJSContent strings.Builder
	allJSContent.WriteString(string(resp.Body))

	fetched := 0
	maxFetch := 30
	for _, jsURL := range jsURLs {
		if fetched >= maxFetch {
			break
		}
		select {
		case <-ctx.Done():
			result.Duration = time.Since(start).Seconds()
			return result
		default:
		}

		absURL := a.resolveURL(jsURL)
		if absURL == "" {
			continue
		}

		jsResp, err := a.client.Get(ctx, absURL, nil)
		if err != nil || jsResp.StatusCode != 200 {
			continue
		}
		fetched++
		allJSContent.Write(jsResp.Body)
		allJSContent.WriteString("\n")
	}

	content := allJSContent.String()

	result.Findings = append(result.Findings, a.extractSecrets(content)...)
	result.Findings = append(result.Findings, a.extractEndpoints(content)...)
	result.Findings = append(result.Findings, a.extractDomains(content)...)
	result.Findings = append(result.Findings, a.extractInfrastructure(content)...)
	result.Findings = append(result.Findings, a.extractSourceMaps(content)...)

	result.Duration = time.Since(start).Seconds()
	return result
}

func (a *Analyzer) extractJSUrls(html string) []string {
	seen := make(map[string]bool)
	var urls []string

	matches := scriptSrcRe.FindAllStringSubmatch(html, -1)
	for _, m := range matches {
		if len(m) > 1 && !seen[m[1]] {
			seen[m[1]] = true
			urls = append(urls, m[1])
		}
	}

	return urls
}

func (a *Analyzer) resolveURL(ref string) string {
	if strings.HasPrefix(ref, "http://") || strings.HasPrefix(ref, "https://") {
		return ref
	}

	base, err := url.Parse(a.target)
	if err != nil {
		return ""
	}

	refURL, err := url.Parse(ref)
	if err != nil {
		return ""
	}

	return base.ResolveReference(refURL).String()
}

func (a *Analyzer) extractSecrets(content string) []scanner.Finding {
	var findings []scanner.Finding

	type secretPattern struct {
		name string
		re   *regexp.Regexp
		sev  string
	}

	patterns := []secretPattern{
		{"AWS Access Key", awsKeyRe, "Critical"},
		{"AWS Secret Key", awsSecretRe, "Critical"},
		{"Google Cloud API Key", gcpKeyRe, "High"},
		{"JSON Web Token", jwtRe, "High"},
		{"Private Key", privateKeyRe, "Critical"},
		{"Generic API Key/Secret", genericKeyRe, "Medium"},
		{"Mapbox Token", mapboxTokenRe, "Medium"},
		{"Slack Token", slackTokenRe, "Critical"},
		{"GitHub Token", githubTokenRe, "Critical"},
		{"Stripe Key", stripeKeyRe, "High"},
	}

	for _, p := range patterns {
		matches := p.re.FindAllString(content, 5)
		if len(matches) > 0 {
			deduped := dedup(matches)
			redacted := make([]string, len(deduped))
			for i, m := range deduped {
				redacted[i] = redact(m)
			}
			findings = append(findings, scanner.Finding{
				Category:   "js_secret",
				Name:       p.name,
				Value:      fmt.Sprintf("%d found [%s]", len(deduped), p.sev),
				Confidence: scanner.ConfCertain,
				Details:    "Sensitive credential found in JavaScript source",
				Evidence:   redacted,
			})
		}
	}

	return findings
}

func (a *Analyzer) extractEndpoints(content string) []scanner.Finding {
	var findings []scanner.Finding

	apiMatches := apiEndpointRe.FindAllStringSubmatch(content, -1)
	apiPaths := make(map[string]bool)
	for _, m := range apiMatches {
		if len(m) > 1 {
			apiPaths[m[1]] = true
		}
	}

	pathMatches := pathPatternRe.FindAllStringSubmatch(content, -1)
	allPaths := make(map[string]bool)
	for _, m := range pathMatches {
		if len(m) > 1 {
			p := m[1]
			if !strings.HasSuffix(p, ".js") && !strings.HasSuffix(p, ".css") &&
				!strings.HasSuffix(p, ".png") && !strings.HasSuffix(p, ".jpg") &&
				!strings.HasSuffix(p, ".svg") && !strings.HasSuffix(p, ".woff") &&
				!strings.HasSuffix(p, ".ico") && !strings.HasPrefix(p, "//") {
				allPaths[p] = true
			}
		}
	}

	if len(apiPaths) > 0 {
		list := mapKeys(apiPaths)
		findings = append(findings, scanner.Finding{
			Category:   "js_endpoint",
			Name:       "API Endpoints",
			Value:      fmt.Sprintf("%d endpoints", len(list)),
			Confidence: scanner.ConfHigh,
			Details:    "API endpoints extracted from JavaScript source code",
			Evidence:   list,
		})
	}

	if len(allPaths) > 0 {
		list := mapKeys(allPaths)
		if len(list) > 50 {
			list = list[:50]
		}
		findings = append(findings, scanner.Finding{
			Category:   "js_endpoint",
			Name:       "Application Routes",
			Value:      fmt.Sprintf("%d paths", len(allPaths)),
			Confidence: scanner.ConfMedium,
			Details:    "Application paths/routes found in JavaScript",
			Evidence:   list,
		})
	}

	if graphqlRe.MatchString(content) {
		findings = append(findings, scanner.Finding{
			Category:   "js_endpoint",
			Name:       "GraphQL Operations",
			Value:      "Detected",
			Confidence: scanner.ConfHigh,
			Details:    "GraphQL queries/mutations found in JavaScript — indicates GraphQL API",
		})
	}

	return findings
}

func (a *Analyzer) extractDomains(content string) []scanner.Finding {
	var findings []scanner.Finding

	urlMatches := urlPatternRe.FindAllStringSubmatch(content, -1)
	domains := make(map[string]bool)
	for _, m := range urlMatches {
		if len(m) > 1 {
			parsed, err := url.Parse(m[1])
			if err == nil && parsed.Host != "" {
				domains[parsed.Host] = true
			}
		}
	}

	targetParsed, _ := url.Parse(a.target)
	targetHost := ""
	if targetParsed != nil {
		targetHost = targetParsed.Hostname()
	}

	ignoreDomains := map[string]bool{
		"localhost": true, "example.com": true, "example.org": true,
		"test.com": true, "foo.com": true, "bar.com": true,
		"w3.org": true, "www.w3.org": true, "schema.org": true,
		"json-schema.org": true, "xmlns.com": true,
	}

	var external, internal []string
	for d := range domains {
		if d == targetHost || len(d) < 4 || ignoreDomains[d] {
			continue
		}
		if strings.Contains(d, targetHost) || strings.HasSuffix(d, extractBase(targetHost)) {
			internal = append(internal, d)
		} else {
			external = append(external, d)
		}
	}

	if len(internal) > 0 {
		findings = append(findings, scanner.Finding{
			Category:   "js_domain",
			Name:       "Related Domains",
			Value:      fmt.Sprintf("%d domains", len(internal)),
			Confidence: scanner.ConfHigh,
			Details:    "Subdomains and related domains found in JavaScript",
			Evidence:   internal,
		})
	}

	if len(external) > 0 {
		if len(external) > 30 {
			external = external[:30]
		}
		findings = append(findings, scanner.Finding{
			Category:   "js_domain",
			Name:       "External Services",
			Value:      fmt.Sprintf("%d domains", len(external)),
			Confidence: scanner.ConfCertain,
			Details:    "Third-party service domains referenced in JavaScript",
			Evidence:   external,
		})
	}

	devMatches := domainRe.FindAllString(content, -1)
	devDomains := dedup(devMatches)
	if len(devDomains) > 0 {
		findings = append(findings, scanner.Finding{
			Category:   "js_intel",
			Name:       "Dev/Staging Domains",
			Value:      fmt.Sprintf("%d found", len(devDomains)),
			Confidence: scanner.ConfHigh,
			Details:    "Development or staging domains leaked in JavaScript source",
			Evidence:   devDomains,
		})
	}

	ignoreEmails := map[string]bool{
		"you@example.com": true, "user@example.com": true,
		"test@example.com": true, "admin@example.com": true,
		"noreply@example.com": true, "info@example.com": true,
		"email@example.com": true, "name@example.com": true,
	}
	allEmails := dedup(emailRe.FindAllString(content, 30))
	var realEmails []string
	for _, e := range allEmails {
		lower := strings.ToLower(e)
		if !ignoreEmails[lower] && !strings.HasSuffix(lower, "@example.com") && !strings.HasSuffix(lower, "@example.org") && !strings.HasSuffix(lower, "@test.com") {
			realEmails = append(realEmails, e)
		}
	}
	if len(realEmails) > 0 {
		findings = append(findings, scanner.Finding{
			Category:   "js_intel",
			Name:       "Email Addresses",
			Value:      fmt.Sprintf("%d found", len(realEmails)),
			Confidence: scanner.ConfCertain,
			Evidence:   realEmails,
		})
	}

	ips := dedup(internalIPRe.FindAllString(content, 20))
	if len(ips) > 0 {
		findings = append(findings, scanner.Finding{
			Category:   "js_intel",
			Name:       "Internal IP Addresses",
			Value:      fmt.Sprintf("%d found", len(ips)),
			Confidence: scanner.ConfCertain,
			Details:    "RFC 1918 private IP addresses found in JavaScript — indicates internal infrastructure exposure",
			Evidence:   ips,
		})
	}

	return findings
}

func (a *Analyzer) extractInfrastructure(content string) []scanner.Finding {
	var findings []scanner.Finding

	fbMatches := dedup(firebaseRe.FindAllString(content, 10))
	if len(fbMatches) > 0 {
		findings = append(findings, scanner.Finding{
			Category:   "js_infra",
			Name:       "Firebase Database",
			Value:      fmt.Sprintf("%d instances", len(fbMatches)),
			Confidence: scanner.ConfCertain,
			Evidence:   fbMatches,
		})
	}

	s3Matches := dedup(s3BucketRe.FindAllString(content, 10))
	if len(s3Matches) > 0 {
		findings = append(findings, scanner.Finding{
			Category:   "js_infra",
			Name:       "AWS S3 Buckets",
			Value:      fmt.Sprintf("%d buckets", len(s3Matches)),
			Confidence: scanner.ConfCertain,
			Details:    "S3 bucket URLs found — check for public access misconfiguration",
			Evidence:   s3Matches,
		})
	}

	return findings
}

func (a *Analyzer) extractSourceMaps(content string) []scanner.Finding {
	var findings []scanner.Finding

	matches := sourceMapRe.FindAllStringSubmatch(content, -1)
	var maps []string
	for _, m := range matches {
		if len(m) > 1 {
			maps = append(maps, m[1])
		}
	}

	if len(maps) > 0 {
		findings = append(findings, scanner.Finding{
			Category:   "js_sourcemap",
			Name:       "Source Maps Available",
			Value:      fmt.Sprintf("%d source maps", len(maps)),
			Confidence: scanner.ConfCertain,
			Details:    "JavaScript source maps are publicly accessible — full original source code may be recoverable",
			Evidence:   maps,
		})
	}

	return findings
}

func redact(s string) string {
	if len(s) <= 8 {
		return s[:2] + strings.Repeat("*", len(s)-2)
	}
	return s[:4] + strings.Repeat("*", len(s)-8) + s[len(s)-4:]
}

func dedup(items []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, item := range items {
		if !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

func mapKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

func extractBase(host string) string {
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}
	return strings.Join(parts[len(parts)-2:], ".")
}
