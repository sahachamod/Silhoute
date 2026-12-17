package stack

import (
	"context"
	"crypto/md5"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/darkcipher/silhouette/pkg/httpclient"
	"github.com/darkcipher/silhouette/pkg/scanner"
)

type Profiler struct {
	client  *httpclient.Client
	target  string
	verbose bool
}

type techSignature struct {
	Category string
	Name     string
	Headers  map[string]string
	Cookies  []string
	Paths    []string
	BodyRe   []string
}

var techSignatures = []techSignature{
	// Web Servers
	{Category: "server", Name: "Apache", Headers: map[string]string{"server": "Apache"}},
	{Category: "server", Name: "Nginx", Headers: map[string]string{"server": "nginx"}},
	{Category: "server", Name: "Microsoft IIS", Headers: map[string]string{"server": "Microsoft-IIS"}},
	{Category: "server", Name: "LiteSpeed", Headers: map[string]string{"server": "LiteSpeed"}},
	{Category: "server", Name: "Caddy", Headers: map[string]string{"server": "Caddy"}},
	{Category: "server", Name: "Tomcat", Headers: map[string]string{"server": "Apache-Coyote"}},
	{Category: "server", Name: "Jetty", Headers: map[string]string{"server": "Jetty"}},
	{Category: "server", Name: "Gunicorn", Headers: map[string]string{"server": "gunicorn"}},
	{Category: "server", Name: "uWSGI", Headers: map[string]string{"server": "uwsgi"}},
	{Category: "server", Name: "OpenResty", Headers: map[string]string{"server": "openresty"}},
	{Category: "server", Name: "Tengine", Headers: map[string]string{"server": "Tengine"}},
	{Category: "server", Name: "Cowboy (Erlang)", Headers: map[string]string{"server": "Cowboy"}},

	// Languages / Runtimes
	{Category: "language", Name: "PHP", Headers: map[string]string{"x-powered-by": "PHP"}},
	{Category: "language", Name: "ASP.NET", Headers: map[string]string{"x-powered-by": "ASP.NET", "x-aspnet-version": ""}},
	{Category: "language", Name: "Java", Headers: map[string]string{"x-powered-by": "Servlet"}},
	{Category: "language", Name: "Express.js (Node.js)", Headers: map[string]string{"x-powered-by": "Express"}},
	{Category: "language", Name: "Python", Headers: map[string]string{"x-powered-by": "Python"}},

	// Frameworks & CMS
	{
		Category: "cms", Name: "WordPress",
		Paths:  []string{"/wp-login.php", "/wp-admin/", "/wp-content/", "/xmlrpc.php"},
		BodyRe: []string{`wp-content/`, `wp-includes/`, `<meta name="generator" content="WordPress`},
	},
	{
		Category: "cms", Name: "Drupal",
		Paths:   []string{"/user/login", "/core/misc/drupal.js"},
		BodyRe:  []string{`Drupal.settings`, `drupal.org`, `<meta name="Generator" content="Drupal`},
		Headers: map[string]string{"x-generator": "Drupal"},
	},
	{
		Category: "cms", Name: "Joomla",
		Paths:  []string{"/administrator/", "/media/system/js/core.js"},
		BodyRe: []string{`/media/jui/`, `Joomla!`, `<meta name="generator" content="Joomla`},
	},
	{
		Category: "framework", Name: "Laravel",
		Cookies: []string{"laravel_session", "XSRF-TOKEN"},
	},
	{
		Category: "framework", Name: "Django",
		Cookies: []string{"csrftoken", "django_language"},
		BodyRe:  []string{`csrfmiddlewaretoken`},
	},
	{
		Category: "framework", Name: "Ruby on Rails",
		Cookies: []string{"_session_id"},
		Headers: map[string]string{"x-powered-by": "Phusion Passenger", "x-runtime": ""},
	},
	{
		Category: "framework", Name: "Spring (Java)",
		Cookies: []string{"JSESSIONID"},
		Headers: map[string]string{"x-application-context": ""},
	},
	{
		Category: "framework", Name: "Flask",
		Cookies: []string{"session"},
		Headers: map[string]string{"server": "Werkzeug"},
	},
	{
		Category: "framework", Name: "Next.js",
		Headers: map[string]string{"x-powered-by": "Next.js"},
		BodyRe:  []string{`_next/static`, `__NEXT_DATA__`},
	},
	{
		Category: "framework", Name: "Nuxt.js",
		BodyRe: []string{`_nuxt/`, `__NUXT__`},
	},
	{
		Category: "platform", Name: "Shopify",
		Headers: map[string]string{"x-shopify-stage": "", "x-shopid": ""},
		BodyRe:  []string{`cdn.shopify.com`, `Shopify.theme`},
	},
	{
		Category: "platform", Name: "Squarespace",
		BodyRe: []string{`squarespace.com`, `static.squarespace.com`},
	},
	{
		Category: "platform", Name: "Wix",
		BodyRe: []string{`static.wixstatic.com`, `wix.com`, `X-Wix-`},
	},

	// API Gateways
	{Category: "gateway", Name: "Kong", Headers: map[string]string{"server": "kong", "via": "kong"}},
	{Category: "gateway", Name: "AWS API Gateway", Headers: map[string]string{"x-amzn-requestid": "", "x-amz-apigw-id": ""}},
	{Category: "gateway", Name: "Envoy", Headers: map[string]string{"server": "envoy", "x-envoy-upstream-service-time": ""}},
	{Category: "gateway", Name: "Traefik", Headers: map[string]string{"server": "Traefik"}},
}

func New(client *httpclient.Client, target string, verbose bool) *Profiler {
	return &Profiler{client: client, target: target, verbose: verbose}
}

func (p *Profiler) Profile(ctx context.Context) scanner.ModuleResult {
	start := time.Now()
	result := scanner.ModuleResult{Module: "stack"}

	resp, err := p.client.Get(ctx, p.target, nil)
	if err != nil {
		result.Error = fmt.Sprintf("request failed: %v", err)
		result.Duration = time.Since(start).Seconds()
		return result
	}

	// Detect SPA: if random nonexistent paths return 200 with similar body size, it's a catch-all
	isSPA := false
	spaURL := strings.TrimRight(p.target, "/") + "/silhouette-spa-check-" + fmt.Sprintf("%x", time.Now().UnixNano()%99999)
	spaResp, err := p.client.Get(ctx, spaURL, nil)
	if err == nil && spaResp.StatusCode == 200 && bodySimilar(resp.Body, spaResp.Body) {
		isSPA = true
	}

	serverFindings := p.analyzeServerHeader(resp)
	result.Findings = append(result.Findings, serverFindings...)

	techFindings := p.detectTechnologies(ctx, resp, isSPA)
	result.Findings = append(result.Findings, techFindings...)

	headerFindings := p.analyzeHeaders(resp)
	result.Findings = append(result.Findings, headerFindings...)

	errorFindings := p.analyzeErrorPages(ctx, isSPA, resp.Body)
	result.Findings = append(result.Findings, errorFindings...)

	secHeaderFindings := p.analyzeSecurityHeaders(resp)
	result.Findings = append(result.Findings, secHeaderFindings...)

	result.Duration = time.Since(start).Seconds()
	return result
}

func (p *Profiler) analyzeServerHeader(resp *httpclient.Response) []scanner.Finding {
	var findings []scanner.Finding

	server := resp.Headers.Get("Server")
	if server != "" {
		findings = append(findings, scanner.Finding{
			Category:   "server",
			Name:       "Server Header",
			Value:      server,
			Confidence: scanner.ConfCertain,
		})

		versionRe := regexp.MustCompile(`[\d]+\.[\d]+\.?[\d]*`)
		if version := versionRe.FindString(server); version != "" {
			findings = append(findings, scanner.Finding{
				Category:   "server",
				Name:       "Server Version Disclosed",
				Value:      version,
				Confidence: scanner.ConfCertain,
				Details:    "Server version information is exposed, aiding targeted attacks",
			})
		}
	}

	poweredBy := resp.Headers.Get("X-Powered-By")
	if poweredBy != "" {
		findings = append(findings, scanner.Finding{
			Category:   "server",
			Name:       "X-Powered-By",
			Value:      poweredBy,
			Confidence: scanner.ConfCertain,
		})
	}

	return findings
}

func (p *Profiler) detectTechnologies(ctx context.Context, resp *httpclient.Response, isSPA bool) []scanner.Finding {
	var findings []scanner.Finding
	detected := make(map[string]bool)

	bodyStr := string(resp.Body)
	homeBody := resp.Body

	for _, sig := range techSignatures {
		score := 0
		var evidence []string

		for hdr, val := range sig.Headers {
			actual := resp.Headers.Get(hdr)
			if actual == "" {
				continue
			}
			if val == "" {
				score += 2
				evidence = append(evidence, fmt.Sprintf("Header present: %s=%s", hdr, actual))
			} else if containsCI(actual, val) {
				score += 3
				evidence = append(evidence, fmt.Sprintf("Header match: %s=%s", hdr, actual))
			}
		}

		cookies := strings.Join(resp.Headers.Values("Set-Cookie"), " ")
		for _, pattern := range sig.Cookies {
			if containsCI(cookies, pattern) {
				score += 2
				evidence = append(evidence, fmt.Sprintf("Cookie: %s", pattern))
			}
		}

		for _, pattern := range sig.BodyRe {
			if containsCI(bodyStr, pattern) {
				score += 2
				evidence = append(evidence, fmt.Sprintf("Body match: %s", pattern))
			}
		}

		if score > 0 && !detected[sig.Name] {
			detected[sig.Name] = true
			conf := scanner.ConfLow
			if score >= 5 {
				conf = scanner.ConfCertain
			} else if score >= 3 {
				conf = scanner.ConfHigh
			} else if score >= 2 {
				conf = scanner.ConfMedium
			}

			findings = append(findings, scanner.Finding{
				Category:   sig.Category,
				Name:       sig.Name,
				Value:      "Detected",
				Confidence: conf,
				Evidence:   evidence,
			})
		}
	}

	for _, sig := range techSignatures {
		if detected[sig.Name] || len(sig.Paths) == 0 {
			continue
		}

		for _, path := range sig.Paths {
			select {
			case <-ctx.Done():
				return findings
			default:
			}

			testURL := strings.TrimRight(p.target, "/") + path
			probeResp, err := p.client.Get(ctx, testURL, nil)
			if err != nil {
				continue
			}

			if probeResp.StatusCode == 301 || probeResp.StatusCode == 302 {
				detected[sig.Name] = true
				findings = append(findings, scanner.Finding{
					Category:   sig.Category,
					Name:       sig.Name,
					Value:      "Detected",
					Confidence: scanner.ConfHigh,
					Evidence:   []string{fmt.Sprintf("Path redirect: %s → %d", path, probeResp.StatusCode)},
				})
				break
			}

			if probeResp.StatusCode == 200 {
				// Content-type validation: if path expects a specific file type
				// but response is HTML, it's an SPA/catch-all, not the real file
				ct := strings.ToLower(probeResp.Headers.Get("Content-Type"))
				if isNonHTMLPath(path) && strings.Contains(ct, "text/html") {
					continue
				}
				// If SPA, skip unless the body is genuinely different from homepage
				if isSPA && bodySimilar(homeBody, probeResp.Body) {
					continue
				}
				detected[sig.Name] = true
				findings = append(findings, scanner.Finding{
					Category:   sig.Category,
					Name:       sig.Name,
					Value:      "Detected",
					Confidence: scanner.ConfHigh,
					Evidence:   []string{fmt.Sprintf("Path accessible: %s → %d", path, probeResp.StatusCode)},
				})
				break
			}
		}
	}

	return findings
}

func bodyHash(body []byte) string {
	h := md5.Sum(body)
	return fmt.Sprintf("%x", h)
}

func bodySimilar(a, b []byte) bool {
	la, lb := len(a), len(b)
	if la == 0 && lb == 0 {
		return true
	}
	if la == 0 || lb == 0 {
		return false
	}

	// Exact hash match
	if md5.Sum(a) == md5.Sum(b) {
		return true
	}

	// If the first 512 bytes match, it's the same SPA shell
	prefixLen := 512
	if la < prefixLen {
		prefixLen = la
	}
	if lb < prefixLen {
		prefixLen = lb
	}
	if prefixLen > 0 && string(a[:prefixLen]) == string(b[:prefixLen]) {
		return true
	}

	// If lengths are within 5% of each other, likely same dynamic page
	diff := la - lb
	if diff < 0 {
		diff = -diff
	}
	threshold := la * 5 / 100
	if threshold < 50 {
		threshold = 50
	}
	return diff < threshold
}

func (p *Profiler) analyzeHeaders(resp *httpclient.Response) []scanner.Finding {
	var findings []scanner.Finding

	var headerOrder []string
	for key := range resp.Headers {
		headerOrder = append(headerOrder, key)
	}

	findings = append(findings, scanner.Finding{
		Category:   "fingerprint",
		Name:       "Response Header Order",
		Value:      fmt.Sprintf("%d headers", len(headerOrder)),
		Confidence: scanner.ConfCertain,
		Evidence:   headerOrder,
	})

	interestingHeaders := map[string]string{
		"X-Request-Id":        "Request tracking",
		"X-Correlation-Id":    "Distributed tracing",
		"X-Trace-Id":          "Distributed tracing",
		"X-Backend-Server":    "Backend server name disclosure",
		"X-Served-By":         "Serving node disclosure",
		"X-Cache":             "Cache layer",
		"X-Upstream":          "Upstream server disclosure",
		"X-Debug":             "Debug mode enabled",
		"X-Runtime":           "Runtime information",
		"X-Request-Time":      "Request timing",
		"X-Response-Time":     "Response timing",
		"X-RateLimit-Limit":   "Rate limiting active",
	}

	for header, description := range interestingHeaders {
		if val := resp.Headers.Get(header); val != "" {
			findings = append(findings, scanner.Finding{
				Category:   "header_intel",
				Name:       description,
				Value:      fmt.Sprintf("%s: %s", header, val),
				Confidence: scanner.ConfCertain,
			})
		}
	}

	return findings
}

func (p *Profiler) analyzeErrorPages(ctx context.Context, isSPA bool, homeBody []byte) []scanner.Finding {
	var findings []scanner.Finding

	errorPaths := []struct {
		path string
		name string
	}{
		{"/this-page-should-not-exist-silhouette-404", "404 Error Page"},
		{"/cgi-bin/", "CGI Directory"},
		{"/.env", "Environment File"},
		{"/.git/HEAD", "Git Repository"},
		{"/server-status", "Apache Server Status"},
		{"/server-info", "Apache Server Info"},
		{"/nginx_status", "Nginx Status"},
		{"/actuator/health", "Spring Boot Actuator"},
		{"/api/swagger.json", "Swagger/OpenAPI"},
		{"/robots.txt", "Robots.txt"},
		{"/sitemap.xml", "Sitemap"},
		{"/crossdomain.xml", "Flash Crossdomain Policy"},
		{"/security.txt", "Security.txt"},
		{"/.well-known/security.txt", "Security.txt (well-known)"},
	}

	for _, ep := range errorPaths {
		select {
		case <-ctx.Done():
			return findings
		default:
		}

		testURL := strings.TrimRight(p.target, "/") + ep.path
		resp, err := p.client.Get(ctx, testURL, nil)
		if err != nil {
			continue
		}

		if resp.StatusCode == 200 {
			ct := strings.ToLower(resp.Headers.Get("Content-Type"))
			// If this path expects a non-HTML file but we got HTML back, skip (SPA catch-all)
			if isNonHTMLPath(ep.path) && strings.Contains(ct, "text/html") {
				continue
			}
			// SPA returns 200 for everything — skip unless body is genuinely different
			if isSPA && bodySimilar(homeBody, resp.Body) {
				continue
			}

			detail := ""
			if ep.path == "/.git/HEAD" {
				if strings.Contains(string(resp.Body), "ref:") {
					detail = "Git repository exposed — critical information disclosure"
				} else {
					continue
				}
			}
			if ep.path == "/.env" {
				bodyStr := string(resp.Body)
				if strings.Contains(bodyStr, "=") && !strings.Contains(ct, "text/html") {
					detail = "Environment file exposed — may contain secrets"
				} else {
					continue
				}
			}

			findings = append(findings, scanner.Finding{
				Category:   "discovery",
				Name:       ep.name,
				Value:      fmt.Sprintf("Accessible (%d)", resp.StatusCode),
				Confidence: scanner.ConfCertain,
				Details:    detail,
				Evidence:   []string{fmt.Sprintf("GET %s → %d", ep.path, resp.StatusCode)},
			})
		}

		if ep.path == "/this-page-should-not-exist-silhouette-404" && resp.StatusCode == 404 {
			bodyStr := string(resp.Body)
			if containsCI(bodyStr, "apache") {
				findings = append(findings, scanner.Finding{
					Category:   "fingerprint",
					Name:       "Error Page Fingerprint",
					Value:      "Apache default 404",
					Confidence: scanner.ConfHigh,
				})
			} else if containsCI(bodyStr, "nginx") {
				findings = append(findings, scanner.Finding{
					Category:   "fingerprint",
					Name:       "Error Page Fingerprint",
					Value:      "Nginx default 404",
					Confidence: scanner.ConfHigh,
				})
			} else if containsCI(bodyStr, "Microsoft") || containsCI(bodyStr, "IIS") {
				findings = append(findings, scanner.Finding{
					Category:   "fingerprint",
					Name:       "Error Page Fingerprint",
					Value:      "IIS default 404",
					Confidence: scanner.ConfHigh,
				})
			}
		}
	}

	return findings
}

func (p *Profiler) analyzeSecurityHeaders(resp *httpclient.Response) []scanner.Finding {
	var findings []scanner.Finding

	secHeaders := map[string]string{
		"Strict-Transport-Security": "HSTS",
		"Content-Security-Policy":   "CSP",
		"X-Frame-Options":           "Clickjacking Protection",
		"X-Content-Type-Options":    "MIME Sniffing Protection",
		"X-XSS-Protection":          "XSS Protection",
		"Referrer-Policy":           "Referrer Policy",
		"Permissions-Policy":        "Permissions Policy",
		"Cross-Origin-Opener-Policy":    "COOP",
		"Cross-Origin-Embedder-Policy":  "COEP",
		"Cross-Origin-Resource-Policy":  "CORP",
	}

	present := 0
	total := len(secHeaders)

	for header, name := range secHeaders {
		val := resp.Headers.Get(header)
		if val != "" {
			present++
			findings = append(findings, scanner.Finding{
				Category:   "security_header",
				Name:       name,
				Value:      val,
				Confidence: scanner.ConfCertain,
			})
		}
	}

	grade := "F"
	switch {
	case present >= 8:
		grade = "A"
	case present >= 6:
		grade = "B"
	case present >= 4:
		grade = "C"
	case present >= 2:
		grade = "D"
	}

	findings = append(findings, scanner.Finding{
		Category:   "security_posture",
		Name:       "Security Headers Score",
		Value:      fmt.Sprintf("%s (%d/%d present)", grade, present, total),
		Confidence: scanner.ConfCertain,
		Details:    "Based on presence of standard security headers",
	})

	return findings
}

func isNonHTMLPath(path string) bool {
	nonHTMLExts := []string{".js", ".css", ".json", ".xml", ".txt", ".php", ".ini", ".sql", ".bak"}
	lp := strings.ToLower(path)
	for _, ext := range nonHTMLExts {
		if strings.HasSuffix(lp, ext) {
			return true
		}
	}
	return false
}

func containsCI(s, substr string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(substr))
}
