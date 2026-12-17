package firewall

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/darkcipher/silhouette/pkg/httpclient"
	"github.com/darkcipher/silhouette/pkg/scanner"
)

type Inferrer struct {
	client  *httpclient.Client
	target  string
	verbose bool
}

type ruleTest struct {
	Category    string
	Name        string
	Method      string
	Path        string
	Headers     map[string]string
	QueryParam  string
	Body        string
	ContentType string
}

var ruleTests = []ruleTest{
	// HTTP Method tests
	{Category: "method", Name: "GET", Method: "GET"},
	{Category: "method", Name: "POST", Method: "POST"},
	{Category: "method", Name: "PUT", Method: "PUT"},
	{Category: "method", Name: "DELETE", Method: "DELETE"},
	{Category: "method", Name: "PATCH", Method: "PATCH"},
	{Category: "method", Name: "OPTIONS", Method: "OPTIONS"},
	{Category: "method", Name: "TRACE", Method: "TRACE"},
	{Category: "method", Name: "HEAD", Method: "HEAD"},

	// Path-based tests
	{Category: "path", Name: "Admin Path", Path: "/admin"},
	{Category: "path", Name: "Admin Alternate", Path: "/administrator"},
	{Category: "path", Name: "phpMyAdmin", Path: "/phpmyadmin"},
	{Category: "path", Name: "Config Path", Path: "/config"},
	{Category: "path", Name: "Backup File", Path: "/backup.sql"},
	{Category: "path", Name: "Database Dump", Path: "/db.sql"},
	{Category: "path", Name: "PHP Info", Path: "/phpinfo.php"},
	{Category: "path", Name: "Debug Endpoint", Path: "/debug"},
	{Category: "path", Name: "Console", Path: "/console"},
	{Category: "path", Name: "Metrics", Path: "/metrics"},
	{Category: "path", Name: "Health Check", Path: "/health"},
	{Category: "path", Name: "Dot Files", Path: "/.htaccess"},
	{Category: "path", Name: "WP Config", Path: "/wp-config.php.bak"},
	{Category: "path", Name: "API Docs", Path: "/api/docs"},
	{Category: "path", Name: "GraphQL", Path: "/graphql"},

	// Header-based tests
	{Category: "header", Name: "Custom Forwarded-For", Headers: map[string]string{"X-Forwarded-For": "127.0.0.1"}},
	{Category: "header", Name: "Custom Host Header", Headers: map[string]string{"Host": "localhost"}},
	{Category: "header", Name: "Custom Origin", Headers: map[string]string{"Origin": "http://evil.com"}},
	{Category: "header", Name: "Custom Referer", Headers: map[string]string{"Referer": "http://evil.com"}},

	// User-Agent based tests
	{Category: "useragent", Name: "SQLMap Agent", Headers: map[string]string{"User-Agent": "sqlmap/1.0"}},
	{Category: "useragent", Name: "Nikto Agent", Headers: map[string]string{"User-Agent": "Nikto"}},
	{Category: "useragent", Name: "curl Agent", Headers: map[string]string{"User-Agent": "curl/7.68.0"}},
	{Category: "useragent", Name: "Python Requests", Headers: map[string]string{"User-Agent": "python-requests/2.25.1"}},
	{Category: "useragent", Name: "Go HTTP Client", Headers: map[string]string{"User-Agent": "Go-http-client/1.1"}},
	{Category: "useragent", Name: "Empty Agent", Headers: map[string]string{"User-Agent": ""}},

	// Content type tests
	{Category: "content", Name: "JSON Body", Method: "POST", Body: `{"test":"value"}`, ContentType: "application/json"},
	{Category: "content", Name: "XML Body", Method: "POST", Body: `<?xml version="1.0"?><test>value</test>`, ContentType: "application/xml"},
	{Category: "content", Name: "Form Body", Method: "POST", Body: "test=value&foo=bar", ContentType: "application/x-www-form-urlencoded"},
}

func New(client *httpclient.Client, target string, verbose bool) *Inferrer {
	return &Inferrer{client: client, target: target, verbose: verbose}
}

func (inf *Inferrer) Infer(ctx context.Context) scanner.ModuleResult {
	start := time.Now()
	result := scanner.ModuleResult{Module: "firewall"}

	baseline, err := inf.client.Get(ctx, inf.target, nil)
	if err != nil {
		result.Error = fmt.Sprintf("baseline request failed: %v", err)
		result.Duration = time.Since(start).Seconds()
		return result
	}

	// SPA detection: check if random 404 path returns 200 with similar body
	isSPA := false
	spaURL := strings.TrimRight(inf.target, "/") + fmt.Sprintf("/silhouette-fw-spa-%d", time.Now().UnixNano()%99999)
	spaResp, err := inf.client.Get(ctx, spaURL, nil)
	if err == nil && spaResp.StatusCode == 200 {
		bl, sl := len(baseline.Body), len(spaResp.Body)
		diff := bl - sl
		if diff < 0 {
			diff = -diff
		}
		threshold := bl / 10
		if threshold < 50 {
			threshold = 50
		}
		if diff < threshold {
			isSPA = true
		}
	}

	ruleMap := make(map[string][]testResult)

	for _, test := range ruleTests {
		select {
		case <-ctx.Done():
			result.Duration = time.Since(start).Seconds()
			return result
		default:
		}

		tr := inf.runTest(ctx, test, baseline)
		// For SPA: path tests that return 200 with similar body are false positives
		if isSPA && test.Category == "path" && !tr.Blocked && tr.StatusCode == 200 {
			tr.Blocked = false
			tr.StatusCode = 0 // mark as inconclusive
		}
		ruleMap[test.Category] = append(ruleMap[test.Category], tr)
	}

	result.Findings = append(result.Findings, inf.analyzeMethodRules(ruleMap["method"])...)
	result.Findings = append(result.Findings, inf.analyzePathRules(ruleMap["path"])...)
	result.Findings = append(result.Findings, inf.analyzeHeaderRules(ruleMap["header"])...)
	result.Findings = append(result.Findings, inf.analyzeUARules(ruleMap["useragent"])...)
	result.Findings = append(result.Findings, inf.analyzeContentRules(ruleMap["content"])...)

	var blocked, allowed int
	for _, tests := range ruleMap {
		for _, t := range tests {
			if t.Blocked {
				blocked++
			} else {
				allowed++
			}
		}
	}

	restrictiveness := "Permissive"
	if blocked > allowed {
		restrictiveness = "Restrictive"
	} else if blocked > 0 {
		restrictiveness = "Moderate"
	}

	result.Findings = append(result.Findings, scanner.Finding{
		Category:   "firewall_posture",
		Name:       "Filtering Posture",
		Value:      restrictiveness,
		Confidence: scanner.ConfHigh,
		Details:    fmt.Sprintf("%d/%d test cases blocked", blocked, blocked+allowed),
	})

	result.Duration = time.Since(start).Seconds()
	return result
}

type testResult struct {
	Name       string
	Category   string
	StatusCode int
	Blocked    bool
	BlockType  string
}

func (inf *Inferrer) runTest(ctx context.Context, test ruleTest, baseline *httpclient.Response) testResult {
	tr := testResult{Name: test.Name, Category: test.Category}

	method := test.Method
	if method == "" {
		method = "GET"
	}

	targetURL := inf.target
	if test.Path != "" {
		targetURL = strings.TrimRight(inf.target, "/") + test.Path
	}
	if test.QueryParam != "" {
		sep := "?"
		if strings.Contains(targetURL, "?") {
			sep = "&"
		}
		targetURL = targetURL + sep + test.QueryParam
	}

	headers := make(map[string]string)
	for k, v := range test.Headers {
		headers[k] = v
	}
	if test.ContentType != "" {
		headers["Content-Type"] = test.ContentType
	}

	resp, err := inf.client.Do(ctx, method, targetURL, headers, test.Body)
	if err != nil {
		tr.Blocked = true
		tr.BlockType = "connection_error"
		return tr
	}

	tr.StatusCode = resp.StatusCode

	switch resp.StatusCode {
	case http.StatusForbidden:
		tr.Blocked = true
		tr.BlockType = "403_forbidden"
	case http.StatusMethodNotAllowed:
		tr.Blocked = true
		tr.BlockType = "405_method_not_allowed"
	case http.StatusNotAcceptable:
		tr.Blocked = true
		tr.BlockType = "406_not_acceptable"
	case http.StatusRequestURITooLong:
		tr.Blocked = true
		tr.BlockType = "414_uri_too_long"
	case http.StatusTooManyRequests:
		tr.Blocked = true
		tr.BlockType = "429_rate_limited"
	case http.StatusServiceUnavailable:
		bodyStr := strings.ToLower(string(resp.Body))
		if strings.Contains(bodyStr, "blocked") || strings.Contains(bodyStr, "denied") ||
			strings.Contains(bodyStr, "firewall") || strings.Contains(bodyStr, "security") {
			tr.Blocked = true
			tr.BlockType = "503_waf_block"
		}
	}

	if !tr.Blocked && test.Path == "" && test.QueryParam == "" {
		if resp.StatusCode != baseline.StatusCode {
			bodyStr := strings.ToLower(string(resp.Body))
			blockWords := []string{"blocked", "denied", "forbidden", "not allowed", "security policy"}
			for _, w := range blockWords {
				if strings.Contains(bodyStr, w) {
					tr.Blocked = true
					tr.BlockType = "behavioral_block"
					break
				}
			}
		}
	}

	return tr
}

func (inf *Inferrer) analyzeMethodRules(results []testResult) []scanner.Finding {
	var findings []scanner.Finding
	var allowed, blocked []string

	for _, r := range results {
		if r.Blocked {
			blocked = append(blocked, fmt.Sprintf("%s (→%d)", r.Name, r.StatusCode))
		} else {
			allowed = append(allowed, fmt.Sprintf("%s (→%d)", r.Name, r.StatusCode))
		}
	}

	if len(blocked) > 0 {
		findings = append(findings, scanner.Finding{
			Category:   "firewall_rule",
			Name:       "HTTP Methods Blocked",
			Value:      fmt.Sprintf("%d methods", len(blocked)),
			Confidence: scanner.ConfCertain,
			Evidence:   blocked,
		})
	}
	if len(allowed) > 0 {
		findings = append(findings, scanner.Finding{
			Category:   "firewall_rule",
			Name:       "HTTP Methods Allowed",
			Value:      fmt.Sprintf("%d methods", len(allowed)),
			Confidence: scanner.ConfCertain,
			Evidence:   allowed,
		})
	}

	for _, r := range results {
		if r.Name == "TRACE" && !r.Blocked {
			findings = append(findings, scanner.Finding{
				Category:   "firewall_gap",
				Name:       "TRACE Method Allowed",
				Confidence: scanner.ConfHigh,
				Details:    "HTTP TRACE method is enabled, potential for Cross-Site Tracing (XST) attacks",
			})
		}
	}

	return findings
}

func (inf *Inferrer) analyzePathRules(results []testResult) []scanner.Finding {
	var findings []scanner.Finding
	var accessible, blocked []string

	for _, r := range results {
		if r.Blocked {
			blocked = append(blocked, r.Name)
		} else if r.StatusCode == 0 {
			// SPA inconclusive — skip
			continue
		} else if r.StatusCode == 200 || r.StatusCode == 301 || r.StatusCode == 302 {
			accessible = append(accessible, fmt.Sprintf("%s (→%d)", r.Name, r.StatusCode))
		}
	}

	if len(accessible) > 0 {
		findings = append(findings, scanner.Finding{
			Category:   "firewall_gap",
			Name:       "Sensitive Paths Accessible",
			Value:      fmt.Sprintf("%d paths", len(accessible)),
			Confidence: scanner.ConfHigh,
			Details:    "Administrative or sensitive paths are not blocked by firewall rules",
			Evidence:   accessible,
		})
	}

	if len(blocked) > 0 {
		findings = append(findings, scanner.Finding{
			Category:   "firewall_rule",
			Name:       "Paths Blocked",
			Value:      fmt.Sprintf("%d paths", len(blocked)),
			Confidence: scanner.ConfCertain,
			Evidence:   blocked,
		})
	}

	return findings
}

func (inf *Inferrer) analyzeHeaderRules(results []testResult) []scanner.Finding {
	var findings []scanner.Finding

	for _, r := range results {
		if r.Blocked {
			findings = append(findings, scanner.Finding{
				Category:   "firewall_rule",
				Name:       "Header Filtering Active",
				Value:      r.Name,
				Confidence: scanner.ConfHigh,
				Details:    fmt.Sprintf("%s was blocked (%s)", r.Name, r.BlockType),
			})
		}
	}

	return findings
}

func (inf *Inferrer) analyzeUARules(results []testResult) []scanner.Finding {
	var findings []scanner.Finding
	var blocked, allowed []string

	for _, r := range results {
		if r.Blocked {
			blocked = append(blocked, r.Name)
		} else {
			allowed = append(allowed, r.Name)
		}
	}

	if len(blocked) > 0 {
		findings = append(findings, scanner.Finding{
			Category:   "firewall_rule",
			Name:       "User-Agent Filtering",
			Value:      fmt.Sprintf("%d agents blocked", len(blocked)),
			Confidence: scanner.ConfCertain,
			Details:    "Security tool and scripting User-Agents are filtered",
			Evidence:   blocked,
		})
	}

	if len(blocked) == 0 {
		findings = append(findings, scanner.Finding{
			Category:   "firewall_gap",
			Name:       "No User-Agent Filtering",
			Confidence: scanner.ConfMedium,
			Details:    "Security tool User-Agents (sqlmap, Nikto) are not blocked",
			Evidence:   allowed,
		})
	}

	return findings
}

func (inf *Inferrer) analyzeContentRules(results []testResult) []scanner.Finding {
	var findings []scanner.Finding

	for _, r := range results {
		if r.Blocked {
			findings = append(findings, scanner.Finding{
				Category:   "firewall_rule",
				Name:       "Content Type Filtered",
				Value:      r.Name,
				Confidence: scanner.ConfHigh,
				Details:    fmt.Sprintf("Content type %s was blocked (%s)", r.Name, r.BlockType),
			})
		}
	}

	return findings
}
