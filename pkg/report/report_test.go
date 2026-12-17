package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/darkcipher/silhouette/pkg/scanner"
)

func sampleResult() *scanner.ScanResult {
	return &scanner.ScanResult{
		Target:    "https://example.com",
		IP:        "93.184.216.34",
		StartTime: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		EndTime:   time.Date(2026, 1, 1, 0, 0, 10, 0, time.UTC),
		Duration:  10.0,
		RequestCount: 42,
		Summary: map[string]string{
			"waf":            "Cloudflare",
			"server":         "nginx/1.18.0",
			"total_findings": "5",
			"modules_run":    "2",
		},
		Modules: []scanner.ModuleResult{
			{
				Module:   "waf",
				Duration: 3.5,
				Findings: []scanner.Finding{
					{
						Category:   "waf",
						Name:       "Cloudflare",
						Value:      "Detected",
						Confidence: scanner.ConfCertain,
						Details:    "WAF detected via headers",
						Evidence:   []string{"cf-ray header present", "server: cloudflare"},
					},
					{
						Category:   "bypass_confirmed",
						Name:       "Confirmed Bypass: SQLi",
						Value:      "2 bypasses found",
						Confidence: scanner.ConfCertain,
						Evidence:   []string{"[BYPASS] URL Encode → HTTP 200"},
					},
				},
			},
			{
				Module:   "stack",
				Duration: 2.1,
				Findings: []scanner.Finding{
					{
						Category:   "server",
						Name:       "Server Header",
						Value:      "nginx/1.18.0",
						Confidence: scanner.ConfCertain,
					},
					{
						Category:   "security_posture",
						Name:       "Security Headers Score",
						Value:      "D (2/10 present)",
						Confidence: scanner.ConfCertain,
					},
					{
						Category:   "firewall_gap",
						Name:       "Sensitive Paths Accessible",
						Value:      "3 paths",
						Confidence: scanner.ConfHigh,
						Evidence:   []string{"/admin → 200", "/config → 200", "/debug → 200"},
					},
				},
			},
		},
	}
}

func TestWriteJSONValid(t *testing.T) {
	var buf bytes.Buffer
	result := sampleResult()

	err := WriteJSON(&buf, result)
	if err != nil {
		t.Fatalf("WriteJSON error: %v", err)
	}

	output := buf.String()
	if output == "" {
		t.Fatal("WriteJSON produced empty output")
	}

	// Verify it's valid JSON
	var decoded scanner.ScanResult
	if err := json.Unmarshal([]byte(output), &decoded); err != nil {
		t.Fatalf("WriteJSON output is not valid JSON: %v", err)
	}

	if decoded.Target != "https://example.com" {
		t.Errorf("Target = %q, want %q", decoded.Target, "https://example.com")
	}
	if decoded.IP != "93.184.216.34" {
		t.Errorf("IP = %q, want %q", decoded.IP, "93.184.216.34")
	}
	if len(decoded.Modules) != 2 {
		t.Errorf("Modules count = %d, want 2", len(decoded.Modules))
	}
}

func TestWriteTextOutput(t *testing.T) {
	var buf bytes.Buffer
	result := sampleResult()

	WriteText(&buf, result)

	output := buf.String()
	if output == "" {
		t.Fatal("WriteText produced empty output")
	}

	// Check key sections exist
	if !strings.Contains(output, "SILHOUETTE") {
		t.Error("output should contain SILHOUETTE header")
	}
	if !strings.Contains(output, "example.com") {
		t.Error("output should contain target")
	}
	if !strings.Contains(output, "WAF") {
		t.Error("output should contain WAF module")
	}
	if !strings.Contains(output, "STACK") {
		t.Error("output should contain STACK module")
	}
	if !strings.Contains(output, "DONE") {
		t.Error("output should contain DONE footer")
	}
}

func TestWriteHTMLOutput(t *testing.T) {
	var buf bytes.Buffer
	result := sampleResult()

	WriteHTML(&buf, result)

	output := buf.String()
	if output == "" {
		t.Fatal("WriteHTML produced empty output")
	}

	// Check HTML structure
	if !strings.Contains(output, "<!DOCTYPE html>") {
		t.Error("output should start with DOCTYPE")
	}
	if !strings.Contains(output, "</html>") {
		t.Error("output should end with </html>")
	}
	if !strings.Contains(output, "SILHOUETTE") {
		t.Error("output should contain SILHOUETTE")
	}
	if !strings.Contains(output, "example.com") {
		t.Error("output should contain target")
	}
	if !strings.Contains(output, "WAF") {
		t.Error("output should contain WAF module")
	}

	// Verify XSS protection: target should be HTML-escaped
	if strings.Contains(output, "<script>alert(1)</script>") {
		t.Error("HTML output should not contain unescaped script tags")
	}
}

func TestWriteHTMLXSSProtection(t *testing.T) {
	var buf bytes.Buffer
	result := &scanner.ScanResult{
		Target:   "https://example.com/<script>alert(1)</script>",
		Duration: 1.0,
		Summary:  map[string]string{},
		Modules: []scanner.ModuleResult{
			{
				Module: "test",
				Findings: []scanner.Finding{
					{Name: "<img onerror=alert(1)>", Value: "\"><script>alert(2)</script>"},
				},
			},
		},
	}

	WriteHTML(&buf, result)
	output := buf.String()

	// XSS vectors should be HTML-escaped
	if strings.Contains(output, "<script>alert(1)</script>") {
		t.Error("target XSS not escaped in HTML")
	}
	if strings.Contains(output, "<script>alert(2)</script>") {
		t.Error("finding value XSS not escaped in HTML")
	}
}

func TestClassifySeverity(t *testing.T) {
	tests := []struct {
		name string
		f    scanner.Finding
		want string
	}{
		{
			"bypass confirmed is critical",
			scanner.Finding{Category: "bypass_confirmed", Name: "Bypass"},
			"critical",
		},
		{
			"origin IP is critical",
			scanner.Finding{Name: "Real Origin IP", Value: "1.2.3.4"},
			"critical",
		},
		{
			"sensitive paths is critical",
			scanner.Finding{Name: "Sensitive Paths Accessible", Value: "3"},
			"critical",
		},
		{
			"coverage gap is warning",
			scanner.Finding{Name: "WAF Coverage Gap", Value: "3 categories"},
			"warning",
		},
		{
			"not blocked is warning",
			scanner.Finding{Name: "Payloads Not Blocked", Value: "5"},
			"warning",
		},
		{
			"all blocked is success",
			scanner.Finding{Name: "Bypass Test", Value: "All encoded variants blocked"},
			"success",
		},
		{
			"high resilience is success",
			scanner.Finding{Name: "WAF Bypass Resilience", Value: "High"},
			"success",
		},
		{
			"generic finding is info",
			scanner.Finding{Name: "Some Header", Value: "some value"},
			"info",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifySeverity(tt.f)
			if got != tt.want {
				t.Errorf("classifySeverity(%+v) = %q, want %q", tt.f, got, tt.want)
			}
		})
	}
}

func TestCountSeverities(t *testing.T) {
	result := sampleResult()
	crit, warn, ok, total := countSeverities(result)

	if total != 5 {
		t.Errorf("total = %d, want 5", total)
	}
	if crit < 1 {
		t.Errorf("crit = %d, want >= 1 (bypass_confirmed)", crit)
	}
	_ = warn
	_ = ok
}

func TestEvidenceLimit(t *testing.T) {
	tests := []struct {
		sev  string
		f    scanner.Finding
		want int
	}{
		{"critical", scanner.Finding{Category: "bypass", Name: "test"}, 15},
		{"warning", scanner.Finding{Category: "bypass", Name: "test"}, 8},
		{"success", scanner.Finding{Category: "bypass", Name: "test"}, 4},
		{"info", scanner.Finding{Category: "bypass", Name: "test"}, 6},
		{"info", scanner.Finding{Category: "origin_search", Name: "Shodan query"}, 100},
		{"info", scanner.Finding{Category: "origin_found", Name: "origin"}, 20},
	}

	for _, tt := range tests {
		got := evidenceLimit(tt.sev, tt.f)
		if got != tt.want {
			t.Errorf("evidenceLimit(%q, %+v) = %d, want %d", tt.sev, tt.f, got, tt.want)
		}
	}
}

func TestWriteTextEmptyResult(t *testing.T) {
	var buf bytes.Buffer
	result := &scanner.ScanResult{
		Target:   "https://empty.example.com",
		Duration: 0.1,
		Summary:  map[string]string{},
		Modules:  []scanner.ModuleResult{},
	}

	WriteText(&buf, result)
	output := buf.String()

	if output == "" {
		t.Fatal("WriteText should produce output even with empty results")
	}
	if !strings.Contains(output, "empty.example.com") {
		t.Error("output should contain target")
	}
}

func TestWriteTextModuleError(t *testing.T) {
	var buf bytes.Buffer
	result := &scanner.ScanResult{
		Target:   "https://error.example.com",
		Duration: 0.5,
		Summary:  map[string]string{},
		Modules: []scanner.ModuleResult{
			{Module: "waf", Error: "connection refused", Duration: 0.5},
		},
	}

	WriteText(&buf, result)
	output := buf.String()

	if !strings.Contains(output, "ERROR") {
		t.Error("output should show ERROR for module with error")
	}
	if !strings.Contains(output, "connection refused") {
		t.Error("output should show the error message")
	}
}

func TestMinFunction(t *testing.T) {
	if min(3, 5) != 3 {
		t.Errorf("min(3, 5) = %d, want 3", min(3, 5))
	}
	if min(10, 2) != 2 {
		t.Errorf("min(10, 2) = %d, want 2", min(10, 2))
	}
	if min(4, 4) != 4 {
		t.Errorf("min(4, 4) = %d, want 4", min(4, 4))
	}
}

func TestCountModSeverities(t *testing.T) {
	mr := scanner.ModuleResult{
		Module: "test",
		Findings: []scanner.Finding{
			{Category: "bypass_confirmed", Name: "Bypass"},
			{Category: "bypass_confirmed", Name: "Bypass2"},
			{Name: "Coverage Gap", Value: "3"},
			{Name: "Server Header", Value: "nginx"},
		},
	}
	c, w, s, i := countModSeverities(mr)
	if c != 2 {
		t.Errorf("critical = %d, want 2", c)
	}
	_ = w
	_ = s
	_ = i
}

func TestWriteTextOriginIP(t *testing.T) {
	var buf bytes.Buffer
	result := &scanner.ScanResult{
		Target:   "https://example.com",
		Duration: 1.0,
		Summary: map[string]string{
			"origin_ip": "1.2.3.4",
		},
		Modules: []scanner.ModuleResult{
			{
				Module: "origin",
				Findings: []scanner.Finding{
					{Category: "origin_found", Name: "Real Origin IP", Value: "1.2.3.4"},
				},
			},
		},
	}
	WriteText(&buf, result)
	output := buf.String()
	if !strings.Contains(output, "ORIGIN IP") {
		t.Error("output should highlight origin IP")
	}
}

func TestWriteTextAllSeverities(t *testing.T) {
	var buf bytes.Buffer
	result := &scanner.ScanResult{
		Target:   "https://example.com",
		Duration: 5.0,
		Summary:  map[string]string{"waf": "Cloudflare", "server": "nginx"},
		Modules: []scanner.ModuleResult{
			{
				Module:   "bypass",
				Duration: 2.0,
				Findings: []scanner.Finding{
					{Category: "bypass_confirmed", Name: "SQLi Bypass", Value: "3 bypasses", Evidence: []string{"[BYPASS] URL Encode", "[BYPASS] Double Encode", "[BYPASS] Triple Encode"}},
					{Name: "WAF Coverage Gap", Value: "5 categories"},
					{Name: "Bypass Resilience", Value: "All encoded variants blocked"},
					{Name: "Some Info", Value: "details"},
				},
			},
		},
	}
	WriteText(&buf, result)
	output := buf.String()
	if !strings.Contains(output, "BYPASS") {
		t.Error("output should contain BYPASS module")
	}
}

func TestWriteTextWithManyEvidence(t *testing.T) {
	evidence := make([]string, 30)
	for i := range evidence {
		evidence[i] = "evidence line " + string(rune('A'+i%26))
	}
	var buf bytes.Buffer
	result := &scanner.ScanResult{
		Target:   "https://example.com",
		Duration: 1.0,
		Summary:  map[string]string{},
		Modules: []scanner.ModuleResult{
			{
				Module: "test",
				Findings: []scanner.Finding{
					{Category: "bypass_confirmed", Name: "Critical", Value: "many", Evidence: evidence},
					{Name: "Info", Value: "detail", Evidence: evidence},
				},
			},
		},
	}
	WriteText(&buf, result)
	output := buf.String()
	if !strings.Contains(output, "more") {
		t.Error("output should truncate evidence with '... +N more'")
	}
}

func TestClassifySeverityAllBranches(t *testing.T) {
	tests := []struct {
		name string
		f    scanner.Finding
		want string
	}{
		// Critical
		{"bypass confirmed", scanner.Finding{Category: "bypass_confirmed", Name: "SQLi Bypass"}, "critical"},
		{"real origin IP", scanner.Finding{Name: "Real Origin IP", Value: "1.2.3.4"}, "critical"},
		{"sensitive paths", scanner.Finding{Name: "Sensitive Paths Accessible", Value: "3"}, "critical"},
		{"sensitive subdomains", scanner.Finding{Name: "Sensitive Subdomains Found"}, "critical"},
		// Warning
		{"coverage gap", scanner.Finding{Name: "WAF Coverage Gap"}, "warning"},
		{"not blocked", scanner.Finding{Name: "Payloads Not Blocked"}, "warning"},
		{"error page 200", scanner.Finding{Name: "Error Page Disclosure", Value: "200"}, "warning"},
		{"security score 2/10", scanner.Finding{Name: "Security Headers Score", Value: "D (2/10 present)"}, "warning"},
		{"security score 0/10", scanner.Finding{Name: "Security Headers Score", Value: "F (0/10 present)"}, "warning"},
		{"security score 1/10", scanner.Finding{Name: "Security Headers Score", Value: "F (1/10 present)"}, "warning"},
		{"security score 3/10", scanner.Finding{Name: "Security Headers Score", Value: "C (3/10 present)"}, "warning"},
		{"security score 4/10", scanner.Finding{Name: "Security Headers Score", Value: "C (4/10 present)"}, "warning"},
		// Success
		{"properly configured", scanner.Finding{Name: "CSP", Value: "Properly Configured"}, "success"},
		{"none effective", scanner.Finding{Name: "Bypass", Value: "None Effective"}, "success"},
		{"all blocked", scanner.Finding{Name: "WAF Test", Value: "All encoded variants blocked"}, "success"},
		{"no bypasses", scanner.Finding{Name: "WAF Test", Value: "No payload bypasses"}, "success"},
		{"high resilience", scanner.Finding{Name: "WAF Bypass Resilience", Value: "High"}, "success"},
		{"blocked baseline", scanner.Finding{Category: "bypass_baseline", Name: "WAF Blocked Payloads"}, "success"},
		{"blocked firewall", scanner.Finding{Category: "firewall_rule", Name: "Paths Blocked"}, "success"},
		// Info (default)
		{"generic", scanner.Finding{Name: "Random Finding"}, "info"},
		{"origin ports", scanner.Finding{Category: "origin_ports"}, "info"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifySeverity(tt.f)
			if got != tt.want {
				t.Errorf("classifySeverity = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestWriteHTMLAllModules(t *testing.T) {
	var buf bytes.Buffer
	result := &scanner.ScanResult{
		Target:   "https://example.com",
		Duration: 10.0,
		Summary:  map[string]string{},
		Modules: []scanner.ModuleResult{
			{Module: "waf", Findings: []scanner.Finding{{Name: "Cloudflare", Value: "Detected", Evidence: []string{"cf-ray present"}}}},
			{Module: "stack", Findings: []scanner.Finding{{Name: "Server", Value: "nginx"}}},
			{Module: "bypass", Error: "timeout"},
		},
	}
	WriteHTML(&buf, result)
	output := buf.String()
	if !strings.Contains(output, "WAF") {
		t.Error("HTML should contain WAF module (uppercase)")
	}
	if !strings.Contains(output, "timeout") {
		t.Error("HTML should show module error")
	}
}

func TestEvidenceLimitAllCategories(t *testing.T) {
	tests := []struct {
		sev string
		cat string
		min int
	}{
		{"critical", "bypass_confirmed", 15},
		{"critical", "origin_found", 20},
		{"warning", "general", 8},
		{"success", "general", 4},
		{"info", "origin_search", 100},
		{"info", "general", 6},
	}
	for _, tt := range tests {
		got := evidenceLimit(tt.sev, scanner.Finding{Category: tt.cat})
		if got != tt.min {
			t.Errorf("evidenceLimit(%q, cat=%q) = %d, want %d", tt.sev, tt.cat, got, tt.min)
		}
	}
}
