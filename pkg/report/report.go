package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/fatih/color"

	"github.com/darkcipher/silhouette/pkg/scanner"
)

var (
	cyan       = color.New(color.FgHiCyan, color.Bold)
	yellow     = color.New(color.FgHiYellow, color.Bold)
	white      = color.New(color.FgHiWhite, color.Bold)
	green      = color.New(color.FgHiGreen, color.Bold)
	greenDim   = color.New(color.FgGreen)
	red        = color.New(color.FgHiRed, color.Bold)
	redDim     = color.New(color.FgRed)
	magenta    = color.New(color.FgHiMagenta, color.Bold)
	blue       = color.New(color.FgHiBlue, color.Bold)
	dim        = color.New(color.FgHiBlack)
	orangeWarn = color.New(color.FgYellow, color.Bold)
	grayText   = color.New(color.FgWhite)
)

func WriteText(w io.Writer, result *scanner.ScanResult) {
	fmt.Fprintln(w)

	// Header
	cyan.Fprintln(w, "  ══════════════════════════════════════════════════════════════")
	cyan.Fprintln(w, "   SILHOUETTE v3.0 — Infrastructure Security Profile")
	cyan.Fprintln(w, "  ══════════════════════════════════════════════════════════════")
	fmt.Fprintln(w)

	// Target info - compact
	dim.Fprintf(w, "   TARGET  ")
	white.Fprintln(w, result.Target)
	if result.IP != "" {
		dim.Fprintf(w, "   IP      ")
		grayText.Fprintln(w, result.IP)
	}
	dim.Fprintf(w, "   SCAN    ")
	grayText.Fprintf(w, "%d modules  •  %d requests  •  %.1fs\n", len(result.Modules), result.RequestCount, result.Duration)
	fmt.Fprintln(w)

	// Quick summary bar
	if len(result.Summary) > 0 {
		dim.Fprintf(w, "   ")
		keys := []struct{ k, label string }{
			{"waf", "WAF"}, {"cdn", "CDN"}, {"server", "Server"}, {"tls_version", "TLS"},
		}
		for i, kv := range keys {
			if val, ok := result.Summary[kv.k]; ok {
				if i > 0 {
					dim.Fprintf(w, "  │  ")
				}
				dim.Fprintf(w, "%s ", kv.label)
				green.Fprintf(w, "%s", val)
			}
		}
		fmt.Fprintln(w)

		// Origin IP — highlighted prominently
		if originIP, ok := result.Summary["origin_ip"]; ok {
			fmt.Fprintln(w)
			red.Fprintf(w, "   ⚡ REAL SERVER IP: %s", originIP)
			if ports, ok := result.Summary["origin_ports"]; ok {
				dim.Fprintf(w, "  (%s)", ports)
			}
			fmt.Fprintln(w)
		}
		fmt.Fprintln(w)
	}

	// Count criticals for summary
	critCount := 0
	warnCount := 0
	okCount := 0
	totalFindings := 0
	for _, mod := range result.Modules {
		for _, f := range mod.Findings {
			totalFindings++
			sev := classifySeverity(f)
			switch sev {
			case "critical":
				critCount++
			case "warning":
				warnCount++
			case "success":
				okCount++
			}
		}
	}

	// Risk bar
	dim.Fprintf(w, "   RISK    ")
	if critCount > 0 {
		red.Fprintf(w, "■ %d CRITICAL  ", critCount)
	}
	if warnCount > 0 {
		orangeWarn.Fprintf(w, "■ %d WARNING  ", warnCount)
	}
	if okCount > 0 {
		greenDim.Fprintf(w, "■ %d OK  ", okCount)
	}
	dim.Fprintf(w, "■ %d TOTAL", totalFindings)
	fmt.Fprintln(w)
	fmt.Fprintln(w)

	cyan.Fprintln(w, "  ──────────────────────────────────────────────────────────────")
	fmt.Fprintln(w)

	// Modules
	for i, mod := range result.Modules {
		writeModule(w, mod, i+1, len(result.Modules))
	}

	// Footer
	fmt.Fprintln(w)
	cyan.Fprintln(w, "  ══════════════════════════════════════════════════════════════")
	dim.Fprintf(w, "   COMPLETE  ")
	grayText.Fprintf(w, "%d findings  •  %d modules  •  %.1fs  •  %d requests\n",
		totalFindings, len(result.Modules), result.Duration, result.RequestCount)
	cyan.Fprintln(w, "  ══════════════════════════════════════════════════════════════")
	fmt.Fprintln(w)
}

func writeModule(w io.Writer, mod scanner.ModuleResult, num, total int) {
	// Module header
	yellow.Fprintf(w, "   [%02d/%02d] %s", num, total, strings.ToUpper(mod.Module))
	if mod.Error == "" && len(mod.Findings) > 0 {
		dim.Fprintf(w, "  (%d findings, %.1fs)", len(mod.Findings), mod.Duration)
	}
	fmt.Fprintln(w)

	if mod.Error != "" {
		red.Fprintf(w, "          ERROR: %s\n", mod.Error)
		fmt.Fprintln(w)
		return
	}

	if len(mod.Findings) == 0 {
		dim.Fprintln(w, "          No findings")
		fmt.Fprintln(w)
		return
	}

	for _, f := range mod.Findings {
		writeFinding(w, f)
	}

	fmt.Fprintln(w)
}

func writeFinding(w io.Writer, f scanner.Finding) {
	sev := classifySeverity(f)
	conf := confLabel(f.Confidence)

	// Icon + name + value + confidence — all on one line
	switch sev {
	case "critical":
		red.Fprintf(w, "      ✗ ")
	case "warning":
		orangeWarn.Fprintf(w, "      ▲ ")
	case "success":
		green.Fprintf(w, "      ✓ ")
	default:
		blue.Fprintf(w, "      ● ")
	}

	white.Fprintf(w, "%s", f.Name)
	if f.Value != "" {
		dim.Fprintf(w, ": ")
		switch sev {
		case "critical":
			red.Fprintf(w, "%s", f.Value)
		case "success":
			greenDim.Fprintf(w, "%s", f.Value)
		default:
			grayText.Fprintf(w, "%s", f.Value)
		}
	}
	dim.Fprintf(w, "  [%s]\n", conf)

	// Details
	if f.Details != "" {
		dim.Fprintf(w, "        %s\n", f.Details)
	}

	// Evidence
	if len(f.Evidence) > 0 {
		for _, e := range f.Evidence {
			writeEvidence(w, e)
		}
	}
}

func writeEvidence(w io.Writer, e string) {
	prefix := e
	if len(e) > 9 {
		prefix = e[:9]
	}

	switch {
	case strings.HasPrefix(e, "[BYPASS]"):
		red.Fprintf(w, "          ⚡ ")
		grayText.Fprintln(w, strings.TrimSpace(e[8:]))
	case strings.HasPrefix(e, "[BLOCKED]"):
		redDim.Fprintf(w, "          ✗ ")
		grayText.Fprintln(w, strings.TrimSpace(e[9:]))
	case strings.HasPrefix(e, "[HELD]"):
		greenDim.Fprintf(w, "          ✓ ")
		grayText.Fprintln(w, strings.TrimSpace(e[6:]))
	case strings.HasPrefix(e, "[ERROR]"):
		redDim.Fprintf(w, "          ✗ ")
		grayText.Fprintln(w, strings.TrimSpace(e[7:]))
	case strings.Contains(prefix, "→") || strings.HasPrefix(e, "Header") || strings.HasPrefix(e, "Baseline"):
		dim.Fprintf(w, "          → ")
		grayText.Fprintln(w, e)
	default:
		dim.Fprintf(w, "          · ")
		grayText.Fprintln(w, e)
	}
}

func WriteJSON(w io.Writer, result *scanner.ScanResult) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(result)
}

func confLabel(c scanner.Confidence) string {
	switch c {
	case scanner.ConfCertain:
		return "CERTAIN"
	case scanner.ConfHigh:
		return "HIGH"
	case scanner.ConfMedium:
		return "MEDIUM"
	case scanner.ConfLow:
		return "LOW"
	default:
		return "?"
	}
}

func classifySeverity(f scanner.Finding) string {
	name := strings.ToLower(f.Name)
	val := strings.ToLower(f.Value)
	cat := strings.ToLower(f.Category)

	if strings.Contains(cat, "bypass_confirmed") {
		return "critical"
	}
	if strings.Contains(name, "real origin ip") {
		return "critical"
	}
	if strings.Contains(name, "sensitive paths accessible") || strings.Contains(name, "sensitive subdomains") {
		return "critical"
	}
	if strings.Contains(name, "coverage gap") {
		return "warning"
	}
	if strings.Contains(name, "not blocked") {
		return "warning"
	}
	if strings.Contains(name, "error page") && strings.Contains(val, "200") {
		return "warning"
	}
	if strings.Contains(val, "properly configured") || strings.Contains(val, "none effective") ||
		strings.Contains(val, "all encoded variants blocked") || strings.Contains(val, "no payload bypasses") {
		return "success"
	}
	if strings.Contains(name, "resilience") && strings.Contains(val, "high") {
		return "success"
	}
	if strings.Contains(name, "blocked") && !strings.Contains(name, "not") {
		if strings.Contains(cat, "bypass_baseline") || strings.Contains(cat, "firewall") {
			return "success"
		}
	}
	if strings.Contains(name, "score") {
		if strings.Contains(val, "(4/") || strings.Contains(val, "(3/") || strings.Contains(val, "(2/") || strings.Contains(val, "(1/") || strings.Contains(val, "(0/") {
			return "warning"
		}
		if strings.Contains(val, "d ") || strings.Contains(val, "f ") {
			return "critical"
		}
	}

	return "info"
}
