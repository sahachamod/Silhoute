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
	hdrColor   = color.New(color.FgHiCyan, color.Bold)
	lblColor   = color.New(color.FgHiBlack)
	valColor   = color.New(color.FgHiWhite, color.Bold)
	okColor    = color.New(color.FgHiGreen, color.Bold)
	okDim      = color.New(color.FgGreen)
	warnColor  = color.New(color.FgHiYellow, color.Bold)
	critColor  = color.New(color.FgHiRed, color.Bold)
	critDim    = color.New(color.FgRed)
	infoColor  = color.New(color.FgHiBlue, color.Bold)
	accentColor = color.New(color.FgHiMagenta, color.Bold)
	dimColor   = color.New(color.FgHiBlack)
	txtColor   = color.New(color.FgWhite)
	boldWhite  = color.New(color.FgHiWhite, color.Bold)
)

func WriteText(w io.Writer, result *scanner.ScanResult) {
	fmt.Fprintln(w)

	// ── Header ──
	hdrColor.Fprintln(w, "  ┌──────────────────────────────────────────────────────────┐")
	hdrColor.Fprintf(w, "  │")
	boldWhite.Fprintf(w, "  SILHOUETTE")
	dimColor.Fprintf(w, " v3.0")
	hdrColor.Fprintf(w, "  —  ")
	txtColor.Fprintf(w, "Infrastructure Security Profile")
	hdrColor.Fprintln(w, "       │")
	hdrColor.Fprintln(w, "  └──────────────────────────────────────────────────────────┘")
	fmt.Fprintln(w)

	// ── Target Block ──
	lblColor.Fprintf(w, "   %-9s", "TARGET")
	boldWhite.Fprintln(w, result.Target)
	if result.IP != "" {
		lblColor.Fprintf(w, "   %-9s", "IP")
		txtColor.Fprintln(w, result.IP)
	}
	lblColor.Fprintf(w, "   %-9s", "SCAN")
	txtColor.Fprintf(w, "%d modules · %d requests · %.1fs\n", len(result.Modules), result.RequestCount, result.Duration)
	fmt.Fprintln(w)

	// ── Detection Summary (compact inline) ──
	if len(result.Summary) > 0 {
		lblColor.Fprintf(w, "   ")
		pairs := []struct{ key, label string }{
			{"waf", "WAF"}, {"cdn", "CDN"}, {"server", "Server"}, {"tls_version", "TLS"},
		}
		first := true
		for _, p := range pairs {
			if val, ok := result.Summary[p.key]; ok {
				if !first {
					dimColor.Fprintf(w, " │ ")
				}
				lblColor.Fprintf(w, "%s ", p.label)
				okColor.Fprintf(w, "%s", val)
				first = false
			}
		}
		fmt.Fprintln(w)
	}

	// ── Origin IP (the star finding) ──
	if originIP, ok := result.Summary["origin_ip"]; ok {
		fmt.Fprintln(w)
		fmt.Fprintf(w, "   ")
		critColor.Fprintf(w, "⚡ ORIGIN IP: %s", originIP)
		if ports, ok := result.Summary["origin_ports"]; ok {
			dimColor.Fprintf(w, "  (%s)", ports)
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintln(w)

	// ── Risk Summary Bar ──
	critCount, warnCount, okCount, totalFindings := countSeverities(result)

	fmt.Fprintf(w, "   ")
	if critCount > 0 {
		critColor.Fprintf(w, "█ %d CRITICAL ", critCount)
	}
	if warnCount > 0 {
		warnColor.Fprintf(w, "█ %d WARNING ", warnCount)
	}
	if okCount > 0 {
		okDim.Fprintf(w, "█ %d OK ", okCount)
	}
	infoCount := totalFindings - critCount - warnCount - okCount
	if infoCount > 0 {
		dimColor.Fprintf(w, "█ %d INFO ", infoCount)
	}
	dimColor.Fprintf(w, "· %d total", totalFindings)
	fmt.Fprintln(w)

	hdrColor.Fprintln(w, "\n  ─────────────────────────────────────────────────────────────")

	// ── Modules ──
	for i, mod := range result.Modules {
		writeModuleV2(w, mod, i+1, len(result.Modules))
	}

	// ── Footer ──
	fmt.Fprintln(w)
	hdrColor.Fprintln(w, "  ─────────────────────────────────────────────────────────────")
	dimColor.Fprintf(w, "   DONE ")
	txtColor.Fprintf(w, "%d findings · %d modules · %.1fs · %d requests\n",
		totalFindings, len(result.Modules), result.Duration, result.RequestCount)
	hdrColor.Fprintln(w, "  ─────────────────────────────────────────────────────────────")
	fmt.Fprintln(w)
}

func writeModuleV2(w io.Writer, mod scanner.ModuleResult, num, total int) {
	fmt.Fprintln(w)

	// Module header with status pill
	modName := strings.ToUpper(mod.Module)
	critInMod, warnInMod, _, _ := countModSeverities(mod)

	hdrColor.Fprintf(w, "  ┌ ")
	boldWhite.Fprintf(w, "%s", modName)
	dimColor.Fprintf(w, " [%d/%d]", num, total)

	if mod.Error != "" {
		critColor.Fprintf(w, "  ERROR")
	} else if critInMod > 0 {
		critColor.Fprintf(w, "  %d critical", critInMod)
	} else if warnInMod > 0 {
		warnColor.Fprintf(w, "  %d warnings", warnInMod)
	} else if len(mod.Findings) > 0 {
		okDim.Fprintf(w, "  clean")
	}

	dimColor.Fprintf(w, "  %.1fs", mod.Duration)
	fmt.Fprintln(w)

	if mod.Error != "" {
		critColor.Fprintf(w, "  │  %s\n", mod.Error)
		return
	}

	if len(mod.Findings) == 0 {
		dimColor.Fprintln(w, "  │  No findings")
		return
	}

	// Group findings by severity for compact display
	var crits, warns, successes, infos []scanner.Finding
	for _, f := range mod.Findings {
		switch classifySeverity(f) {
		case "critical":
			crits = append(crits, f)
		case "warning":
			warns = append(warns, f)
		case "success":
			successes = append(successes, f)
		default:
			infos = append(infos, f)
		}
	}

	// Critical findings — always expanded
	for _, f := range crits {
		writeFindingV2(w, f, "critical")
	}

	// Warnings — always expanded
	for _, f := range warns {
		writeFindingV2(w, f, "warning")
	}

	// Successes — compact summary
	if len(successes) > 0 {
		for _, f := range successes {
			writeFindingV2(w, f, "success")
		}
	}

	// Info findings — compact with max evidence lines
	for _, f := range infos {
		writeFindingV2(w, f, "info")
	}
}

func writeFindingV2(w io.Writer, f scanner.Finding, sev string) {
	// Severity icon
	fmt.Fprintf(w, "  │  ")
	switch sev {
	case "critical":
		critColor.Fprintf(w, "✗ ")
		boldWhite.Fprintf(w, "%s", f.Name)
		if f.Value != "" {
			dimColor.Fprintf(w, ": ")
			critColor.Fprintf(w, "%s", f.Value)
		}
	case "warning":
		warnColor.Fprintf(w, "▲ ")
		boldWhite.Fprintf(w, "%s", f.Name)
		if f.Value != "" {
			dimColor.Fprintf(w, ": ")
			warnColor.Fprintf(w, "%s", f.Value)
		}
	case "success":
		okColor.Fprintf(w, "✓ ")
		txtColor.Fprintf(w, "%s", f.Name)
		if f.Value != "" {
			dimColor.Fprintf(w, ": ")
			okDim.Fprintf(w, "%s", f.Value)
		}
	default:
		infoColor.Fprintf(w, "· ")
		txtColor.Fprintf(w, "%s", f.Name)
		if f.Value != "" {
			dimColor.Fprintf(w, ": ")
			txtColor.Fprintf(w, "%s", f.Value)
		}
	}
	fmt.Fprintln(w)

	// Details line (subtle)
	if f.Details != "" {
		dimColor.Fprintf(w, "  │    %s\n", f.Details)
	}

	// Evidence — limit based on severity
	maxLines := evidenceLimit(sev, f)
	if len(f.Evidence) > 0 {
		shown := 0
		for _, e := range f.Evidence {
			if shown >= maxLines {
				remaining := len(f.Evidence) - shown
				if remaining > 0 {
					dimColor.Fprintf(w, "  │    … +%d more\n", remaining)
				}
				break
			}
			writeEvidenceV2(w, e, sev)
			shown++
		}
	}
}

func evidenceLimit(sev string, f scanner.Finding) int {
	cat := strings.ToLower(f.Category)
	name := strings.ToLower(f.Name)

	// Search queries always show all
	if strings.Contains(cat, "search") || strings.Contains(name, "search") || strings.Contains(name, "shodan") {
		return 100
	}

	// Origin findings show all
	if strings.Contains(cat, "origin") {
		return 20
	}

	switch sev {
	case "critical":
		return 15
	case "warning":
		return 8
	case "success":
		return 4
	default:
		// Info findings — compact
		if strings.Contains(name, "subdomains") && strings.Contains(name, "live") {
			return 8
		}
		if strings.Contains(name, "header order") || strings.Contains(name, "response header") {
			return 0
		}
		return 6
	}
}

func writeEvidenceV2(w io.Writer, e string, sev string) {
	// Parse evidence type from prefixes
	switch {
	case strings.HasPrefix(e, "[BYPASS]"):
		critColor.Fprintf(w, "  │    ⚡ ")
		txtColor.Fprintln(w, strings.TrimSpace(e[8:]))
	case strings.HasPrefix(e, "[BLOCKED]"):
		critDim.Fprintf(w, "  │    ✗ ")
		txtColor.Fprintln(w, strings.TrimSpace(e[9:]))
	case strings.HasPrefix(e, "[HELD]"):
		okDim.Fprintf(w, "  │    ✓ ")
		txtColor.Fprintln(w, strings.TrimSpace(e[6:]))
	case strings.HasPrefix(e, "[ERROR]"):
		critDim.Fprintf(w, "  │    ✗ ")
		txtColor.Fprintln(w, strings.TrimSpace(e[7:]))
	case strings.Contains(e[:min(10, len(e))], "→"):
		dimColor.Fprintf(w, "  │    → ")
		txtColor.Fprintln(w, e)
	default:
		dimColor.Fprintf(w, "  │    ")
		txtColor.Fprintln(w, e)
	}
}

func WriteJSON(w io.Writer, result *scanner.ScanResult) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(result)
}

func countSeverities(result *scanner.ScanResult) (crit, warn, ok, total int) {
	for _, mod := range result.Modules {
		for _, f := range mod.Findings {
			total++
			switch classifySeverity(f) {
			case "critical":
				crit++
			case "warning":
				warn++
			case "success":
				ok++
			}
		}
	}
	return
}

func countModSeverities(mod scanner.ModuleResult) (crit, warn, ok, total int) {
	for _, f := range mod.Findings {
		total++
		switch classifySeverity(f) {
		case "critical":
			crit++
		case "warning":
			warn++
		case "success":
			ok++
		}
	}
	return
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
	}

	return "info"
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
