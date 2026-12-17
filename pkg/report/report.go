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
	titleColor   = color.New(color.FgHiCyan, color.Bold)
	moduleColor  = color.New(color.FgHiYellow, color.Bold)
	findColor    = color.New(color.FgHiWhite, color.Bold)
	valColor     = color.New(color.FgHiGreen)
	warnColor    = color.New(color.FgHiRed, color.Bold)
	critColor    = color.New(color.FgHiRed)
	dimColor     = color.New(color.FgHiBlack)
	infoColor    = color.New(color.FgHiBlue)
	successColor = color.New(color.FgHiGreen, color.Bold)
	tagCertain   = color.New(color.BgGreen, color.FgBlack, color.Bold)
	tagHigh      = color.New(color.BgCyan, color.FgBlack, color.Bold)
	tagMed       = color.New(color.BgYellow, color.FgBlack, color.Bold)
	tagLow       = color.New(color.BgRed, color.FgWhite, color.Bold)
	headerColor  = color.New(color.FgHiMagenta, color.Bold)
	sepColor     = color.New(color.FgHiBlack)
	bypassOK     = color.New(color.FgHiGreen, color.Bold)
	bypassFail   = color.New(color.FgHiRed, color.Bold)
	evidenceColor = color.New(color.FgCyan)
)

func WriteText(w io.Writer, result *scanner.ScanResult) {
	fmt.Fprintln(w)

	titleColor.Fprintf(w, "  ╔════════════════════════════════════════════════════════════════╗\n")
	titleColor.Fprintf(w, "  ║              SILHOUETTE — Full Scan Report                    ║\n")
	titleColor.Fprintf(w, "  ╚════════════════════════════════════════════════════════════════╝\n")
	fmt.Fprintln(w)

	headerColor.Fprintf(w, "  ┌─── Target Information ───────────────────────────────────────┐\n")
	fmt.Fprintf(w, "  │  Target   : ")
	valColor.Fprintf(w, "%-50s", result.Target)
	fmt.Fprintln(w, "│")
	if result.IP != "" {
		fmt.Fprintf(w, "  │  IP       : ")
		valColor.Fprintf(w, "%-50s", result.IP)
		fmt.Fprintln(w, "│")
	}
	fmt.Fprintf(w, "  │  Duration : ")
	valColor.Fprintf(w, "%-50s", fmt.Sprintf("%.2f seconds", result.Duration))
	fmt.Fprintln(w, "│")
	fmt.Fprintf(w, "  │  Requests : ")
	valColor.Fprintf(w, "%-50s", fmt.Sprintf("%d", result.RequestCount))
	fmt.Fprintln(w, "│")
	headerColor.Fprintf(w, "  └─────────────────────────────────────────────────────────────┘\n")
	fmt.Fprintln(w)

	if len(result.Summary) > 0 {
		headerColor.Fprintf(w, "  ┌─── Quick Summary ────────────────────────────────────────────┐\n")
		summaryOrder := []struct{ key, label string }{
			{"waf", "WAF"},
			{"cdn", "CDN"},
			{"server", "Server"},
			{"tls_version", "TLS"},
			{"total_findings", "Findings"},
		}
		for _, s := range summaryOrder {
			if val, ok := result.Summary[s.key]; ok {
				fmt.Fprintf(w, "  │  %-10s: ", s.label)
				valColor.Fprintf(w, "%-52s", val)
				fmt.Fprintln(w, "│")
			}
		}
		headerColor.Fprintf(w, "  └─────────────────────────────────────────────────────────────┘\n")
		fmt.Fprintln(w)
	}

	totalFindings := 0
	for _, mod := range result.Modules {
		totalFindings += len(mod.Findings)
	}

	for mi, mod := range result.Modules {
		modNum := mi + 1

		fmt.Fprintln(w)
		moduleColor.Fprintf(w, "  ╭──────────────────────────────────────────────────────────────╮\n")
		moduleColor.Fprintf(w, "  │  [%02d/%02d] %-52s │\n", modNum, len(result.Modules), strings.ToUpper(mod.Module))
		moduleColor.Fprintf(w, "  ├──────────────────────────────────────────────────────────────┤\n")

		if mod.Error != "" {
			warnColor.Fprintf(w, "  │  ✗ ERROR: %-52s │\n", mod.Error)
			moduleColor.Fprintf(w, "  ╰──────────────────────────────────────────────────────────────╯\n")
			continue
		}

		if len(mod.Findings) == 0 {
			dimColor.Fprintf(w, "  │  No findings                                                │\n")
			moduleColor.Fprintf(w, "  ╰──────────────────────────────────────────────────────────────╯\n")
			continue
		}

		fmt.Fprintf(w, "  │  Findings: ")
		valColor.Fprintf(w, "%-10d", len(mod.Findings))
		fmt.Fprintf(w, "Duration: ")
		valColor.Fprintf(w, "%.2fs", mod.Duration)
		fmt.Fprintf(w, "                            │\n")
		moduleColor.Fprintf(w, "  ├──────────────────────────────────────────────────────────────┤\n")

		for fi, f := range mod.Findings {
			confTag := formatConfTag(f.Confidence)
			severity := classifySeverity(f)

			fmt.Fprintf(w, "  │                                                              │\n")

			sevIcon := "●"
			if severity == "critical" {
				sevIcon = "✗"
				critColor.Fprintf(w, "  │  %s ", sevIcon)
			} else if severity == "warning" {
				sevIcon = "▲"
				warnColor.Fprintf(w, "  │  %s ", sevIcon)
			} else if severity == "success" {
				sevIcon = "✓"
				successColor.Fprintf(w, "  │  %s ", sevIcon)
			} else {
				infoColor.Fprintf(w, "  │  %s ", sevIcon)
			}

			findColor.Fprintf(w, "%s", f.Name)
			if f.Value != "" {
				fmt.Fprintf(w, ": ")
				if severity == "critical" {
					critColor.Fprintf(w, "%s", f.Value)
				} else if severity == "success" {
					successColor.Fprintf(w, "%s", f.Value)
				} else {
					valColor.Fprintf(w, "%s", f.Value)
				}
			}
			fmt.Fprintln(w)

			fmt.Fprintf(w, "  │    ")
			confTag(w)
			fmt.Fprintln(w)

			if f.Details != "" {
				lines := wrapText(f.Details, 58)
				for _, line := range lines {
					dimColor.Fprintf(w, "  │    %s\n", line)
				}
			}

			if len(f.Evidence) > 0 {
				for _, e := range f.Evidence {
					if strings.HasPrefix(e, "[BYPASS]") {
						bypassFail.Fprintf(w, "  │      ⚡ ")
						fmt.Fprintf(w, "%s\n", e[9:])
					} else if strings.HasPrefix(e, "[BLOCKED]") {
						warnColor.Fprintf(w, "  │      ✗ ")
						fmt.Fprintf(w, "%s\n", e[10:])
					} else if strings.HasPrefix(e, "[HELD]") {
						successColor.Fprintf(w, "  │      ✓ ")
						fmt.Fprintf(w, "%s\n", e[7:])
					} else if strings.HasPrefix(e, "[ERROR]") {
						warnColor.Fprintf(w, "  │      ✗ ")
						fmt.Fprintf(w, "%s\n", e[8:])
					} else {
						evidenceColor.Fprintf(w, "  │      ‣ ")
						fmt.Fprintf(w, "%s\n", e)
					}
				}
			}

			if fi < len(mod.Findings)-1 {
				sepColor.Fprintf(w, "  │  ┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄│\n")
			}
		}

		fmt.Fprintf(w, "  │                                                              │\n")
		moduleColor.Fprintf(w, "  ╰──────────────────────────────────────────────────────────────╯\n")
	}

	fmt.Fprintln(w)
	titleColor.Fprintf(w, "  ╔════════════════════════════════════════════════════════════════╗\n")
	titleColor.Fprintf(w, "  ║  Scan Complete                                                ║\n")
	titleColor.Fprintf(w, "  ║  Total Findings: %-44d ║\n", totalFindings)
	titleColor.Fprintf(w, "  ║  Modules Run   : %-44d ║\n", len(result.Modules))
	titleColor.Fprintf(w, "  ║  Duration      : %-44s ║\n", fmt.Sprintf("%.2f seconds", result.Duration))
	titleColor.Fprintf(w, "  ║  Requests      : %-44d ║\n", result.RequestCount)
	titleColor.Fprintf(w, "  ╚════════════════════════════════════════════════════════════════╝\n")
	fmt.Fprintln(w)
}

func WriteJSON(w io.Writer, result *scanner.ScanResult) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(result)
}

func formatConfTag(c scanner.Confidence) func(io.Writer) {
	return func(w io.Writer) {
		switch c {
		case scanner.ConfCertain:
			tagCertain.Fprintf(w, " CERTAIN ")
		case scanner.ConfHigh:
			tagHigh.Fprintf(w, " HIGH ")
		case scanner.ConfMedium:
			tagMed.Fprintf(w, " MEDIUM ")
		case scanner.ConfLow:
			tagLow.Fprintf(w, " LOW ")
		default:
			dimColor.Fprintf(w, " UNKNOWN ")
		}
	}
}

func classifySeverity(f scanner.Finding) string {
	name := strings.ToLower(f.Name)
	val := strings.ToLower(f.Value)
	cat := strings.ToLower(f.Category)

	if strings.Contains(cat, "bypass_confirmed") || strings.Contains(val, "bypass") {
		return "critical"
	}
	if strings.Contains(name, "sensitive") || strings.Contains(name, "accessible") {
		if strings.Contains(val, "0") || val == "" {
			return "info"
		}
		return "critical"
	}
	if strings.Contains(name, "coverage gap") || strings.Contains(name, "not blocked") {
		return "warning"
	}
	if strings.Contains(val, "properly configured") || strings.Contains(val, "none effective") ||
		strings.Contains(val, "all encoded variants blocked") || strings.Contains(val, "high") ||
		strings.Contains(val, "no payload bypasses") {
		return "success"
	}
	if strings.Contains(name, "blocked") || strings.Contains(name, "resilience") {
		return "success"
	}
	if strings.Contains(name, "error") || strings.Contains(val, "critical") || strings.Contains(val, "weak") {
		return "critical"
	}
	if strings.Contains(name, "score") {
		if strings.Contains(val, "A") || strings.Contains(val, "B") {
			return "success"
		}
		if strings.Contains(val, "D") || strings.Contains(val, "F") {
			return "critical"
		}
		return "warning"
	}

	return "info"
}

func wrapText(s string, width int) []string {
	if len(s) <= width {
		return []string{s}
	}
	var lines []string
	for len(s) > 0 {
		if len(s) <= width {
			lines = append(lines, s)
			break
		}
		idx := strings.LastIndex(s[:width], " ")
		if idx == -1 {
			idx = width
		}
		lines = append(lines, s[:idx])
		s = strings.TrimLeft(s[idx:], " ")
	}
	return lines
}
