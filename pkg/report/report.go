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
	titleColor    = color.New(color.FgHiCyan, color.Bold)
	moduleColor   = color.New(color.FgHiYellow, color.Bold)
	findingColor  = color.New(color.FgHiWhite, color.Bold)
	valueColor    = color.New(color.FgHiGreen)
	warnColor     = color.New(color.FgHiRed, color.Bold)
	dimColor      = color.New(color.FgHiBlack)
	confHighColor = color.New(color.FgHiGreen)
	confMedColor  = color.New(color.FgHiYellow)
	confLowColor  = color.New(color.FgHiRed)
	headerColor   = color.New(color.FgHiMagenta, color.Bold)
)

func WriteText(w io.Writer, result *scanner.ScanResult) {
	fmt.Fprintln(w)
	titleColor.Fprintf(w, "  ╔═══════════════════════════════════════════════════╗\n")
	titleColor.Fprintf(w, "  ║          SILHOUETTE — Scan Results                ║\n")
	titleColor.Fprintf(w, "  ╚═══════════════════════════════════════════════════╝\n")
	fmt.Fprintln(w)

	headerColor.Fprintf(w, "  ── Target Information ──────────────────────────────\n")
	fmt.Fprintf(w, "   Target   : %s\n", result.Target)
	if result.IP != "" {
		fmt.Fprintf(w, "   IP       : %s\n", result.IP)
	}
	fmt.Fprintf(w, "   Duration : %.2f seconds\n", result.Duration)
	fmt.Fprintf(w, "   Requests : %d\n", result.RequestCount)
	fmt.Fprintln(w)

	if len(result.Summary) > 0 {
		headerColor.Fprintf(w, "  ── Quick Summary ──────────────────────────────────\n")
		summaryOrder := []struct{ key, label string }{
			{"waf", "WAF"},
			{"cdn", "CDN"},
			{"server", "Server"},
			{"tls_version", "TLS"},
			{"total_findings", "Findings"},
		}
		for _, s := range summaryOrder {
			if val, ok := result.Summary[s.key]; ok {
				fmt.Fprintf(w, "   %-10s: ", s.label)
				valueColor.Fprintf(w, "%s\n", val)
			}
		}
		fmt.Fprintln(w)
	}

	for _, mod := range result.Modules {
		moduleColor.Fprintf(w, "  ── %s ", strings.ToUpper(mod.Module))
		moduleColor.Fprintf(w, "%s\n", strings.Repeat("─", 48-len(mod.Module)))

		if mod.Error != "" {
			warnColor.Fprintf(w, "   ERROR: %s\n", mod.Error)
			fmt.Fprintln(w)
			continue
		}

		if len(mod.Findings) == 0 {
			dimColor.Fprintf(w, "   No findings\n")
			fmt.Fprintln(w)
			continue
		}

		for _, f := range mod.Findings {
			confStr := formatConfidence(f.Confidence)

			findingColor.Fprintf(w, "   ● %s", f.Name)
			if f.Value != "" {
				fmt.Fprintf(w, ": ")
				valueColor.Fprintf(w, "%s", f.Value)
			}
			fmt.Fprintf(w, " ")
			fmt.Fprintf(w, "[%s]\n", confStr)

			if f.Details != "" {
				dimColor.Fprintf(w, "     %s\n", f.Details)
			}

			if len(f.Evidence) > 0 {
				max := 10
				if len(f.Evidence) < max {
					max = len(f.Evidence)
				}
				for _, e := range f.Evidence[:max] {
					dimColor.Fprintf(w, "     ‣ %s\n", e)
				}
				if len(f.Evidence) > 10 {
					dimColor.Fprintf(w, "     ... and %d more\n", len(f.Evidence)-10)
				}
			}
		}
		dimColor.Fprintf(w, "   Duration: %.2fs\n", mod.Duration)
		fmt.Fprintln(w)
	}

	titleColor.Fprintf(w, "  ═══════════════════════════════════════════════════\n")
	fmt.Fprintln(w)
}

func WriteJSON(w io.Writer, result *scanner.ScanResult) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(result)
}

func formatConfidence(c scanner.Confidence) string {
	switch c {
	case scanner.ConfCertain:
		return confHighColor.Sprint("Certain")
	case scanner.ConfHigh:
		return confHighColor.Sprint("High")
	case scanner.ConfMedium:
		return confMedColor.Sprint("Medium")
	case scanner.ConfLow:
		return confLowColor.Sprint("Low")
	default:
		return "Unknown"
	}
}
