package report

import (
	"fmt"
	"html"
	"io"
	"strings"

	"github.com/darkcipher/silhouette/pkg/scanner"
)

func WriteHTML(w io.Writer, result *scanner.ScanResult) {
	fmt.Fprint(w, `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Silhouette Report — `+html.EscapeString(result.Target)+`</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Segoe UI',system-ui,-apple-system,sans-serif;background:#0a0e17;color:#c9d1d9;line-height:1.6}
.container{max-width:1100px;margin:0 auto;padding:24px}
.banner{text-align:center;padding:32px 0;border-bottom:1px solid #21262d}
.banner h1{font-size:28px;color:#58a6ff;letter-spacing:2px}
.banner .sub{color:#8b949e;font-size:14px;margin-top:4px}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:16px;padding:24px 0;border-bottom:1px solid #21262d}
.meta-card{background:#161b22;border:1px solid #21262d;border-radius:8px;padding:16px}
.meta-card .label{font-size:11px;text-transform:uppercase;color:#8b949e;letter-spacing:1px}
.meta-card .value{font-size:20px;color:#58a6ff;font-weight:600;margin-top:4px}
.summary{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;padding:24px 0;border-bottom:1px solid #21262d}
.summary-item{background:#161b22;border:1px solid #21262d;border-radius:8px;padding:12px 16px;display:flex;justify-content:space-between;align-items:center}
.summary-item .sk{color:#8b949e;font-size:13px}
.summary-item .sv{color:#7ee787;font-weight:600}
.module{margin:24px 0;border:1px solid #21262d;border-radius:8px;overflow:hidden}
.module-header{background:#161b22;padding:14px 20px;cursor:pointer;display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #21262d}
.module-header h2{font-size:16px;color:#f0883e;text-transform:uppercase;letter-spacing:1px}
.module-header .dur{color:#8b949e;font-size:12px}
.module-body{padding:0}
.finding{padding:14px 20px;border-bottom:1px solid #161b22}
.finding:last-child{border-bottom:none}
.finding:hover{background:#161b2299}
.finding-title{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.finding-name{font-weight:600;color:#c9d1d9}
.finding-value{color:#7ee787}
.badge{display:inline-block;padding:2px 8px;border-radius:12px;font-size:11px;font-weight:600}
.badge-certain{background:#1a3a1a;color:#7ee787}
.badge-high{background:#1a3a1a;color:#7ee787}
.badge-medium{background:#3a3a1a;color:#e3b341}
.badge-low{background:#3a1a1a;color:#f85149}
.badge-critical{background:#4a1a1a;color:#ff7b72;border:1px solid #f85149}
.finding-details{color:#8b949e;font-size:13px;margin-top:4px}
.evidence{margin-top:6px;padding-left:16px}
.evidence li{color:#8b949e;font-size:12px;font-family:'Fira Code',monospace;padding:1px 0}
.error{color:#f85149;padding:16px 20px}
.footer{text-align:center;padding:32px;color:#484f58;font-size:12px;border-top:1px solid #21262d;margin-top:24px}
details>summary{list-style:none}
details>summary::-webkit-details-marker{display:none}
details[open] .module-header{border-bottom-color:#21262d}
</style>
</head>
<body>
<div class="container">
<div class="banner">
<h1>SILHOUETTE</h1>
<div class="sub">Infrastructure Fingerprinting Report</div>
</div>
<div class="meta">
<div class="meta-card"><div class="label">Target</div><div class="value" style="font-size:14px;word-break:break-all">`+html.EscapeString(result.Target)+`</div></div>
<div class="meta-card"><div class="label">IP Address</div><div class="value">`+html.EscapeString(result.IP)+`</div></div>
<div class="meta-card"><div class="label">Duration</div><div class="value">`+fmt.Sprintf("%.2fs", result.Duration)+`</div></div>
<div class="meta-card"><div class="label">Requests</div><div class="value">`+fmt.Sprintf("%d", result.RequestCount)+`</div></div>
</div>
`)

	if len(result.Summary) > 0 {
		fmt.Fprint(w, `<div class="summary">`)
		order := []struct{ k, l string }{
			{"waf", "WAF"}, {"cdn", "CDN"}, {"server", "Server"},
			{"tls_version", "TLS"}, {"total_findings", "Findings"},
		}
		for _, o := range order {
			if val, ok := result.Summary[o.k]; ok {
				fmt.Fprintf(w, `<div class="summary-item"><span class="sk">%s</span><span class="sv">%s</span></div>`,
					o.l, html.EscapeString(val))
			}
		}
		fmt.Fprint(w, `</div>`)
	}

	for _, mod := range result.Modules {
		fmt.Fprintf(w, `<details class="module" open><summary class="module-header"><h2>%s</h2><span class="dur">%.2fs</span></summary><div class="module-body">`,
			html.EscapeString(strings.ToUpper(mod.Module)), mod.Duration)

		if mod.Error != "" {
			fmt.Fprintf(w, `<div class="error">ERROR: %s</div>`, html.EscapeString(mod.Error))
		}

		for _, f := range mod.Findings {
			confClass := "badge-low"
			switch f.Confidence {
			case scanner.ConfCertain:
				confClass = "badge-certain"
			case scanner.ConfHigh:
				confClass = "badge-high"
			case scanner.ConfMedium:
				confClass = "badge-medium"
			}

			if strings.Contains(f.Value, "Critical") || strings.Contains(f.Value, "VULNERABLE") {
				confClass = "badge-critical"
			}

			fmt.Fprint(w, `<div class="finding"><div class="finding-title">`)
			fmt.Fprintf(w, `<span class="finding-name">%s</span>`, html.EscapeString(f.Name))
			if f.Value != "" {
				fmt.Fprintf(w, `<span class="finding-value">%s</span>`, html.EscapeString(f.Value))
			}
			fmt.Fprintf(w, `<span class="badge %s">%s</span>`, confClass, html.EscapeString(f.Confidence.String()))
			fmt.Fprint(w, `</div>`)

			if f.Details != "" {
				fmt.Fprintf(w, `<div class="finding-details">%s</div>`, html.EscapeString(f.Details))
			}

			if len(f.Evidence) > 0 {
				fmt.Fprint(w, `<ul class="evidence">`)
				max := 15
				if len(f.Evidence) < max {
					max = len(f.Evidence)
				}
				for _, e := range f.Evidence[:max] {
					fmt.Fprintf(w, `<li>%s</li>`, html.EscapeString(e))
				}
				if len(f.Evidence) > 15 {
					fmt.Fprintf(w, `<li>... and %d more</li>`, len(f.Evidence)-15)
				}
				fmt.Fprint(w, `</ul>`)
			}

			fmt.Fprint(w, `</div>`)
		}

		fmt.Fprint(w, `</div></details>`)
	}

	fmt.Fprintf(w, `<div class="footer">Generated by Silhouette v1.0.0 — %s — %s</div>`,
		html.EscapeString(result.StartTime.Format("2006-01-02 15:04:05 UTC")),
		html.EscapeString(result.Target))

	fmt.Fprint(w, `</div></body></html>`)
}
