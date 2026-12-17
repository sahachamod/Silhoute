package cdn

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/darkcipher/silhouette/pkg/httpclient"
	"github.com/darkcipher/silhouette/pkg/scanner"
)

type Detector struct {
	client  *httpclient.Client
	target  string
	verbose bool
}

type cdnSignature struct {
	Name           string
	Headers        map[string]string
	HeaderPresent  []string
	CookiePatterns []string
	CNAMESuffixes  []string
}

var cdnSignatures = []cdnSignature{
	{
		Name:          "Cloudflare",
		Headers:       map[string]string{"server": "cloudflare"},
		HeaderPresent: []string{"cf-ray", "cf-cache-status"},
		CNAMESuffixes: []string{".cdn.cloudflare.net"},
	},
	{
		Name:          "Akamai",
		Headers:       map[string]string{"server": "AkamaiGHost"},
		HeaderPresent: []string{"x-akamai-transformed", "x-akamai-request-id", "akamai-grn"},
		CNAMESuffixes: []string{".akamai.net", ".akamaized.net", ".akamaiedge.net", ".akadns.net"},
	},
	{
		Name:          "Amazon CloudFront",
		HeaderPresent: []string{"x-amz-cf-id", "x-amz-cf-pop"},
		CNAMESuffixes: []string{".cloudfront.net"},
	},
	{
		Name:          "Fastly",
		HeaderPresent: []string{"x-served-by", "x-cache", "x-cache-hits", "x-timer", "fastly-restarts"},
		CNAMESuffixes: []string{".fastly.net", ".fastlylb.net"},
	},
	{
		Name:          "Google Cloud CDN",
		HeaderPresent: []string{"x-goog-*", "via"},
		CNAMESuffixes: []string{".googlevideo.com", ".googleusercontent.com", ".c.docs.google.com"},
	},
	{
		Name:          "Azure CDN",
		HeaderPresent: []string{"x-msedge-ref", "x-ec-custom-error"},
		CNAMESuffixes: []string{".azureedge.net", ".azurefd.net", ".afd.azurefd.net"},
	},
	{
		Name:          "Varnish",
		HeaderPresent: []string{"x-varnish", "via"},
	},
	{
		Name:          "KeyCDN",
		Headers:       map[string]string{"server": "keycdn"},
		HeaderPresent: []string{"x-edge-location"},
		CNAMESuffixes: []string{".kxcdn.com"},
	},
	{
		Name:          "StackPath",
		HeaderPresent: []string{"x-hw", "x-sp-url", "x-sp-waf-id"},
		CNAMESuffixes: []string{".stackpathdns.com", ".highwinds.com"},
	},
	{
		Name:          "Limelight",
		CNAMESuffixes: []string{".llnwd.net", ".limelight.com"},
	},
	{
		Name:          "Edgecast (Verizon)",
		HeaderPresent: []string{"x-ec-custom-error"},
		CNAMESuffixes: []string{".edgecastcdn.net", ".systemcdn.net"},
	},
	{
		Name:          "Incapsula CDN",
		HeaderPresent: []string{"x-cdn", "x-iinfo"},
		CNAMESuffixes: []string{".incapdns.net"},
	},
	{
		Name:          "Sucuri CDN",
		Headers:       map[string]string{"server": "Sucuri/Cloudproxy"},
		HeaderPresent: []string{"x-sucuri-id"},
		CNAMESuffixes: []string{".sucuridns.com"},
	},
	{
		Name:          "Netlify",
		Headers:       map[string]string{"server": "Netlify"},
		HeaderPresent: []string{"x-nf-request-id"},
		CNAMESuffixes: []string{".netlify.app", ".netlify.com"},
	},
	{
		Name:          "Vercel",
		Headers:       map[string]string{"server": "Vercel"},
		HeaderPresent: []string{"x-vercel-id", "x-vercel-cache"},
		CNAMESuffixes: []string{".vercel-dns.com"},
	},
}

func New(client *httpclient.Client, target string, verbose bool) *Detector {
	return &Detector{client: client, target: target, verbose: verbose}
}

func (d *Detector) Detect(ctx context.Context) scanner.ModuleResult {
	start := time.Now()
	result := scanner.ModuleResult{Module: "cdn"}

	resp, err := d.client.Get(ctx, d.target, nil)
	if err != nil {
		result.Error = fmt.Sprintf("request failed: %v", err)
		result.Duration = time.Since(start).Seconds()
		return result
	}

	headerFindings := d.detectFromHeaders(resp)
	result.Findings = append(result.Findings, headerFindings...)

	cnameFindings := d.detectFromDNS(ctx)
	result.Findings = append(result.Findings, cnameFindings...)

	proxyFindings := d.detectProxyLayers(resp)
	result.Findings = append(result.Findings, proxyFindings...)

	cacheFindings := d.analyzeCaching(resp)
	result.Findings = append(result.Findings, cacheFindings...)

	if len(result.Findings) == 0 {
		result.Findings = append(result.Findings, scanner.Finding{
			Category:   "cdn",
			Name:       "No CDN Detected",
			Confidence: scanner.ConfMedium,
			Details:    "No CDN or reverse proxy signatures found in response headers or DNS records",
		})
	}

	result.Duration = time.Since(start).Seconds()
	return result
}

func (d *Detector) detectFromHeaders(resp *httpclient.Response) []scanner.Finding {
	var findings []scanner.Finding

	for _, sig := range cdnSignatures {
		score := 0
		var evidence []string

		for hdr, val := range sig.Headers {
			if actual := resp.Headers.Get(hdr); actual != "" {
				if containsCI(actual, val) {
					score += 3
					evidence = append(evidence, fmt.Sprintf("Header %s: %s", hdr, actual))
				}
			}
		}

		for _, hdr := range sig.HeaderPresent {
			if strings.Contains(hdr, "*") {
				prefix := strings.TrimSuffix(hdr, "*")
				for key := range resp.Headers {
					if containsCI(key, prefix) {
						score += 2
						evidence = append(evidence, fmt.Sprintf("Header present: %s", key))
						break
					}
				}
			} else {
				if val := resp.Headers.Get(hdr); val != "" {
					score += 2
					evidence = append(evidence, fmt.Sprintf("Header present: %s=%s", hdr, val))
				}
			}
		}

		if score > 0 {
			conf := scanner.ConfLow
			if score >= 5 {
				conf = scanner.ConfCertain
			} else if score >= 3 {
				conf = scanner.ConfHigh
			} else if score >= 2 {
				conf = scanner.ConfMedium
			}

			findings = append(findings, scanner.Finding{
				Category:   "cdn",
				Name:       sig.Name,
				Value:      "Detected",
				Confidence: conf,
				Evidence:   evidence,
			})
		}
	}

	return findings
}

func (d *Detector) detectFromDNS(ctx context.Context) []scanner.Finding {
	var findings []scanner.Finding

	parsed, err := url.Parse(d.target)
	if err != nil {
		return findings
	}

	hostname := parsed.Hostname()
	cname, err := net.LookupCNAME(hostname)
	if err != nil || cname == "" || cname == hostname+"." {
		return findings
	}

	cname = strings.TrimSuffix(cname, ".")

	for _, sig := range cdnSignatures {
		for _, suffix := range sig.CNAMESuffixes {
			if strings.HasSuffix(strings.ToLower(cname), strings.ToLower(suffix)) {
				findings = append(findings, scanner.Finding{
					Category:   "cdn_dns",
					Name:       sig.Name,
					Value:      "CNAME Match",
					Confidence: scanner.ConfCertain,
					Evidence:   []string{fmt.Sprintf("CNAME: %s → %s", hostname, cname)},
				})
				break
			}
		}
	}

	if len(findings) == 0 && cname != hostname {
		findings = append(findings, scanner.Finding{
			Category:   "cdn_dns",
			Name:       "CNAME Redirect",
			Value:      cname,
			Confidence: scanner.ConfLow,
			Details:    "CNAME points to external host, possibly a CDN or proxy",
			Evidence:   []string{fmt.Sprintf("CNAME: %s → %s", hostname, cname)},
		})
	}

	return findings
}

func (d *Detector) detectProxyLayers(resp *httpclient.Response) []scanner.Finding {
	var findings []scanner.Finding

	via := resp.Headers.Get("Via")
	if via != "" {
		parts := strings.Split(via, ",")
		if len(parts) > 1 {
			findings = append(findings, scanner.Finding{
				Category:   "proxy",
				Name:       "Multiple Proxy Layers",
				Value:      fmt.Sprintf("%d layers detected", len(parts)),
				Confidence: scanner.ConfHigh,
				Details:    "Multiple Via header entries indicate chained proxies",
				Evidence:   []string{fmt.Sprintf("Via: %s", via)},
			})
		} else {
			findings = append(findings, scanner.Finding{
				Category:   "proxy",
				Name:       "Proxy Layer",
				Value:      strings.TrimSpace(via),
				Confidence: scanner.ConfHigh,
				Evidence:   []string{fmt.Sprintf("Via: %s", via)},
			})
		}
	}

	xff := resp.Headers.Get("X-Forwarded-For")
	if xff != "" {
		findings = append(findings, scanner.Finding{
			Category:   "proxy",
			Name:       "X-Forwarded-For Present",
			Confidence: scanner.ConfMedium,
			Details:    "Response contains X-Forwarded-For, indicating reverse proxy",
		})
	}

	return findings
}

func (d *Detector) analyzeCaching(resp *httpclient.Response) []scanner.Finding {
	var findings []scanner.Finding

	cacheControl := resp.Headers.Get("Cache-Control")
	age := resp.Headers.Get("Age")
	xCache := resp.Headers.Get("X-Cache")

	if xCache != "" {
		status := "MISS"
		if containsCI(xCache, "hit") {
			status = "HIT"
		}
		findings = append(findings, scanner.Finding{
			Category:   "caching",
			Name:       "CDN Cache Status",
			Value:      status,
			Confidence: scanner.ConfHigh,
			Evidence:   []string{fmt.Sprintf("X-Cache: %s", xCache)},
		})
	}

	if age != "" {
		findings = append(findings, scanner.Finding{
			Category:   "caching",
			Name:       "Cache Age",
			Value:      age + " seconds",
			Confidence: scanner.ConfHigh,
			Evidence:   []string{fmt.Sprintf("Age: %s", age)},
		})
	}

	if cacheControl != "" {
		findings = append(findings, scanner.Finding{
			Category:   "caching",
			Name:       "Cache Policy",
			Value:      cacheControl,
			Confidence: scanner.ConfCertain,
		})
	}

	return findings
}

func containsCI(s, substr string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(substr))
}
