package cloud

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

type cloudSignature struct {
	Provider      string
	HeaderMatch   map[string]string
	HeaderPresent []string
	CNAMESuffixes []string
	IPPrefixes    []string
}

var cloudSignatures = []cloudSignature{
	{
		Provider:      "Amazon Web Services (AWS)",
		HeaderPresent: []string{"x-amz-request-id", "x-amz-id-2", "x-amz-cf-id", "x-amzn-requestid"},
		CNAMESuffixes: []string{".amazonaws.com", ".aws.amazon.com", ".elasticbeanstalk.com", ".elb.amazonaws.com", ".s3.amazonaws.com", ".cloudfront.net"},
	},
	{
		Provider:      "Google Cloud Platform (GCP)",
		HeaderPresent: []string{"x-cloud-trace-context", "x-goog-generation", "x-guploader-uploadid"},
		HeaderMatch:   map[string]string{"server": "Google Frontend", "via": "google"},
		CNAMESuffixes: []string{".googleapis.com", ".googleusercontent.com", ".appspot.com", ".run.app", ".cloudfunctions.net"},
	},
	{
		Provider:      "Microsoft Azure",
		HeaderPresent: []string{"x-msedge-ref", "x-azure-ref", "x-ms-request-id"},
		CNAMESuffixes: []string{".azurewebsites.net", ".azure.com", ".azure-api.net", ".azureedge.net", ".azurefd.net", ".blob.core.windows.net", ".cloudapp.azure.com"},
	},
	{
		Provider:      "Cloudflare",
		HeaderPresent: []string{"cf-ray", "cf-cache-status"},
		HeaderMatch:   map[string]string{"server": "cloudflare"},
		CNAMESuffixes: []string{".cdn.cloudflare.net"},
	},
	{
		Provider:      "DigitalOcean",
		HeaderPresent: []string{"x-do-app-origin", "x-dobs-request-id"},
		CNAMESuffixes: []string{".ondigitalocean.app", ".digitaloceanspaces.com"},
	},
	{
		Provider:      "Heroku",
		HeaderPresent: []string{"x-request-id", "x-runtime"},
		CNAMESuffixes: []string{".herokuapp.com", ".herokussl.com"},
	},
	{
		Provider:      "Vercel",
		HeaderPresent: []string{"x-vercel-id", "x-vercel-cache"},
		HeaderMatch:   map[string]string{"server": "Vercel"},
		CNAMESuffixes: []string{".vercel.app", ".vercel-dns.com", ".now.sh"},
	},
	{
		Provider:      "Netlify",
		HeaderPresent: []string{"x-nf-request-id"},
		HeaderMatch:   map[string]string{"server": "Netlify"},
		CNAMESuffixes: []string{".netlify.app", ".netlify.com"},
	},
	{
		Provider:      "Render",
		CNAMESuffixes: []string{".onrender.com"},
	},
	{
		Provider:      "Fly.io",
		HeaderPresent: []string{"fly-request-id"},
		HeaderMatch:   map[string]string{"server": "Fly/"},
		CNAMESuffixes: []string{".fly.dev"},
	},
	{
		Provider:      "Railway",
		CNAMESuffixes: []string{".railway.app", ".up.railway.app"},
	},
	{
		Provider:      "Oracle Cloud (OCI)",
		HeaderPresent: []string{"opc-request-id"},
		CNAMESuffixes: []string{".oraclecloud.com", ".oraclecloudapps.com"},
	},
	{
		Provider:      "Alibaba Cloud",
		HeaderPresent: []string{"eagleeye-traceid", "x-oss-request-id"},
		CNAMESuffixes: []string{".aliyuncs.com", ".alicdn.com"},
	},
	{
		Provider:      "Hetzner Cloud",
		CNAMESuffixes: []string{".hetzner.cloud"},
	},
	{
		Provider:      "Linode (Akamai)",
		CNAMESuffixes: []string{".nodebalancer.linode.com", ".linodeobjects.com"},
	},
}

func New(client *httpclient.Client, target string, verbose bool) *Detector {
	return &Detector{client: client, target: target, verbose: verbose}
}

func (d *Detector) Detect(ctx context.Context) scanner.ModuleResult {
	start := time.Now()
	result := scanner.ModuleResult{Module: "cloud"}

	resp, err := d.client.Get(ctx, d.target, nil)
	if err != nil {
		result.Error = fmt.Sprintf("request failed: %v", err)
		result.Duration = time.Since(start).Seconds()
		return result
	}

	headerFindings := d.detectFromHeaders(resp)
	result.Findings = append(result.Findings, headerFindings...)

	dnsFindings := d.detectFromDNS()
	result.Findings = append(result.Findings, dnsFindings...)

	ipFindings := d.detectFromIP()
	result.Findings = append(result.Findings, ipFindings...)

	regionFindings := d.inferRegion(resp)
	result.Findings = append(result.Findings, regionFindings...)

	detected := make(map[string]bool)
	for _, f := range result.Findings {
		if f.Category == "cloud" && f.Confidence >= scanner.ConfHigh {
			detected[f.Name] = true
		}
	}

	if len(detected) == 0 {
		result.Findings = append(result.Findings, scanner.Finding{
			Category:   "cloud",
			Name:       "Cloud Provider",
			Value:      "Not Identified",
			Confidence: scanner.ConfMedium,
			Details:    "Could not identify cloud hosting provider — may be self-hosted or using an unrecognized provider",
		})
	}

	result.Duration = time.Since(start).Seconds()
	return result
}

func (d *Detector) detectFromHeaders(resp *httpclient.Response) []scanner.Finding {
	var findings []scanner.Finding

	for _, sig := range cloudSignatures {
		score := 0
		var evidence []string

		for hdr, val := range sig.HeaderMatch {
			if actual := resp.Headers.Get(hdr); actual != "" {
				if containsCI(actual, val) {
					score += 3
					evidence = append(evidence, fmt.Sprintf("Header: %s=%s", hdr, actual))
				}
			}
		}

		for _, hdr := range sig.HeaderPresent {
			if val := resp.Headers.Get(hdr); val != "" {
				score += 2
				evidence = append(evidence, fmt.Sprintf("Header: %s=%s", hdr, val))
			}
		}

		if score > 0 {
			conf := scanner.ConfMedium
			if score >= 4 {
				conf = scanner.ConfCertain
			} else if score >= 3 {
				conf = scanner.ConfHigh
			}
			findings = append(findings, scanner.Finding{
				Category:   "cloud",
				Name:       sig.Provider,
				Value:      "Detected (Headers)",
				Confidence: conf,
				Evidence:   evidence,
			})
		}
	}

	return findings
}

func (d *Detector) detectFromDNS() []scanner.Finding {
	var findings []scanner.Finding

	parsed, err := url.Parse(d.target)
	if err != nil {
		return findings
	}

	host := parsed.Hostname()
	cname, err := net.LookupCNAME(host)
	if err != nil || cname == "" {
		return findings
	}
	cname = strings.TrimSuffix(cname, ".")

	for _, sig := range cloudSignatures {
		for _, suffix := range sig.CNAMESuffixes {
			if strings.HasSuffix(strings.ToLower(cname), strings.ToLower(suffix)) {
				findings = append(findings, scanner.Finding{
					Category:   "cloud",
					Name:       sig.Provider,
					Value:      "Detected (DNS)",
					Confidence: scanner.ConfCertain,
					Evidence:   []string{fmt.Sprintf("CNAME: %s → %s", host, cname)},
				})
				break
			}
		}
	}

	return findings
}

func (d *Detector) detectFromIP() []scanner.Finding {
	var findings []scanner.Finding

	parsed, err := url.Parse(d.target)
	if err != nil {
		return findings
	}

	ips, err := net.LookupHost(parsed.Hostname())
	if err != nil || len(ips) == 0 {
		return findings
	}

	for _, ipStr := range ips {
		ip := net.ParseIP(ipStr)
		if ip == nil || ip.To4() == nil {
			continue
		}

		names, err := net.LookupAddr(ipStr)
		if err != nil {
			continue
		}

		for _, name := range names {
			lower := strings.ToLower(name)
			switch {
			case strings.Contains(lower, "amazonaws.com") || strings.Contains(lower, "aws"):
				findings = append(findings, scanner.Finding{
					Category:   "cloud",
					Name:       "Amazon Web Services (AWS)",
					Value:      "Detected (Reverse DNS)",
					Confidence: scanner.ConfHigh,
					Evidence:   []string{fmt.Sprintf("PTR: %s → %s", ipStr, name)},
				})
			case strings.Contains(lower, "google") || strings.Contains(lower, "1e100.net"):
				findings = append(findings, scanner.Finding{
					Category:   "cloud",
					Name:       "Google Cloud Platform (GCP)",
					Value:      "Detected (Reverse DNS)",
					Confidence: scanner.ConfHigh,
					Evidence:   []string{fmt.Sprintf("PTR: %s → %s", ipStr, name)},
				})
			case strings.Contains(lower, "azure") || strings.Contains(lower, "microsoft"):
				findings = append(findings, scanner.Finding{
					Category:   "cloud",
					Name:       "Microsoft Azure",
					Value:      "Detected (Reverse DNS)",
					Confidence: scanner.ConfHigh,
					Evidence:   []string{fmt.Sprintf("PTR: %s → %s", ipStr, name)},
				})
			case strings.Contains(lower, "digitalocean"):
				findings = append(findings, scanner.Finding{
					Category:   "cloud",
					Name:       "DigitalOcean",
					Value:      "Detected (Reverse DNS)",
					Confidence: scanner.ConfHigh,
					Evidence:   []string{fmt.Sprintf("PTR: %s → %s", ipStr, name)},
				})
			case strings.Contains(lower, "hetzner"):
				findings = append(findings, scanner.Finding{
					Category:   "cloud",
					Name:       "Hetzner Cloud",
					Value:      "Detected (Reverse DNS)",
					Confidence: scanner.ConfHigh,
					Evidence:   []string{fmt.Sprintf("PTR: %s → %s", ipStr, name)},
				})
			case strings.Contains(lower, "linode"):
				findings = append(findings, scanner.Finding{
					Category:   "cloud",
					Name:       "Linode (Akamai)",
					Value:      "Detected (Reverse DNS)",
					Confidence: scanner.ConfHigh,
					Evidence:   []string{fmt.Sprintf("PTR: %s → %s", ipStr, name)},
				})
			case strings.Contains(lower, "vultr"):
				findings = append(findings, scanner.Finding{
					Category:   "cloud",
					Name:       "Vultr",
					Value:      "Detected (Reverse DNS)",
					Confidence: scanner.ConfHigh,
					Evidence:   []string{fmt.Sprintf("PTR: %s → %s", ipStr, name)},
				})
			case strings.Contains(lower, "ovh"):
				findings = append(findings, scanner.Finding{
					Category:   "cloud",
					Name:       "OVH",
					Value:      "Detected (Reverse DNS)",
					Confidence: scanner.ConfHigh,
					Evidence:   []string{fmt.Sprintf("PTR: %s → %s", ipStr, name)},
				})
			}
		}
	}

	return findings
}

func (d *Detector) inferRegion(resp *httpclient.Response) []scanner.Finding {
	var findings []scanner.Finding

	cfRay := resp.Headers.Get("cf-ray")
	if cfRay != "" {
		parts := strings.Split(cfRay, "-")
		if len(parts) >= 2 {
			pop := parts[len(parts)-1]
			findings = append(findings, scanner.Finding{
				Category:   "cloud_region",
				Name:       "Cloudflare POP",
				Value:      pop,
				Confidence: scanner.ConfCertain,
				Details:    "Cloudflare Point of Presence serving this request",
				Evidence:   []string{fmt.Sprintf("CF-Ray: %s", cfRay)},
			})
		}
	}

	amzCfPop := resp.Headers.Get("x-amz-cf-pop")
	if amzCfPop != "" {
		findings = append(findings, scanner.Finding{
			Category:   "cloud_region",
			Name:       "CloudFront POP",
			Value:      amzCfPop,
			Confidence: scanner.ConfCertain,
		})
	}

	return findings
}

func containsCI(s, substr string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(substr))
}
