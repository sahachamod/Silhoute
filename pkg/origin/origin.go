package origin

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/darkcipher/silhouette/pkg/httpclient"
	"github.com/darkcipher/silhouette/pkg/scanner"
)

type Finder struct {
	client  *httpclient.Client
	target  string
	timeout time.Duration
	verbose bool
}

type originCandidate struct {
	IP     string
	Source string
	Detail string
	Score  int
}

var cdnRanges = []struct {
	Name   string
	CIDRs  []string
}{
	{"Cloudflare", []string{
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
		"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
		"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
		"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	}},
	{"AWS CloudFront", []string{
		"13.32.0.0/15", "13.35.0.0/16", "13.224.0.0/14", "18.64.0.0/14",
		"18.68.0.0/16", "54.182.0.0/16", "54.192.0.0/16", "54.230.0.0/16",
		"54.239.128.0/18", "54.239.192.0/19", "70.132.0.0/18", "99.84.0.0/16",
		"130.176.0.0/16", "143.204.0.0/16", "144.220.0.0/16", "205.251.192.0/19",
	}},
	{"Akamai", []string{
		"23.0.0.0/12", "23.32.0.0/11", "23.64.0.0/14", "104.64.0.0/10",
	}},
	{"Fastly", []string{
		"23.235.32.0/20", "43.249.72.0/22", "103.244.50.0/24", "103.245.222.0/23",
		"103.245.224.0/24", "104.156.80.0/20", "151.101.0.0/16", "157.52.64.0/18",
	}},
}

var originSubdomains = []string{
	"direct", "origin", "real", "backend", "server", "ip", "host",
	"staging", "stage", "dev", "development", "test", "testing",
	"old", "legacy", "backup", "bak", "orig", "original",
	"beta", "alpha", "preview", "pre", "preprod",
	"internal", "intranet", "private", "local",
	"cp", "cpanel", "panel", "admin", "dashboard",
	"webmail", "mail2", "smtp2", "imap", "pop3",
	"ftp", "sftp", "ssh", "vpn", "rdp",
	"api", "api2", "api-internal", "gateway",
	"db", "database", "mysql", "postgres", "mongo",
	"jenkins", "ci", "cd", "deploy", "build",
	"docker", "k8s", "kubernetes", "swarm",
	"ns3", "ns4", "dns",
	"img", "images", "static2", "assets", "cdn-origin",
	"m", "mobile", "app",
}

func New(client *httpclient.Client, target string, timeout time.Duration, verbose bool) *Finder {
	return &Finder{client: client, target: target, timeout: timeout, verbose: verbose}
}

func (f *Finder) Discover(ctx context.Context) scanner.ModuleResult {
	start := time.Now()
	result := scanner.ModuleResult{Module: "origin"}

	host := extractHost(f.target)
	if host == "" {
		result.Error = "cannot extract host from target"
		result.Duration = time.Since(start).Seconds()
		return result
	}

	baseDomain := extractBaseDomain(host)

	targetIPs, err := net.LookupHost(host)
	if err != nil {
		result.Error = fmt.Sprintf("DNS lookup failed: %v", err)
		result.Duration = time.Since(start).Seconds()
		return result
	}

	isCDN := false
	cdnName := "Unknown CDN"
	var cdnIPs []string
	for _, ip := range targetIPs {
		name := identifyCDN(ip)
		if name != "" {
			isCDN = true
			cdnName = name
			cdnIPs = append(cdnIPs, ip)
		}
	}

	if !isCDN {
		resp, err := f.client.Get(ctx, f.target, nil)
		if err == nil {
			srv := strings.ToLower(resp.Headers.Get("Server"))
			if strings.Contains(srv, "cloudflare") || resp.Headers.Get("Cf-Ray") != "" {
				isCDN = true
				cdnName = "Cloudflare"
				cdnIPs = targetIPs
			} else if strings.Contains(srv, "cloudfront") || resp.Headers.Get("X-Amz-Cf-Id") != "" {
				isCDN = true
				cdnName = "AWS CloudFront"
				cdnIPs = targetIPs
			} else if resp.Headers.Get("X-Akamai-Transformed") != "" {
				isCDN = true
				cdnName = "Akamai"
				cdnIPs = targetIPs
			} else if strings.Contains(srv, "fastly") || resp.Headers.Get("X-Fastly-Request-ID") != "" {
				isCDN = true
				cdnName = "Fastly"
				cdnIPs = targetIPs
			}
		}
	}

	result.Findings = append(result.Findings, scanner.Finding{
		Category:   "origin_cdn",
		Name:       "CDN/Proxy Status",
		Value:      fmt.Sprintf("%s detected", cdnName),
		Confidence: scanner.ConfCertain,
		Details:    fmt.Sprintf("Target resolves to %s infrastructure — searching for real origin IP", cdnName),
		Evidence:   append([]string{fmt.Sprintf("Public IPs: %s", strings.Join(cdnIPs, ", "))}, fmt.Sprintf("CDN Provider: %s", cdnName)),
	})

	if !isCDN {
		result.Findings = append(result.Findings, scanner.Finding{
			Category:   "origin_direct",
			Name:       "No CDN Detected",
			Value:      "Target appears to be direct-hosted",
			Confidence: scanner.ConfHigh,
			Details:    "No CDN/WAF proxy detected — the resolved IP is likely the real server",
			Evidence:   []string{fmt.Sprintf("Resolved IPs: %s", strings.Join(targetIPs, ", "))},
		})
		result.Duration = time.Since(start).Seconds()
		return result
	}

	var candidates []originCandidate

	mxCandidates := f.checkMXRecords(ctx, baseDomain, cdnIPs)
	candidates = append(candidates, mxCandidates...)

	spfCandidates := f.checkSPFRecord(ctx, baseDomain, cdnIPs)
	candidates = append(candidates, spfCandidates...)

	subCandidates := f.checkOriginSubdomains(ctx, baseDomain, cdnIPs)
	candidates = append(candidates, subCandidates...)

	headerCandidates := f.checkHeaderLeaks(ctx)
	candidates = append(candidates, headerCandidates...)

	directCandidates := f.checkDirectConnect(ctx, host, cdnIPs)
	candidates = append(candidates, directCandidates...)

	if len(candidates) == 0 {
		result.Findings = append(result.Findings, scanner.Finding{
			Category:   "origin_result",
			Name:       "Origin IP Discovery",
			Value:      "No origin IP found",
			Confidence: scanner.ConfMedium,
			Details:    "Could not discover the real origin IP using passive techniques",
			Evidence: []string{
				"Checked: MX records, SPF records, subdomain resolution, header leaks, direct connect",
				"The origin server is well-hidden behind the CDN",
				"Try: Censys/Shodan SSL cert search, historical DNS records, or outbound callback testing",
			},
		})
		result.Duration = time.Since(start).Seconds()
		return result
	}

	ipScores := make(map[string]*originCandidate)
	for _, c := range candidates {
		if existing, ok := ipScores[c.IP]; ok {
			existing.Score += c.Score
			existing.Source += ", " + c.Source
			existing.Detail += " | " + c.Detail
		} else {
			cc := c
			ipScores[c.IP] = &cc
		}
	}

	var bestIP string
	bestScore := 0
	for ip, c := range ipScores {
		if c.Score > bestScore {
			bestScore = c.Score
			bestIP = ip
		}
	}

	allEvidence := make([]string, 0)

	if bestIP != "" {
		ptr, _ := net.LookupAddr(bestIP)
		ptrStr := "none"
		if len(ptr) > 0 {
			ptrStr = strings.Join(ptr, ", ")
		}

		confidence := scanner.ConfMedium
		confLabel := "Possible"
		if bestScore >= 6 {
			confidence = scanner.ConfCertain
			confLabel = "Confirmed"
		} else if bestScore >= 4 {
			confidence = scanner.ConfHigh
			confLabel = "Likely"
		}

		allEvidence = append(allEvidence,
			fmt.Sprintf("Origin IP: %s (confidence: %s, score: %d)", bestIP, confLabel, bestScore),
			fmt.Sprintf("PTR Record: %s", ptrStr),
			fmt.Sprintf("Sources: %s", ipScores[bestIP].Source),
		)

		result.Findings = append(result.Findings, scanner.Finding{
			Category:   "origin_found",
			Name:       "Real Origin IP Discovered",
			Value:      bestIP,
			Confidence: confidence,
			Details:    fmt.Sprintf("[%s] Origin server IP found with score %d/10 from multiple sources", confLabel, bestScore),
			Evidence:   allEvidence,
		})
	}

	for ip, c := range ipScores {
		if ip == bestIP {
			continue
		}
		ptr, _ := net.LookupAddr(ip)
		ptrStr := "none"
		if len(ptr) > 0 {
			ptrStr = strings.Join(ptr, ", ")
		}
		result.Findings = append(result.Findings, scanner.Finding{
			Category:   "origin_candidate",
			Name:       "Additional Origin Candidate",
			Value:      ip,
			Confidence: scanner.ConfMedium,
			Details:    fmt.Sprintf("Score: %d | PTR: %s", c.Score, ptrStr),
			Evidence:   []string{fmt.Sprintf("Sources: %s", c.Source), fmt.Sprintf("Details: %s", c.Detail)},
		})
	}

	sourceEvidence := make([]string, 0)
	for _, c := range candidates {
		sourceEvidence = append(sourceEvidence, fmt.Sprintf("[%s] %s → %s", c.Source, c.IP, c.Detail))
	}
	result.Findings = append(result.Findings, scanner.Finding{
		Category:   "origin_sources",
		Name:       "Discovery Sources",
		Value:      fmt.Sprintf("%d signals from %d IPs", len(candidates), len(ipScores)),
		Confidence: scanner.ConfCertain,
		Details:    "All techniques used and their results",
		Evidence:   sourceEvidence,
	})

	methodEvidence := []string{
		fmt.Sprintf("MX Record Analysis: %d candidate(s)", len(mxCandidates)),
		fmt.Sprintf("SPF Record Parsing: %d candidate(s)", len(spfCandidates)),
		fmt.Sprintf("Subdomain Resolution: %d candidate(s) from %d subdomains checked", len(subCandidates), len(originSubdomains)),
		fmt.Sprintf("HTTP Header Leak Check: %d candidate(s)", len(headerCandidates)),
		fmt.Sprintf("Direct IP Connect: %d candidate(s)", len(directCandidates)),
	}
	result.Findings = append(result.Findings, scanner.Finding{
		Category:   "origin_summary",
		Name:       "Origin Discovery Summary",
		Value:      fmt.Sprintf("%d total candidates", len(ipScores)),
		Confidence: scanner.ConfCertain,
		Details:    "Techniques used to discover origin IP behind CDN",
		Evidence:   methodEvidence,
	})

	result.Duration = time.Since(start).Seconds()
	return result
}

func (f *Finder) checkMXRecords(ctx context.Context, domain string, cdnIPs []string) []originCandidate {
	var candidates []originCandidate

	mxRecords, err := net.LookupMX(domain)
	if err != nil || len(mxRecords) == 0 {
		return candidates
	}

	for _, mx := range mxRecords {
		mxHost := strings.TrimSuffix(mx.Host, ".")
		ips, err := net.LookupHost(mxHost)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			if !isInCDNRange(ip) && !isIPv6(ip) {
				candidates = append(candidates, originCandidate{
					IP:     ip,
					Source: "MX Record",
					Detail: fmt.Sprintf("MX host %s (priority %d) resolves to non-CDN IP", mxHost, mx.Pref),
					Score:  3,
				})
			}
		}
	}

	return candidates
}

func (f *Finder) checkSPFRecord(ctx context.Context, domain string, cdnIPs []string) []originCandidate {
	var candidates []originCandidate

	txtRecords, err := net.LookupTXT(domain)
	if err != nil {
		return candidates
	}

	for _, txt := range txtRecords {
		if !strings.HasPrefix(txt, "v=spf1") {
			continue
		}

		parts := strings.Fields(txt)
		for _, part := range parts {
			if strings.HasPrefix(part, "ip4:") {
				ipStr := strings.TrimPrefix(part, "ip4:")
				ip := strings.Split(ipStr, "/")[0]
				if !isInCDNRange(ip) && net.ParseIP(ip) != nil {
					candidates = append(candidates, originCandidate{
						IP:     ip,
						Source: "SPF Record",
						Detail: fmt.Sprintf("SPF ip4:%s is a non-CDN IP authorized to send mail", ipStr),
						Score:  4,
					})
				}
			}

			if strings.HasPrefix(part, "a:") || part == "a" || strings.HasPrefix(part, "mx") {
				continue
			}

			if strings.HasPrefix(part, "include:") {
				incDomain := strings.TrimPrefix(part, "include:")
				incIPs, err := net.LookupHost(incDomain)
				if err != nil {
					continue
				}
				for _, ip := range incIPs {
					if !isInCDNRange(ip) && !isIPv6(ip) {
						candidates = append(candidates, originCandidate{
							IP:     ip,
							Source: "SPF Include",
							Detail: fmt.Sprintf("SPF include:%s resolves to non-CDN IP", incDomain),
							Score:  2,
						})
					}
				}
			}
		}
	}

	return candidates
}

func (f *Finder) checkOriginSubdomains(ctx context.Context, baseDomain string, cdnIPs []string) []originCandidate {
	var candidates []originCandidate

	type result struct {
		subdomain string
		ip        string
	}

	sem := make(chan struct{}, 30)
	resultCh := make(chan result, len(originSubdomains)*2)
	done := make(chan struct{})

	go func() {
		defer close(done)
		for _, sub := range originSubdomains {
			select {
			case <-ctx.Done():
				return
			case sem <- struct{}{}:
			}

			go func(sub string) {
				defer func() { <-sem }()
				fqdn := sub + "." + baseDomain
				ips, err := net.LookupHost(fqdn)
				if err != nil {
					return
				}
				for _, ip := range ips {
					if !isIPv6(ip) {
						resultCh <- result{subdomain: fqdn, ip: ip}
					}
				}
			}(sub)
		}

		for i := 0; i < cap(sem); i++ {
			sem <- struct{}{}
		}
	}()

	<-done
	close(resultCh)

	seen := make(map[string]bool)
	for r := range resultCh {
		if !isInCDNRange(r.ip) && !seen[r.ip] {
			seen[r.ip] = true
			score := 2
			sub := strings.Split(r.subdomain, ".")[0]
			if sub == "direct" || sub == "origin" || sub == "real" || sub == "backend" || sub == "server" {
				score = 4
			} else if sub == "mail" || sub == "mail2" || sub == "webmail" || sub == "smtp2" {
				score = 3
			} else if sub == "cpanel" || sub == "cp" || sub == "panel" || sub == "ftp" || sub == "ssh" {
				score = 3
			}

			candidates = append(candidates, originCandidate{
				IP:     r.ip,
				Source: "Subdomain",
				Detail: fmt.Sprintf("%s resolves to non-CDN IP (high-value subdomain)", r.subdomain),
				Score:  score,
			})
		}
	}

	return candidates
}

func (f *Finder) checkHeaderLeaks(ctx context.Context) []originCandidate {
	var candidates []originCandidate

	resp, err := f.client.Get(ctx, f.target, nil)
	if err != nil {
		return candidates
	}

	leakHeaders := []string{
		"X-Served-By", "X-Backend-Server", "X-Backend", "X-Real-IP",
		"X-Server-Addr", "X-Server-IP", "X-Host", "X-Forwarded-Server",
		"X-Origin-Server", "X-Upstream", "X-Upstream-Addr",
		"Via", "X-Via", "X-Served-From",
	}

	for _, hdr := range leakHeaders {
		val := resp.Headers.Get(hdr)
		if val == "" {
			continue
		}

		ip := extractIPFromValue(val)
		if ip != "" && !isInCDNRange(ip) {
			candidates = append(candidates, originCandidate{
				IP:     ip,
				Source: "Header Leak",
				Detail: fmt.Sprintf("Header %s: %s contains non-CDN IP", hdr, val),
				Score:  5,
			})
		}
	}

	errorPaths := []string{
		"/%00", "/..;/", "/<>", "/WEB-INF/web.xml",
	}

	for _, path := range errorPaths {
		select {
		case <-ctx.Done():
			return candidates
		default:
		}

		host := extractHost(f.target)
		scheme := "https"
		if strings.HasPrefix(f.target, "http://") {
			scheme = "http"
		}

		resp, err := f.client.Get(ctx, scheme+"://"+host+path, nil)
		if err != nil {
			continue
		}

		for _, hdr := range leakHeaders {
			val := resp.Headers.Get(hdr)
			if val == "" {
				continue
			}
			ip := extractIPFromValue(val)
			if ip != "" && !isInCDNRange(ip) {
				candidates = append(candidates, originCandidate{
					IP:     ip,
					Source: "Error Page Header",
					Detail: fmt.Sprintf("Error path %s leaked IP via %s: %s", path, hdr, val),
					Score:  5,
				})
			}
		}

		body := string(resp.Body)
		if ip := extractIPFromValue(body); ip != "" && !isInCDNRange(ip) {
			if len(body) < 2048 {
				candidates = append(candidates, originCandidate{
					IP:     ip,
					Source: "Error Page Body",
					Detail: fmt.Sprintf("Error page at %s leaked IP %s in response body", path, ip),
					Score:  4,
				})
			}
		}
	}

	return candidates
}

func (f *Finder) checkDirectConnect(ctx context.Context, host string, cdnIPs []string) []originCandidate {
	var candidates []originCandidate

	cname, err := net.LookupCNAME(host)
	if err == nil {
		cname = strings.TrimSuffix(cname, ".")
		if cname != host && !strings.Contains(strings.ToLower(cname), "cloudflare") &&
			!strings.Contains(strings.ToLower(cname), "cloudfront") &&
			!strings.Contains(strings.ToLower(cname), "akamai") &&
			!strings.Contains(strings.ToLower(cname), "fastly") {

			ips, err := net.LookupHost(cname)
			if err == nil {
				for _, ip := range ips {
					if !isInCDNRange(ip) && !isIPv6(ip) {
						candidates = append(candidates, originCandidate{
							IP:     ip,
							Source: "CNAME Chain",
							Detail: fmt.Sprintf("CNAME %s → %s resolves to non-CDN IP", host, cname),
							Score:  3,
						})
					}
				}
			}
		}
	}

	nsRecords, err := net.LookupNS(extractBaseDomain(host))
	if err == nil {
		for _, ns := range nsRecords {
			nsHost := strings.TrimSuffix(ns.Host, ".")
			ips, err := net.LookupHost(nsHost)
			if err != nil {
				continue
			}
			for _, ip := range ips {
				if !isInCDNRange(ip) && !isIPv6(ip) {
					isSelfHosted := strings.Contains(nsHost, extractBaseDomain(host))
					if isSelfHosted {
						candidates = append(candidates, originCandidate{
							IP:     ip,
							Source: "Self-Hosted NS",
							Detail: fmt.Sprintf("Self-hosted nameserver %s resolves to non-CDN IP", nsHost),
							Score:  3,
						})
					}
				}
			}
		}
	}

	return candidates
}

func extractHost(targetURL string) string {
	targetURL = strings.TrimPrefix(targetURL, "https://")
	targetURL = strings.TrimPrefix(targetURL, "http://")
	parts := strings.SplitN(targetURL, "/", 2)
	host := parts[0]
	host = strings.SplitN(host, ":", 2)[0]
	return host
}

func extractBaseDomain(host string) string {
	parts := strings.Split(host, ".")
	if len(parts) >= 2 {
		return parts[len(parts)-2] + "." + parts[len(parts)-1]
	}
	return host
}

func isInCDNRange(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}

	for _, cdn := range cdnRanges {
		for _, cidr := range cdn.CIDRs {
			_, network, err := net.ParseCIDR(cidr)
			if err != nil {
				continue
			}
			if network.Contains(ip) {
				return true
			}
		}
	}

	return false
}

func identifyCDN(ipStr string) string {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return ""
	}

	for _, cdn := range cdnRanges {
		for _, cidr := range cdn.CIDRs {
			_, network, err := net.ParseCIDR(cidr)
			if err != nil {
				continue
			}
			if network.Contains(ip) {
				return cdn.Name
			}
		}
	}

	return ""
}

func isIPv6(ip string) bool {
	return strings.Contains(ip, ":")
}

func extractIPFromValue(s string) string {
	if len(s) > 4096 {
		s = s[:4096]
	}
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r != '.' && r != ':' && (r < '0' || r > '9')
	})

	for _, part := range parts {
		part = strings.TrimSpace(part)
		ip := net.ParseIP(part)
		if ip != nil && ip.To4() != nil {
			if !strings.HasPrefix(part, "127.") && !strings.HasPrefix(part, "0.") &&
				!strings.HasPrefix(part, "10.") && !strings.HasPrefix(part, "192.168.") &&
				!strings.HasPrefix(part, "169.254.") && part != "255.255.255.255" {
				return part
			}
		}
	}

	return ""
}
