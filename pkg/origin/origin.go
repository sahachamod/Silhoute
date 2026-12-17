package origin

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/darkcipher/silhouette/pkg/httpclient"
	"github.com/darkcipher/silhouette/pkg/scanner"
)

type Finder struct {
	client     *httpclient.Client
	target     string
	timeout    time.Duration
	verbose    bool
	ShodanKey  string
	CensysID   string
	CensysKey  string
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

	// TLS cert verification: probe all candidate IPs to verify which ones actually
	// serve the target domain's certificate (the real origin vs just a mail server)
	certCandidates := f.verifyCertOnCandidates(ctx, host, candidates)
	candidates = append(candidates, certCandidates...)

	// Check if any discovered sibling IPs host the target domain cert
	siblingCandidates := f.checkSiblingIPs(ctx, host, candidates)
	candidates = append(candidates, siblingCandidates...)

	// Censys-style search: query certificate transparency + search engines
	// for IPs that serve the target's SSL certificate
	censysCandidates := f.searchCertIPs(ctx, host, baseDomain)
	candidates = append(candidates, censysCandidates...)

	// CrimeFlare / leaked Cloudflare origin databases
	crimeflareCandidates := f.queryCrimeFlare(ctx, host, baseDomain)
	candidates = append(candidates, crimeflareCandidates...)

	// Favicon hash based discovery — find IPs serving same favicon
	faviconCandidates, faviconHash := f.faviconHashDiscovery(ctx, host)
	candidates = append(candidates, faviconCandidates...)

	// SSL cert fingerprint — extract and report for manual search
	certFP := f.extractCertFingerprint(host)

	// Hosting provider range scan — if we know the domain uses a specific host,
	// scan nearby IP blocks for the matching TLS cert
	hostingCandidates := f.scanHostingProviderRanges(ctx, host, baseDomain)
	candidates = append(candidates, hostingCandidates...)

	// Always add search queries for manual verification
	searchEvidence := make([]string, 0)
	if certFP != "" {
		searchEvidence = append(searchEvidence,
			fmt.Sprintf("Shodan: ssl.cert.fingerprint:%s", certFP),
			fmt.Sprintf("Censys: services.tls.certificates.leaf.fingerprint_sha256:%s", certFP),
		)
	}
	if faviconHash != "" {
		searchEvidence = append(searchEvidence,
			fmt.Sprintf("Shodan: http.favicon.hash:%s", faviconHash),
		)
	}
	searchEvidence = append(searchEvidence,
		fmt.Sprintf("Shodan: ssl.cert.subject.cn:%s", host),
		fmt.Sprintf("Censys: services.tls.certificates.leaf.names:%s", host),
	)
	result.Findings = append(result.Findings, scanner.Finding{
		Category:   "origin_search",
		Name:       "Shodan/Censys Search Queries",
		Value:      "Copy these to find the origin IP",
		Confidence: scanner.ConfCertain,
		Details:    "Use these queries on Shodan.io or Censys.io to find all IPs serving this domain's cert/favicon",
		Evidence:   searchEvidence,
	})

	if len(candidates) == 0 {
		result.Findings = append(result.Findings, scanner.Finding{
			Category:   "origin_result",
			Name:       "Origin IP Discovery",
			Value:      "No origin IP found via passive techniques",
			Confidence: scanner.ConfMedium,
			Details:    "Use the Shodan/Censys search queries above to find the real origin IP",
			Evidence: []string{
				"Checked: MX, SPF, 72 subdomains, headers, DNS history, CrimeFlare, favicon hash, cert fingerprint",
				"The origin server is well-hidden behind the CDN — no passive trail exists",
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

		// Port scan the real origin IP
		openPorts := f.scanOriginPorts(ctx, bestIP)
		if len(openPorts) > 0 {
			portEvidence := make([]string, 0, len(openPorts))
			for _, p := range openPorts {
				entry := fmt.Sprintf("%d/tcp (%s)", p.port, p.service)
				if p.banner != "" {
					entry += fmt.Sprintf(" — %s", p.banner)
				}
				portEvidence = append(portEvidence, entry)
			}
			result.Findings = append(result.Findings, scanner.Finding{
				Category:   "origin_ports",
				Name:       "Origin Server Open Ports",
				Value:      fmt.Sprintf("%d ports open on %s", len(openPorts), bestIP),
				Confidence: scanner.ConfCertain,
				Details:    "Direct port scan of the real origin IP (bypassing CDN)",
				Evidence:   portEvidence,
			})

			// Flag dangerous ports
			dangerous := map[int]string{
				21: "FTP — may allow anonymous login", 22: "SSH — brute force target",
				23: "Telnet — plaintext, no encryption", 445: "SMB — lateral movement",
				3306: "MySQL — if exposed, database at risk", 5432: "PostgreSQL — if exposed, database at risk",
				3389: "RDP — brute force / BlueKeep", 6379: "Redis — often unauthenticated",
				9200: "Elasticsearch — often unauthenticated", 27017: "MongoDB — often unauthenticated",
				2375: "Docker API — remote code execution", 11211: "Memcached — amplification",
				5900: "VNC — brute force target",
			}
			for _, p := range openPorts {
				if note, ok := dangerous[p.port]; ok {
					result.Findings = append(result.Findings, scanner.Finding{
						Category:   "origin_risk",
						Name:       fmt.Sprintf("Origin High-Risk Port: %d", p.port),
						Value:      p.service,
						Confidence: scanner.ConfCertain,
						Details:    fmt.Sprintf("EXPOSED ON REAL SERVER: %s", note),
					})
				}
			}
		} else {
			result.Findings = append(result.Findings, scanner.Finding{
				Category:   "origin_ports",
				Name:       "Origin Server Ports",
				Value:      "No common ports open or filtered",
				Confidence: scanner.ConfMedium,
				Details:    fmt.Sprintf("Port scan of %s returned no open ports — firewall may be filtering", bestIP),
			})
		}

		// Direct HTTP probe of origin
		httpFindings := f.probeOriginHTTP(ctx, bestIP, host)
		result.Findings = append(result.Findings, httpFindings...)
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
		fmt.Sprintf("TLS Cert Verification: %d candidate(s)", len(certCandidates)),
		fmt.Sprintf("Subnet Cert Scan: %d candidate(s)", len(siblingCandidates)),
		fmt.Sprintf("Censys/DNS History/Provider: %d candidate(s)", len(censysCandidates)),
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

func (f *Finder) scanHostingProviderRanges(ctx context.Context, targetHost, baseDomain string) []originCandidate {
	var candidates []originCandidate

	// Step 1: Use crt.sh to find all IPs that have ever been associated with certs for this domain
	crtIPs := f.queryCrtShIPs(ctx, targetHost, baseDomain)
	for _, ip := range crtIPs {
		if !isInCDNRange(ip) && !isIPv6(ip) {
			if matchesCert(ip, targetHost) {
				candidates = append(candidates, originCandidate{
					IP:     ip,
					Source: "CT Log + Cert Match",
					Detail: fmt.Sprintf("Certificate Transparency + TLS verification confirms %s serves %s", ip, targetHost),
					Score:  9,
				})
			}
		}
	}

	// Step 2: Try common hosting provider nameservers to resolve the domain
	// Some providers expose the real IP through their own DNS
	hostingNS := []struct {
		name string
		ns   string
	}{
		{"Hostinger", "ns1.dns-parking.com:53"},
		{"Hostinger2", "ns2.dns-parking.com:53"},
		{"GoDaddy", "ns1.domaincontrol.com:53"},
		{"Namecheap", "dns1.registrar-servers.com:53"},
		{"DigitalOcean", "ns1.digitalocean.com:53"},
		{"Linode", "ns1.linode.com:53"},
		{"Vultr", "ns1.vultr.com:53"},
		{"Hetzner", "hydrogen.ns.hetzner.com:53"},
		{"OVH", "dns100.ovh.net:53"},
	}

	for _, hns := range hostingNS {
		select {
		case <-ctx.Done():
			return candidates
		default:
		}

		r := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{Timeout: 2 * time.Second}
				return d.DialContext(ctx, "udp", hns.ns)
			},
		}

		resolved, err := r.LookupHost(ctx, targetHost)
		if err != nil {
			continue
		}

		for _, ip := range resolved {
			if isIPv6(ip) || isInCDNRange(ip) {
				continue
			}
			if matchesCert(ip, targetHost) {
				candidates = append(candidates, originCandidate{
					IP:     ip,
					Source: hns.name + " NS + Cert Match",
					Detail: fmt.Sprintf("%s nameserver resolved %s to %s with valid TLS cert", hns.name, targetHost, ip),
					Score:  9,
				})
			}
		}
	}

	return candidates
}

func (f *Finder) queryCrtShIPs(ctx context.Context, host, baseDomain string) []string {
	var ips []string

	// crt.sh returns cert details including IPs from OCSP/validation
	crtURL := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", baseDomain)
	resp, err := f.client.Get(ctx, crtURL, map[string]string{
		"Accept": "application/json",
	})
	if err != nil {
		return ips
	}

	body := string(resp.Body)

	// Extract all unique domain names from cert entries
	var certDomains []string
	seen := make(map[string]bool)

	// Parse common_name and name_value fields
	for _, field := range []string{"common_name", "name_value"} {
		idx := 0
		for {
			key := fmt.Sprintf(`"%s":"`, field)
			pos := strings.Index(body[idx:], key)
			if pos == -1 {
				break
			}
			start := idx + pos + len(key)
			end := strings.Index(body[start:], `"`)
			if end == -1 {
				break
			}
			val := body[start : start+end]
			// Split multiline values (crt.sh returns newline-separated names)
			for _, name := range strings.Split(val, "\\n") {
				name = strings.TrimSpace(name)
				name = strings.TrimPrefix(name, "*.")
				if name != "" && !seen[name] && strings.Contains(name, baseDomain) {
					seen[name] = true
					certDomains = append(certDomains, name)
				}
			}
			idx = start + end
		}
	}

	// Resolve each cert domain and check if it's a non-CDN IP
	ipSeen := make(map[string]bool)
	for _, domain := range certDomains {
		if len(ips) > 20 {
			break
		}
		resolved, err := net.LookupHost(domain)
		if err != nil {
			continue
		}
		for _, ip := range resolved {
			if !ipSeen[ip] && !isIPv6(ip) {
				ipSeen[ip] = true
				ips = append(ips, ip)
			}
		}
	}

	return ips
}

func (f *Finder) queryCrimeFlare(ctx context.Context, host, baseDomain string) []originCandidate {
	var candidates []originCandidate

	// Query multiple free Cloudflare-origin lookup services
	lookupURLs := []struct {
		name string
		url  string
	}{
		{"CrimeFlare", fmt.Sprintf("http://www.crimeflare.org:82/cgi-bin/cfsearch.cgi?q=%s", baseDomain)},
		{"CloudFail DB", fmt.Sprintf("https://raw.githubusercontent.com/m0rtem/CloudFail/master/data/target.txt")},
	}

	for _, lookup := range lookupURLs {
		select {
		case <-ctx.Done():
			return candidates
		default:
		}

		resp, err := f.client.Get(ctx, lookup.url, nil)
		if err != nil {
			continue
		}

		body := string(resp.Body)
		if strings.Contains(body, baseDomain) || lookup.name == "CrimeFlare" {
			ips := extractAllIPs(body)
			for _, ip := range ips {
				if !isInCDNRange(ip) {
					// Verify the cert matches
					if matchesCert(ip, host) {
						candidates = append(candidates, originCandidate{
							IP:     ip,
							Source: lookup.name + " + Cert Match",
							Detail: fmt.Sprintf("%s database found %s → %s with valid TLS cert", lookup.name, baseDomain, ip),
							Score:  8,
						})
					} else {
						candidates = append(candidates, originCandidate{
							IP:     ip,
							Source: lookup.name,
							Detail: fmt.Sprintf("%s database entry for %s → %s", lookup.name, baseDomain, ip),
							Score:  2,
						})
					}
				}
			}
		}
	}

	return candidates
}

func (f *Finder) faviconHashDiscovery(ctx context.Context, host string) ([]originCandidate, string) {
	var candidates []originCandidate

	scheme := "https"
	if strings.HasPrefix(f.target, "http://") {
		scheme = "http"
	}

	// Try common favicon paths
	faviconURLs := []string{
		scheme + "://" + host + "/favicon.ico",
		scheme + "://" + host + "/apple-touch-icon.png",
	}

	for _, favURL := range faviconURLs {
		resp, err := f.client.Get(ctx, favURL, nil)
		if err != nil || resp.StatusCode != 200 || len(resp.Body) < 100 {
			continue
		}

		// Calculate MurmurHash3 (Shodan uses this for favicon matching)
		hash := murmur3Hash32(resp.Body)
		hashStr := fmt.Sprintf("%d", hash)

		return candidates, hashStr
	}

	return candidates, ""
}

func (f *Finder) extractCertFingerprint(host string) string {
	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 5 * time.Second},
		"tcp",
		host+":443",
		&tls.Config{InsecureSkipVerify: true},
	)
	if err != nil {
		return ""
	}
	defer conn.Close()

	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return ""
	}

	// SHA-256 fingerprint of the leaf cert
	hash := sha256Sum(certs[0].Raw)
	return hash
}

func sha256Sum(data []byte) string {
	h := sha256.Sum256(data)
	return fmt.Sprintf("%x", h)
}

// MurmurHash3 32-bit (compatible with Shodan favicon hash)
func murmur3Hash32(data []byte) int32 {
	// Base64 encode first (Shodan uses base64 of favicon)
	encoded := base64Encode(data)
	bdata := []byte(encoded)

	var h1 uint32 = 0
	const c1 = 0xcc9e2d51
	const c2 = 0x1b873593

	nblocks := len(bdata) / 4
	for i := 0; i < nblocks; i++ {
		k1 := uint32(bdata[i*4]) | uint32(bdata[i*4+1])<<8 | uint32(bdata[i*4+2])<<16 | uint32(bdata[i*4+3])<<24
		k1 *= c1
		k1 = (k1 << 15) | (k1 >> 17)
		k1 *= c2
		h1 ^= k1
		h1 = (h1 << 13) | (h1 >> 19)
		h1 = h1*5 + 0xe6546b64
	}

	tail := bdata[nblocks*4:]
	var k1 uint32
	switch len(tail) {
	case 3:
		k1 ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k1 ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k1 ^= uint32(tail[0])
		k1 *= c1
		k1 = (k1 << 15) | (k1 >> 17)
		k1 *= c2
		h1 ^= k1
	}

	h1 ^= uint32(len(bdata))
	h1 ^= h1 >> 16
	h1 *= 0x85ebca6b
	h1 ^= h1 >> 13
	h1 *= 0xc2b2ae35
	h1 ^= h1 >> 16

	return int32(h1)
}

func base64Encode(data []byte) string {
	const enc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var result []byte
	for i := 0; i < len(data); i += 3 {
		var b0, b1, b2 byte
		b0 = data[i]
		if i+1 < len(data) {
			b1 = data[i+1]
		}
		if i+2 < len(data) {
			b2 = data[i+2]
		}
		result = append(result, enc[(b0>>2)&0x3f])
		result = append(result, enc[((b0<<4)|(b1>>4))&0x3f])
		if i+1 < len(data) {
			result = append(result, enc[((b1<<2)|(b2>>6))&0x3f])
		} else {
			result = append(result, '=')
		}
		if i+2 < len(data) {
			result = append(result, enc[b2&0x3f])
		} else {
			result = append(result, '=')
		}
	}
	// Add newlines every 76 chars (standard base64 formatting that Shodan expects)
	var formatted []byte
	for i, c := range result {
		if i > 0 && i%76 == 0 {
			formatted = append(formatted, '\n')
		}
		formatted = append(formatted, c)
	}
	formatted = append(formatted, '\n')
	return string(formatted)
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

type originPort struct {
	port    int
	service string
	banner  string
}

var originScanPorts = map[int]string{
	21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
	80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
	993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
	2049: "NFS", 2375: "Docker", 3000: "Grafana", 3306: "MySQL",
	3389: "RDP", 4443: "HTTPS-Alt", 5432: "PostgreSQL", 5900: "VNC",
	5601: "Kibana", 6379: "Redis", 6443: "K8s-API", 8000: "HTTP-Dev",
	8080: "HTTP-Alt", 8443: "HTTPS-Alt", 8888: "HTTP-Alt2",
	9090: "Console", 9200: "Elasticsearch", 9443: "VSphere",
	11211: "Memcached", 27017: "MongoDB",
}

func (f *Finder) scanOriginPorts(ctx context.Context, ip string) []originPort {
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		sem  = make(chan struct{}, 50)
		open []originPort
	)

	for port, service := range originScanPorts {
		select {
		case <-ctx.Done():
			return open
		default:
		}

		wg.Add(1)
		sem <- struct{}{}

		go func(p int, svc string) {
			defer wg.Done()
			defer func() { <-sem }()

			addr := net.JoinHostPort(ip, fmt.Sprintf("%d", p))
			conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
			if err != nil {
				return
			}
			defer conn.Close()

			op := originPort{port: p, service: svc}

			conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 512)
			n, err := conn.Read(buf)
			if err == nil && n > 0 {
				banner := strings.TrimSpace(string(buf[:n]))
				banner = strings.Map(func(r rune) rune {
					if r < 32 || r > 126 {
						return -1
					}
					return r
				}, banner)
				if len(banner) > 100 {
					banner = banner[:100]
				}
				op.banner = banner
			}

			mu.Lock()
			open = append(open, op)
			mu.Unlock()
		}(port, service)
	}

	wg.Wait()
	sort.Slice(open, func(i, j int) bool { return open[i].port < open[j].port })
	return open
}

func (f *Finder) probeOriginHTTP(ctx context.Context, originIP, originalHost string) []scanner.Finding {
	var findings []scanner.Finding

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return net.DialTimeout("tcp", fmt.Sprintf("%s:443", originIP), 5*time.Second)
		},
	}
	directClient := &http.Client{Transport: transport, Timeout: 10 * time.Second}

	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+originalHost+"/", nil)
	if err != nil {
		return findings
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")

	resp, err := directClient.Do(req)
	if err != nil {
		// Try HTTP instead
		transport80 := &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return net.DialTimeout("tcp", fmt.Sprintf("%s:80", originIP), 5*time.Second)
			},
		}
		client80 := &http.Client{Transport: transport80, Timeout: 10 * time.Second}
		req80, _ := http.NewRequestWithContext(ctx, "GET", "http://"+originalHost+"/", nil)
		if req80 != nil {
			req80.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
			resp, err = client80.Do(req80)
		}
		if err != nil {
			findings = append(findings, scanner.Finding{
				Category:   "origin_http",
				Name:       "Direct HTTP Probe",
				Value:      "Connection refused",
				Confidence: scanner.ConfCertain,
				Details:    fmt.Sprintf("Cannot connect to %s directly — origin may require CDN routing or firewall blocks direct access", originIP),
			})
			return findings
		}
	}
	defer resp.Body.Close()

	evidence := []string{
		fmt.Sprintf("Direct URL: https://%s → routed to %s", originalHost, originIP),
		fmt.Sprintf("Status: HTTP %d %s", resp.StatusCode, resp.Status),
		fmt.Sprintf("Server: %s", resp.Header.Get("Server")),
	}

	// Collect exposed headers
	interestingHeaders := []string{
		"X-Powered-By", "Server", "X-AspNet-Version", "X-Runtime",
		"X-Generator", "X-Drupal-Cache", "X-WordPress",
		"X-Request-Id", "X-Correlation-Id",
	}
	for _, h := range interestingHeaders {
		if v := resp.Header.Get(h); v != "" {
			evidence = append(evidence, fmt.Sprintf("%s: %s", h, v))
		}
	}

	name := "Origin Direct Access"
	detail := fmt.Sprintf("Origin server at %s responds to direct HTTP requests (CDN bypassed)", originIP)
	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		name = "Origin Directly Accessible"
		detail = fmt.Sprintf("CRITICAL: Origin server at %s serves content directly — CDN/WAF can be completely bypassed", originIP)
	} else if resp.StatusCode == 403 {
		detail = fmt.Sprintf("Origin at %s returns 403 for direct access — may have IP whitelist", originIP)
	} else if resp.StatusCode >= 500 {
		detail = fmt.Sprintf("Origin at %s returns server error — may not expect direct connections", originIP)
	}

	findings = append(findings, scanner.Finding{
		Category:   "origin_http",
		Name:       name,
		Value:      fmt.Sprintf("HTTP %d on %s", resp.StatusCode, originIP),
		Confidence: scanner.ConfCertain,
		Details:    detail,
		Evidence:   evidence,
	})

	// Try accessing without Host header (use IP directly)
	reqDirect, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("https://%s/", originIP), nil)
	if err == nil {
		reqDirect.Header.Set("User-Agent", "Mozilla/5.0")
		transportDirect := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
		clientDirect := &http.Client{Transport: transportDirect, Timeout: 10 * time.Second}
		respDirect, err := clientDirect.Do(reqDirect)
		if err == nil {
			defer respDirect.Body.Close()
			certInfo := ""
			if respDirect.TLS != nil && len(respDirect.TLS.PeerCertificates) > 0 {
				cert := respDirect.TLS.PeerCertificates[0]
				certInfo = fmt.Sprintf("CN=%s, SANs=%s", cert.Subject.CommonName, strings.Join(cert.DNSNames, ", "))
			}
			directEvidence := []string{
				fmt.Sprintf("Direct IP URL: https://%s/", originIP),
				fmt.Sprintf("Status: HTTP %d", respDirect.StatusCode),
				fmt.Sprintf("Server: %s", respDirect.Header.Get("Server")),
			}
			if certInfo != "" {
				directEvidence = append(directEvidence, fmt.Sprintf("TLS Cert: %s", certInfo))
			}
			findings = append(findings, scanner.Finding{
				Category:   "origin_direct_ip",
				Name:       "Origin IP Direct TLS",
				Value:      fmt.Sprintf("HTTP %d", respDirect.StatusCode),
				Confidence: scanner.ConfCertain,
				Details:    fmt.Sprintf("Direct HTTPS connection to %s without hostname", originIP),
				Evidence:   directEvidence,
			})
		}
	}

	return findings
}

func (f *Finder) searchCertIPs(ctx context.Context, host, baseDomain string) []originCandidate {
	var candidates []originCandidate

	// Method 1: Use Censys search (free tier) to find IPs serving this domain's cert
	censysIPs := f.queryCensysSearch(ctx, host)
	for _, ip := range censysIPs {
		if !isInCDNRange(ip) && !isIPv6(ip) {
			if matchesCert(ip, host) {
				candidates = append(candidates, originCandidate{
					IP:     ip,
					Source: "Censys Cert Search",
					Detail: fmt.Sprintf("Censys found IP %s serving TLS cert for %s", ip, host),
					Score:  6,
				})
			}
		}
	}

	// Method 2: Search via DNS history / aggregator endpoints
	histIPs := f.queryDNSHistory(ctx, host)
	for _, ip := range histIPs {
		if !isInCDNRange(ip) && !isIPv6(ip) {
			// Verify with TLS cert — only add if cert matches or at least port 80/443 is open
			if matchesCert(ip, host) {
				candidates = append(candidates, originCandidate{
					IP:     ip,
					Source: "DNS History + Cert Match",
					Detail: fmt.Sprintf("Historical IP %s serves valid TLS cert for %s — CONFIRMED ORIGIN", ip, host),
					Score:  8,
				})
			} else {
				// Check if port 80 or 443 is reachable
				conn, err := net.DialTimeout("tcp", ip+":443", 3*time.Second)
				if err == nil {
					conn.Close()
					candidates = append(candidates, originCandidate{
						IP:     ip,
						Source: "DNS History",
						Detail: fmt.Sprintf("Historical DNS %s → %s (port 443 open, cert mismatch)", host, ip),
						Score:  2,
					})
				}
			}
		}
	}

	// Method 3: SecurityTrails-style ping check for common hosting providers
	providerIPs := f.queryProviderDNS(ctx, host, baseDomain)
	for _, ip := range providerIPs {
		if !isInCDNRange(ip) && !isIPv6(ip) {
			if matchesCert(ip, host) {
				candidates = append(candidates, originCandidate{
					IP:     ip,
					Source: "Provider DNS Discovery",
					Detail: fmt.Sprintf("Hosting provider DNS resolved %s to %s with matching cert", host, ip),
					Score:  6,
				})
			}
		}
	}

	// Method 4: Shodan API search (requires --shodan-key)
	if f.ShodanKey != "" {
		shodanIPs := f.queryShodanAPI(ctx, host)
		for _, ip := range shodanIPs {
			if !isInCDNRange(ip) && !isIPv6(ip) {
				if matchesCert(ip, host) {
					candidates = append(candidates, originCandidate{
						IP:     ip,
						Source: "Shodan API + Cert Match",
						Detail: fmt.Sprintf("Shodan SSL cert search found %s serving %s — CONFIRMED", ip, host),
						Score:  10,
					})
				} else {
					candidates = append(candidates, originCandidate{
						IP:     ip,
						Source: "Shodan API",
						Detail: fmt.Sprintf("Shodan found %s associated with %s", ip, host),
						Score:  4,
					})
				}
			}
		}
	}

	// Method 5: Censys API search (requires --censys-id and --censys-secret)
	if f.CensysID != "" && f.CensysKey != "" {
		censysAuthIPs := f.queryCensysAuthAPI(ctx, host)
		for _, ip := range censysAuthIPs {
			if !isInCDNRange(ip) && !isIPv6(ip) {
				if matchesCert(ip, host) {
					candidates = append(candidates, originCandidate{
						IP:     ip,
						Source: "Censys API + Cert Match",
						Detail: fmt.Sprintf("Censys authenticated search found %s serving %s — CONFIRMED", ip, host),
						Score:  10,
					})
				} else {
					candidates = append(candidates, originCandidate{
						IP:     ip,
						Source: "Censys API",
						Detail: fmt.Sprintf("Censys found %s associated with %s", ip, host),
						Score:  4,
					})
				}
			}
		}
	}

	return candidates
}

func (f *Finder) queryCensysSearch(ctx context.Context, host string) []string {
	var ips []string

	// Query Censys via their public search API (no auth needed for basic search)
	searchURL := fmt.Sprintf("https://search.censys.io/api/v2/hosts/search?q=services.tls.certificates.leaf.names:%s&per_page=25", host)
	resp, err := f.client.Get(ctx, searchURL, map[string]string{
		"Accept": "application/json",
	})
	if err != nil {
		return ips
	}

	// Parse IPs from the response body
	body := string(resp.Body)
	ips = append(ips, extractAllIPs(body)...)

	return ips
}

func (f *Finder) queryShodanAPI(ctx context.Context, host string) []string {
	var ips []string

	searchURL := fmt.Sprintf("https://api.shodan.io/shodan/host/search?key=%s&query=ssl.cert.subject.cn:%s", f.ShodanKey, host)
	resp, err := f.client.Get(ctx, searchURL, map[string]string{
		"Accept": "application/json",
	})
	if err != nil {
		return ips
	}

	body := string(resp.Body)

	// Extract "ip_str" values from JSON
	idx := 0
	for {
		key := `"ip_str":"`
		pos := strings.Index(body[idx:], key)
		if pos == -1 {
			break
		}
		start := idx + pos + len(key)
		end := strings.Index(body[start:], `"`)
		if end == -1 {
			break
		}
		ipStr := body[start : start+end]
		if net.ParseIP(ipStr) != nil {
			ips = append(ips, ipStr)
		}
		idx = start + end
	}

	// Also try favicon hash search
	if len(ips) == 0 {
		// Get favicon hash
		_, faviconHash := f.faviconHashDiscovery(ctx, host)
		if faviconHash != "" {
			favURL := fmt.Sprintf("https://api.shodan.io/shodan/host/search?key=%s&query=http.favicon.hash:%s", f.ShodanKey, faviconHash)
			resp, err := f.client.Get(ctx, favURL, map[string]string{
				"Accept": "application/json",
			})
			if err == nil {
				favBody := string(resp.Body)
				fidx := 0
				for {
					key := `"ip_str":"`
					pos := strings.Index(favBody[fidx:], key)
					if pos == -1 {
						break
					}
					start := fidx + pos + len(key)
					end := strings.Index(favBody[start:], `"`)
					if end == -1 {
						break
					}
					ipStr := favBody[start : start+end]
					if net.ParseIP(ipStr) != nil {
						ips = append(ips, ipStr)
					}
					fidx = start + end
				}
			}
		}
	}

	// Deduplicate
	seen := make(map[string]bool)
	var unique []string
	for _, ip := range ips {
		if !seen[ip] {
			seen[ip] = true
			unique = append(unique, ip)
		}
	}
	return unique
}

func (f *Finder) queryCensysAuthAPI(ctx context.Context, host string) []string {
	var ips []string

	// Censys API v2 authenticated search
	searchURL := fmt.Sprintf("https://search.censys.io/api/v2/hosts/search?q=services.tls.certificates.leaf.names:%s&per_page=100", host)

	// Use basic auth with Censys API ID and Secret
	authHeader := base64Encode([]byte(f.CensysID + ":" + f.CensysKey))
	authHeader = strings.TrimSpace(authHeader)
	resp, err := f.client.Get(ctx, searchURL, map[string]string{
		"Accept":        "application/json",
		"Authorization": "Basic " + authHeader,
	})
	if err != nil {
		return ips
	}

	body := string(resp.Body)

	// Extract IP from "ip" fields in result
	idx := 0
	for {
		key := `"ip":"`
		pos := strings.Index(body[idx:], key)
		if pos == -1 {
			break
		}
		start := idx + pos + len(key)
		end := strings.Index(body[start:], `"`)
		if end == -1 {
			break
		}
		ipStr := body[start : start+end]
		if net.ParseIP(ipStr) != nil {
			ips = append(ips, ipStr)
		}
		idx = start + end
	}

	seen := make(map[string]bool)
	var unique []string
	for _, ip := range ips {
		if !seen[ip] {
			seen[ip] = true
			unique = append(unique, ip)
		}
	}
	return unique
}

func (f *Finder) queryDNSHistory(ctx context.Context, host string) []string {
	var allIPs []string

	// Method: Use ViewDNS.info IP history (no API key needed)
	viewdnsURL := fmt.Sprintf("https://viewdns.info/iphistory/?domain=%s", extractBaseDomain(host))
	resp, err := f.client.Get(ctx, viewdnsURL, map[string]string{
		"Accept": "text/html",
	})
	if err == nil {
		allIPs = append(allIPs, extractAllIPs(string(resp.Body))...)
	}

	// Method: Use rapiddns.io
	rapiddnsURL := fmt.Sprintf("https://rapiddns.io/s/%s?full=1", host)
	resp, err = f.client.Get(ctx, rapiddnsURL, map[string]string{
		"Accept": "text/html",
	})
	if err == nil {
		allIPs = append(allIPs, extractAllIPs(string(resp.Body))...)
	}

	// Deduplicate
	seen := make(map[string]bool)
	var unique []string
	for _, ip := range allIPs {
		if !seen[ip] {
			seen[ip] = true
			unique = append(unique, ip)
		}
	}
	return unique
}

func (f *Finder) queryProviderDNS(ctx context.Context, host, baseDomain string) []string {
	var ips []string

	// Try resolving the domain without CDN proxy by using different DNS resolvers
	// Some providers leak the origin via specific DNS configurations
	resolvers := []string{
		"8.8.8.8:53",
		"1.1.1.1:53",
		"9.9.9.9:53",
		"208.67.222.222:53",
	}

	for _, resolver := range resolvers {
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{Timeout: 3 * time.Second}
				return d.DialContext(ctx, "udp", resolver)
			},
		}

		resolved, err := r.LookupHost(ctx, host)
		if err != nil {
			continue
		}

		for _, ip := range resolved {
			if !isIPv6(ip) {
				ips = append(ips, ip)
			}
		}

		// Also try common origin subdomains that might have different DNS
		originPrefixes := []string{"origin." + baseDomain, "direct." + baseDomain, host}
		for _, prefix := range originPrefixes {
			resolved, err := r.LookupHost(ctx, prefix)
			if err != nil {
				continue
			}
			for _, ip := range resolved {
				if !isIPv6(ip) {
					ips = append(ips, ip)
				}
			}
		}
	}

	seen := make(map[string]bool)
	var unique []string
	for _, ip := range ips {
		if !seen[ip] {
			seen[ip] = true
			unique = append(unique, ip)
		}
	}
	return unique
}

func extractAllIPs(body string) []string {
	var ips []string
	seen := make(map[string]bool)

	// Extract IPs using precise pattern matching
	// Look for X.X.X.X where each X is 1-3 digits
	for i := 0; i < len(body)-6; i++ {
		if body[i] < '0' || body[i] > '9' {
			continue
		}
		// Check that the char before is not a digit (avoid matching partial numbers)
		if i > 0 && body[i-1] >= '0' && body[i-1] <= '9' {
			continue
		}

		end := i
		dots := 0
		for end < len(body) && end-i < 16 {
			if body[end] == '.' {
				dots++
				if dots > 3 {
					break
				}
			} else if body[end] < '0' || body[end] > '9' {
				break
			}
			end++
		}

		if dots != 3 || end-i < 7 {
			continue
		}

		// Ensure the char after is not a digit
		if end < len(body) && body[end] >= '0' && body[end] <= '9' {
			continue
		}

		candidate := body[i:end]
		ip := net.ParseIP(candidate)
		if ip == nil || ip.To4() == nil {
			continue
		}

		ipStr := ip.String()
		if seen[ipStr] {
			continue
		}

		// Skip private, reserved, and bogus IPs
		octets := strings.Split(ipStr, ".")
		if len(octets) != 4 {
			continue
		}

		first := octets[0]
		if first == "127" || first == "0" || first == "10" || first == "255" {
			continue
		}
		if first == "192" && octets[1] == "168" {
			continue
		}
		if first == "169" && octets[1] == "254" {
			continue
		}
		if first == "172" {
			second := 0
			fmt.Sscanf(octets[1], "%d", &second)
			if second >= 16 && second <= 31 {
				continue
			}
		}
		// Skip IPs ending in .0 or .255 (network/broadcast)
		if octets[3] == "0" || octets[3] == "255" {
			continue
		}

		seen[ipStr] = true
		ips = append(ips, ipStr)
	}

	return ips
}

func (f *Finder) verifyCertOnCandidates(ctx context.Context, targetHost string, existing []originCandidate) []originCandidate {
	var candidates []originCandidate
	seen := make(map[string]bool)

	for _, c := range existing {
		if seen[c.IP] {
			continue
		}
		seen[c.IP] = true

		select {
		case <-ctx.Done():
			return candidates
		default:
		}

		if matchesCert(c.IP, targetHost) {
			candidates = append(candidates, originCandidate{
				IP:     c.IP,
				Source: "TLS Cert Match",
				Detail: fmt.Sprintf("IP %s serves a TLS certificate valid for %s — confirmed as real origin", c.IP, targetHost),
				Score:  5,
			})
		}
	}

	return candidates
}

func (f *Finder) checkSiblingIPs(ctx context.Context, targetHost string, existing []originCandidate) []originCandidate {
	var candidates []originCandidate

	seen := make(map[string]bool)
	for _, c := range existing {
		seen[c.IP] = true
	}

	// For each candidate IP, check nearby IPs in the same /24 subnet
	// This catches cases where the web server is on a different IP in the same hosting block
	checkedSubnets := make(map[string]bool)

	for _, c := range existing {
		parts := strings.Split(c.IP, ".")
		if len(parts) != 4 {
			continue
		}
		subnet := parts[0] + "." + parts[1] + "." + parts[2]
		if checkedSubnets[subnet] {
			continue
		}
		checkedSubnets[subnet] = true

		// Scan key IPs in the /24: .1, .2, and nearby the known IP
		baseOctet := 0
		fmt.Sscanf(parts[3], "%d", &baseOctet)

		checkIPs := []int{1, 2}
		for delta := -3; delta <= 3; delta++ {
			candidate := baseOctet + delta
			if candidate > 0 && candidate < 255 {
				checkIPs = append(checkIPs, candidate)
			}
		}

		uniqueCheck := make(map[int]bool)
		for _, ip := range checkIPs {
			if uniqueCheck[ip] {
				continue
			}
			uniqueCheck[ip] = true

			select {
			case <-ctx.Done():
				return candidates
			default:
			}

			candidateIP := fmt.Sprintf("%s.%d", subnet, ip)
			if seen[candidateIP] || isInCDNRange(candidateIP) {
				continue
			}

			if matchesCert(candidateIP, targetHost) {
				seen[candidateIP] = true
				candidates = append(candidates, originCandidate{
					IP:     candidateIP,
					Source: "Subnet Cert Scan",
					Detail: fmt.Sprintf("IP %s in same /24 as %s serves cert for %s", candidateIP, c.IP, targetHost),
					Score:  6,
				})
			}
		}
	}

	return candidates
}

func matchesCert(ip, targetHost string) bool {
	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 3 * time.Second},
		"tcp",
		ip+":443",
		&tls.Config{
			InsecureSkipVerify: true,
			ServerName:         targetHost,
		},
	)
	if err != nil {
		return false
	}
	defer conn.Close()

	for _, cert := range conn.ConnectionState().PeerCertificates {
		if cert.VerifyHostname(targetHost) == nil {
			return true
		}
		for _, san := range cert.DNSNames {
			if san == targetHost {
				return true
			}
			// Check wildcard match
			if strings.HasPrefix(san, "*.") {
				domain := san[2:]
				if strings.HasSuffix(targetHost, domain) {
					parts := strings.TrimSuffix(targetHost, domain)
					if strings.Count(parts, ".") <= 1 {
						return true
					}
				}
			}
		}
	}
	return false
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
