package subdomain

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/darkcipher/silhouette/pkg/scanner"
)

type Enumerator struct {
	target  string
	timeout time.Duration
	verbose bool
}

type subResult struct {
	Name string
	IPs  []string
}

var commonSubdomains = []string{
	"www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "ns2",
	"dns", "dns1", "dns2", "mx", "mx1", "mx2", "admin", "portal", "api",
	"dev", "staging", "test", "qa", "uat", "preprod", "prod", "app",
	"blog", "shop", "store", "cdn", "media", "static", "assets", "img",
	"images", "css", "js", "docs", "wiki", "help", "support", "status",
	"monitor", "grafana", "kibana", "jenkins", "gitlab", "git", "ci",
	"vpn", "remote", "gateway", "proxy", "lb", "load", "edge",
	"login", "auth", "sso", "oauth", "id", "accounts", "account",
	"dashboard", "panel", "cpanel", "whm", "plesk", "webmin",
	"db", "database", "mysql", "postgres", "redis", "mongo", "elastic",
	"search", "solr", "mq", "rabbitmq", "kafka",
	"cloud", "aws", "gcp", "azure", "s3", "storage",
	"internal", "intranet", "private", "corp", "office",
	"beta", "alpha", "demo", "sandbox", "lab", "debug",
	"backup", "bak", "old", "new", "v2", "v3",
	"crm", "erp", "hr", "jira", "confluence",
	"m", "mobile", "wap", "api-v1", "api-v2",
}

type crtEntry struct {
	NameValue string `json:"name_value"`
}

func New(target string, timeout time.Duration, verbose bool) *Enumerator {
	return &Enumerator{target: target, timeout: timeout, verbose: verbose}
}

func (e *Enumerator) Enumerate(ctx context.Context) scanner.ModuleResult {
	start := time.Now()
	result := scanner.ModuleResult{Module: "subdomain"}

	parsed, err := url.Parse(e.target)
	if err != nil {
		result.Error = fmt.Sprintf("invalid URL: %v", err)
		result.Duration = time.Since(start).Seconds()
		return result
	}

	baseDomain := extractBaseDomain(parsed.Hostname())

	allSubs := make(map[string][]string)
	var mu sync.Mutex

	ctSubs := e.queryCTLogs(ctx, baseDomain)
	for _, sub := range ctSubs {
		mu.Lock()
		allSubs[sub] = nil
		mu.Unlock()
	}

	result.Findings = append(result.Findings, scanner.Finding{
		Category:   "subdomain",
		Name:       "CT Log Discovery",
		Value:      fmt.Sprintf("%d subdomains from Certificate Transparency", len(ctSubs)),
		Confidence: scanner.ConfCertain,
	})

	var wg sync.WaitGroup
	sem := make(chan struct{}, 30)

	for _, prefix := range commonSubdomains {
		sub := prefix + "." + baseDomain

		mu.Lock()
		_, exists := allSubs[sub]
		mu.Unlock()
		if exists {
			continue
		}

		select {
		case <-ctx.Done():
			break
		default:
		}

		wg.Add(1)
		sem <- struct{}{}

		go func(hostname string) {
			defer wg.Done()
			defer func() { <-sem }()

			ips, err := net.LookupHost(hostname)
			if err != nil {
				return
			}

			mu.Lock()
			allSubs[hostname] = ips
			mu.Unlock()
		}(sub)
	}

	wg.Wait()

	toResolve := make([]string, 0)
	mu.Lock()
	for sub, ips := range allSubs {
		if ips == nil {
			toResolve = append(toResolve, sub)
		}
	}
	mu.Unlock()

	for _, sub := range toResolve {
		select {
		case <-ctx.Done():
			break
		default:
		}

		wg.Add(1)
		sem <- struct{}{}

		go func(hostname string) {
			defer wg.Done()
			defer func() { <-sem }()

			ips, err := net.LookupHost(hostname)
			if err != nil {
				mu.Lock()
				delete(allSubs, hostname)
				mu.Unlock()
				return
			}

			mu.Lock()
			allSubs[hostname] = ips
			mu.Unlock()
		}(sub)
	}

	wg.Wait()

	var resolved []subResult
	for sub, ips := range allSubs {
		if len(ips) > 0 {
			resolved = append(resolved, subResult{Name: sub, IPs: ips})
		}
	}

	sort.Slice(resolved, func(i, j int) bool {
		return resolved[i].Name < resolved[j].Name
	})

	if len(resolved) > 0 {
		evidence := make([]string, 0, len(resolved))
		for _, r := range resolved {
			evidence = append(evidence, fmt.Sprintf("%s → %s", r.Name, strings.Join(r.IPs, ", ")))
		}

		result.Findings = append(result.Findings, scanner.Finding{
			Category:   "subdomain",
			Name:       "Live Subdomains",
			Value:      fmt.Sprintf("%d subdomains resolved", len(resolved)),
			Confidence: scanner.ConfCertain,
			Details:    "Subdomains discovered via CT logs and DNS brute force that resolve to IP addresses",
			Evidence:   evidence,
		})

		var interesting []string
		sensitiveKeywords := []string{
			"admin", "staging", "dev", "test", "internal", "vpn",
			"jenkins", "gitlab", "jira", "grafana", "kibana",
			"debug", "backup", "db", "database", "redis", "mongo",
			"elastic", "docker", "k8s", "sandbox", "lab",
		}
		for _, r := range resolved {
			lower := strings.ToLower(r.Name)
			for _, kw := range sensitiveKeywords {
				if strings.Contains(lower, kw) {
					interesting = append(interesting, r.Name)
					break
				}
			}
		}

		if len(interesting) > 0 {
			result.Findings = append(result.Findings, scanner.Finding{
				Category:   "subdomain_intel",
				Name:       "Sensitive Subdomains",
				Value:      fmt.Sprintf("%d potentially sensitive", len(interesting)),
				Confidence: scanner.ConfHigh,
				Details:    "Subdomains with names indicating internal/admin/dev infrastructure",
				Evidence:   interesting,
			})
		}

		ipMap := make(map[string][]string)
		for _, r := range resolved {
			for _, ip := range r.IPs {
				ipMap[ip] = append(ipMap[ip], r.Name)
			}
		}

		for ip, subs := range ipMap {
			if len(subs) > 3 {
				result.Findings = append(result.Findings, scanner.Finding{
					Category:   "subdomain_intel",
					Name:       "Shared IP",
					Value:      fmt.Sprintf("%s hosts %d subdomains", ip, len(subs)),
					Confidence: scanner.ConfCertain,
					Details:    "Multiple subdomains on same IP — shared hosting or load balancer",
				})
			}
		}
	} else {
		result.Findings = append(result.Findings, scanner.Finding{
			Category:   "subdomain",
			Name:       "Live Subdomains",
			Value:      "None found",
			Confidence: scanner.ConfMedium,
		})
	}

	result.Findings = append(result.Findings, scanner.Finding{
		Category:   "subdomain_summary",
		Name:       "Enumeration Summary",
		Value:      fmt.Sprintf("%d total live subdomains", len(resolved)),
		Confidence: scanner.ConfCertain,
		Details:    fmt.Sprintf("Sources: CT logs + %d-word brute force", len(commonSubdomains)),
	})

	result.Duration = time.Since(start).Seconds()
	return result
}

func (e *Enumerator) queryCTLogs(ctx context.Context, domain string) []string {
	ctxTimeout, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	apiURL := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json&deduplicate=Y", url.QueryEscape(domain))

	req, err := http.NewRequestWithContext(ctxTimeout, "GET", apiURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "silhouette/2.0")

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil || resp.StatusCode != 200 {
		return nil
	}

	var entries []crtEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil
	}

	seen := make(map[string]bool)
	var subs []string
	for _, entry := range entries {
		names := strings.Split(entry.NameValue, "\n")
		for _, name := range names {
			name = strings.TrimSpace(strings.ToLower(name))
			if name == "" || strings.HasPrefix(name, "*.") || seen[name] {
				continue
			}
			if strings.HasSuffix(name, "."+domain) || name == domain {
				seen[name] = true
				subs = append(subs, name)
			}
		}
	}

	return subs
}

func extractBaseDomain(host string) string {
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}
	return strings.Join(parts[len(parts)-2:], ".")
}
