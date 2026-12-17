package portscan

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/darkcipher/silhouette/pkg/scanner"
)

type Scanner struct {
	target  string
	timeout time.Duration
	verbose bool
}

type portInfo struct {
	Port    int
	Service string
	State   string
	Banner  string
}

var commonPorts = map[int]string{
	21:    "FTP",
	22:    "SSH",
	23:    "Telnet",
	25:    "SMTP",
	53:    "DNS",
	80:    "HTTP",
	110:   "POP3",
	111:   "RPCbind",
	135:   "MSRPC",
	139:   "NetBIOS",
	143:   "IMAP",
	443:   "HTTPS",
	445:   "SMB",
	993:   "IMAPS",
	995:   "POP3S",
	1433:  "MSSQL",
	1521:  "Oracle",
	2049:  "NFS",
	3306:  "MySQL",
	3389:  "RDP",
	5432:  "PostgreSQL",
	5900:  "VNC",
	6379:  "Redis",
	8080:  "HTTP-Alt",
	8443:  "HTTPS-Alt",
	8888:  "HTTP-Alt2",
	9090:  "Web-Console",
	9200:  "Elasticsearch",
	9443:  "VSphere",
	27017: "MongoDB",
}

var extendedPorts = map[int]string{
	389:   "LDAP",
	636:   "LDAPS",
	873:   "Rsync",
	1080:  "SOCKS",
	1099:  "RMI",
	1883:  "MQTT",
	2181:  "Zookeeper",
	2375:  "Docker",
	2376:  "Docker-TLS",
	3000:  "Grafana/Dev",
	4443:  "HTTPS-Alt",
	5000:  "Docker-Reg",
	5601:  "Kibana",
	5672:  "RabbitMQ",
	6443:  "K8s-API",
	7001:  "WebLogic",
	8000:  "HTTP-Dev",
	8081:  "HTTP-Alt",
	8161:  "ActiveMQ",
	8500:  "Consul",
	8834:  "Nessus",
	9000:  "SonarQube",
	9042:  "Cassandra",
	9100:  "Printer",
	9418:  "Git",
	11211: "Memcached",
	15672: "RabbitMQ-Mgmt",
	50000: "SAP",
}

func New(target string, timeout time.Duration, verbose bool) *Scanner {
	return &Scanner{target: target, timeout: timeout, verbose: verbose}
}

func (s *Scanner) Scan(ctx context.Context) scanner.ModuleResult {
	start := time.Now()
	result := scanner.ModuleResult{Module: "portscan"}

	parsed, err := url.Parse(s.target)
	if err != nil {
		result.Error = fmt.Sprintf("invalid URL: %v", err)
		result.Duration = time.Since(start).Seconds()
		return result
	}

	host := parsed.Hostname()

	ips, err := net.LookupHost(host)
	if err != nil || len(ips) == 0 {
		result.Error = fmt.Sprintf("DNS resolution failed: %v", err)
		result.Duration = time.Since(start).Seconds()
		return result
	}

	targetIP := ips[0]
	for _, ip := range ips {
		if !strings.Contains(ip, ":") {
			targetIP = ip
			break
		}
	}

	allPorts := make(map[int]string)
	for p, s := range commonPorts {
		allPorts[p] = s
	}
	for p, s := range extendedPorts {
		allPorts[p] = s
	}

	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		sem     = make(chan struct{}, 50)
		open    []portInfo
	)

	for port, service := range allPorts {
		select {
		case <-ctx.Done():
			result.Duration = time.Since(start).Seconds()
			return result
		default:
		}

		wg.Add(1)
		sem <- struct{}{}

		go func(p int, svc string) {
			defer wg.Done()
			defer func() { <-sem }()

			addr := net.JoinHostPort(targetIP, fmt.Sprintf("%d", p))
			conn, err := net.DialTimeout("tcp", addr, s.timeout)
			if err != nil {
				return
			}
			defer conn.Close()

			pi := portInfo{Port: p, Service: svc, State: "open"}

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
				pi.Banner = banner
			}

			mu.Lock()
			open = append(open, pi)
			mu.Unlock()
		}(port, service)
	}

	wg.Wait()

	sort.Slice(open, func(i, j int) bool { return open[i].Port < open[j].Port })

	result.Findings = append(result.Findings, scanner.Finding{
		Category:   "portscan",
		Name:       "Scan Target",
		Value:      fmt.Sprintf("%s (%s)", host, targetIP),
		Confidence: scanner.ConfCertain,
		Details:    fmt.Sprintf("Scanned %d common ports", len(allPorts)),
	})

	if len(open) == 0 {
		result.Findings = append(result.Findings, scanner.Finding{
			Category:   "portscan",
			Name:       "Open Ports",
			Value:      "None found",
			Confidence: scanner.ConfMedium,
			Details:    "No open ports found — host may be behind a firewall/CDN that filters port scans",
		})
	} else {
		var portList []string
		for _, p := range open {
			entry := fmt.Sprintf("%d/%s (%s)", p.Port, "tcp", p.Service)
			if p.Banner != "" {
				entry += fmt.Sprintf(" — %s", p.Banner)
			}
			portList = append(portList, entry)
		}

		result.Findings = append(result.Findings, scanner.Finding{
			Category:   "portscan",
			Name:       "Open Ports",
			Value:      fmt.Sprintf("%d ports open", len(open)),
			Confidence: scanner.ConfCertain,
			Evidence:   portList,
		})

		dangerous := map[int]string{
			21: "FTP — often allows anonymous login",
			23: "Telnet — plaintext protocol, no encryption",
			445: "SMB — common target for lateral movement",
			3389: "RDP — brute force target, BlueKeep",
			6379: "Redis — often unauthenticated by default",
			9200: "Elasticsearch — often unauthenticated",
			27017: "MongoDB — often unauthenticated",
			2375: "Docker API — remote code execution if exposed",
			11211: "Memcached — amplification attacks",
			5900: "VNC — brute force target",
		}

		for _, p := range open {
			if note, ok := dangerous[p.Port]; ok {
				result.Findings = append(result.Findings, scanner.Finding{
					Category:   "portscan_risk",
					Name:       fmt.Sprintf("High-Risk Port: %d", p.Port),
					Value:      p.Service,
					Confidence: scanner.ConfCertain,
					Details:    note,
				})
			}
		}
	}

	result.Duration = time.Since(start).Seconds()
	return result
}
