package scanner

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sync"
	"time"
)

type Module interface {
	Name() string
	Run(ctx context.Context) ModuleResult
}

type moduleWrapper struct {
	name string
	fn   func(ctx context.Context) ModuleResult
}

func (m *moduleWrapper) Name() string                              { return m.name }
func (m *moduleWrapper) Run(ctx context.Context) ModuleResult { return m.fn(ctx) }

func WrapModule(name string, fn func(ctx context.Context) ModuleResult) Module {
	return &moduleWrapper{name: name, fn: fn}
}

type Scanner struct {
	config  Config
	modules []Module
}

func New(config Config) *Scanner {
	return &Scanner{config: config}
}

func (s *Scanner) AddModule(m Module) {
	s.modules = append(s.modules, m)
}

func (s *Scanner) Run(ctx context.Context) (*ScanResult, error) {
	result := &ScanResult{
		Target:    s.config.TargetURL,
		StartTime: time.Now(),
		Summary:   make(map[string]string),
	}

	parsed, err := url.Parse(s.config.TargetURL)
	if err != nil {
		return nil, fmt.Errorf("invalid target URL: %w", err)
	}

	ips, err := net.LookupHost(parsed.Hostname())
	if err == nil && len(ips) > 0 {
		result.IP = ips[0]
	}

	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		sem     = make(chan struct{}, s.config.Threads)
	)

	for _, mod := range s.modules {
		wg.Add(1)
		sem <- struct{}{}

		go func(m Module) {
			defer wg.Done()
			defer func() { <-sem }()

			moduleResult := m.Run(ctx)

			mu.Lock()
			result.Modules = append(result.Modules, moduleResult)
			mu.Unlock()
		}(mod)
	}

	wg.Wait()

	result.EndTime = time.Now()
	result.Duration = result.EndTime.Sub(result.StartTime).Seconds()
	result.Summary = s.buildSummary(result)

	return result, nil
}

func (s *Scanner) buildSummary(result *ScanResult) map[string]string {
	summary := make(map[string]string)

	totalFindings := 0
	for _, mod := range result.Modules {
		totalFindings += len(mod.Findings)
	}

	summary["total_findings"] = fmt.Sprintf("%d", totalFindings)
	summary["modules_run"] = fmt.Sprintf("%d", len(result.Modules))
	summary["scan_duration"] = fmt.Sprintf("%.2fs", result.Duration)

	for _, mod := range result.Modules {
		for _, f := range mod.Findings {
			switch {
			case f.Category == "waf" && f.Confidence >= ConfHigh:
				summary["waf"] = f.Name
			case f.Category == "cdn" && f.Confidence >= ConfHigh:
				summary["cdn"] = f.Name
			case f.Category == "server" && f.Name == "Server Header":
				summary["server"] = f.Value
			case f.Category == "tls" && f.Name == "TLS Version":
				summary["tls_version"] = f.Value
			case f.Category == "origin_found":
				summary["origin_ip"] = f.Value
			case f.Category == "origin_ports" && f.Value != "":
				summary["origin_ports"] = f.Value
			}
		}
	}

	return summary
}
