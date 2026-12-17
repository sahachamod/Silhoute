package scanner

import (
	"context"
	"testing"
	"time"
)

func TestWrapModule(t *testing.T) {
	called := false
	mod := WrapModule("test", func(ctx context.Context) ModuleResult {
		called = true
		return ModuleResult{Module: "test", Findings: []Finding{{Name: "f1"}}}
	})

	if mod.Name() != "test" {
		t.Errorf("Name() = %q, want %q", mod.Name(), "test")
	}

	result := mod.Run(context.Background())
	if !called {
		t.Fatal("Run() did not call the wrapped function")
	}
	if result.Module != "test" {
		t.Errorf("Module = %q, want %q", result.Module, "test")
	}
	if len(result.Findings) != 1 {
		t.Errorf("Findings count = %d, want 1", len(result.Findings))
	}
}

func TestScannerAddAndRun(t *testing.T) {
	cfg := Config{
		TargetURL: "http://example.com",
		Timeout:   5 * time.Second,
		Threads:   2,
	}
	s := New(cfg)

	s.AddModule(WrapModule("mod1", func(ctx context.Context) ModuleResult {
		return ModuleResult{Module: "mod1", Findings: []Finding{{Name: "f1", Value: "v1"}}}
	}))
	s.AddModule(WrapModule("mod2", func(ctx context.Context) ModuleResult {
		return ModuleResult{Module: "mod2", Findings: []Finding{{Name: "f2"}}}
	}))

	result, err := s.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}

	if len(result.Modules) != 2 {
		t.Errorf("Modules count = %d, want 2", len(result.Modules))
	}
	if result.Target != "http://example.com" {
		t.Errorf("Target = %q, want %q", result.Target, "http://example.com")
	}
	if result.Duration <= 0 {
		t.Error("Duration should be > 0")
	}
}

func TestScannerContextCancellation(t *testing.T) {
	cfg := Config{
		TargetURL: "http://example.com",
		Timeout:   5 * time.Second,
		Threads:   1,
	}
	s := New(cfg)

	ctx, cancel := context.WithCancel(context.Background())

	s.AddModule(WrapModule("slow", func(ctx context.Context) ModuleResult {
		select {
		case <-ctx.Done():
			return ModuleResult{Module: "slow", Error: "cancelled"}
		case <-time.After(10 * time.Second):
			return ModuleResult{Module: "slow"}
		}
	}))

	cancel()

	result, err := s.Run(ctx)
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}

	if len(result.Modules) != 1 {
		t.Fatalf("expected 1 module result, got %d", len(result.Modules))
	}
	if result.Modules[0].Error != "cancelled" {
		t.Errorf("expected cancelled error, got %q", result.Modules[0].Error)
	}
}

func TestBuildSummary(t *testing.T) {
	cfg := Config{TargetURL: "http://example.com"}
	s := New(cfg)

	result := &ScanResult{
		Modules: []ModuleResult{
			{
				Module: "waf",
				Findings: []Finding{
					{Category: "waf", Name: "Cloudflare", Value: "Detected", Confidence: ConfCertain},
				},
			},
			{
				Module: "stack",
				Findings: []Finding{
					{Category: "server", Name: "Server Header", Value: "nginx/1.18.0"},
				},
			},
			{
				Module: "origin",
				Findings: []Finding{
					{Category: "origin_found", Name: "Real Origin IP", Value: "1.2.3.4"},
				},
			},
		},
	}

	summary := s.buildSummary(result)

	if summary["total_findings"] != "3" {
		t.Errorf("total_findings = %q, want %q", summary["total_findings"], "3")
	}
	if summary["modules_run"] != "3" {
		t.Errorf("modules_run = %q, want %q", summary["modules_run"], "3")
	}
	if summary["waf"] != "Cloudflare" {
		t.Errorf("waf = %q, want %q", summary["waf"], "Cloudflare")
	}
	if summary["server"] != "nginx/1.18.0" {
		t.Errorf("server = %q, want %q", summary["server"], "nginx/1.18.0")
	}
	if summary["origin_ip"] != "1.2.3.4" {
		t.Errorf("origin_ip = %q, want %q", summary["origin_ip"], "1.2.3.4")
	}
}

func TestBuildSummaryTLS(t *testing.T) {
	cfg := Config{TargetURL: "http://example.com"}
	s := New(cfg)

	result := &ScanResult{
		Modules: []ModuleResult{
			{
				Module: "tls",
				Findings: []Finding{
					{Category: "tls", Name: "TLS Version", Value: "TLSv1.3"},
				},
			},
			{
				Module: "cdn",
				Findings: []Finding{
					{Category: "cdn", Name: "Cloudflare CDN", Value: "Detected", Confidence: ConfCertain},
				},
			},
			{
				Module: "origin",
				Findings: []Finding{
					{Category: "origin_ports", Name: "Origin Ports", Value: "80, 443"},
				},
			},
		},
	}

	summary := s.buildSummary(result)
	if summary["tls_version"] != "TLSv1.3" {
		t.Errorf("tls_version = %q, want TLSv1.3", summary["tls_version"])
	}
	if summary["cdn"] != "Cloudflare CDN" {
		t.Errorf("cdn = %q, want Cloudflare CDN", summary["cdn"])
	}
	if summary["origin_ports"] != "80, 443" {
		t.Errorf("origin_ports = %q, want '80, 443'", summary["origin_ports"])
	}
}

func TestRunLookupError(t *testing.T) {
	cfg := Config{
		TargetURL: "http://this-domain-does-not-exist-silhouette.invalid",
		Timeout:   2 * time.Second,
		Threads:   1,
	}
	s := New(cfg)
	s.AddModule(WrapModule("test", func(ctx context.Context) ModuleResult {
		return ModuleResult{Module: "test"}
	}))

	result, err := s.Run(context.Background())
	if err != nil {
		t.Fatalf("Run should not error on DNS failure: %v", err)
	}
	if result.IP != "" {
		t.Logf("DNS resolved unexpectedly to %s (may be wildcard DNS)", result.IP)
	}
}

func TestConcurrentModuleExecution(t *testing.T) {
	cfg := Config{
		TargetURL: "http://example.com",
		Timeout:   5 * time.Second,
		Threads:   5,
	}
	s := New(cfg)

	for i := 0; i < 5; i++ {
		name := string(rune('a' + i))
		s.AddModule(WrapModule(name, func(ctx context.Context) ModuleResult {
			time.Sleep(50 * time.Millisecond)
			return ModuleResult{Module: name}
		}))
	}

	start := time.Now()
	result, err := s.Run(context.Background())
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}

	if len(result.Modules) != 5 {
		t.Errorf("Modules count = %d, want 5", len(result.Modules))
	}

	// With 5 threads and 5 modules sleeping 50ms each, should finish in ~50ms, not 250ms
	if elapsed > 300*time.Millisecond {
		t.Errorf("took %v, expected < 300ms (concurrent execution)", elapsed)
	}
}
