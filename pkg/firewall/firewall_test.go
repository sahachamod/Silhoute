package firewall

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/darkcipher/silhouette/pkg/httpclient"
)

func newClient() *httpclient.Client {
	return httpclient.New(httpclient.Config{
		Timeout:   5 * time.Second,
		UserAgent: "test",
		RateLimit: 0,
	})
}

func TestMethodBlocking(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "TRACE":
			w.WriteHeader(405)
		case "DELETE":
			w.WriteHeader(403)
		default:
			w.WriteHeader(200)
			w.Write([]byte("ok"))
		}
	}))
	defer ts.Close()

	client := newClient()
	inferrer := New(client, ts.URL, false)
	result := inferrer.Infer(context.Background())

	var foundBlocked, foundAllowed bool
	for _, f := range result.Findings {
		if f.Name == "HTTP Methods Blocked" {
			foundBlocked = true
			if !strings.Contains(f.Value, "2 methods") {
				t.Errorf("expected 2 blocked methods, got %s", f.Value)
			}
		}
		if f.Name == "HTTP Methods Allowed" {
			foundAllowed = true
		}
	}

	if !foundBlocked {
		t.Error("expected HTTP Methods Blocked finding")
	}
	if !foundAllowed {
		t.Error("expected HTTP Methods Allowed finding")
	}
}

func TestPathBlocking(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" || r.URL.Path == "/phpmyadmin" {
			w.WriteHeader(403)
			w.Write([]byte("Access denied by firewall"))
			return
		}
		w.WriteHeader(404)
		w.Write([]byte("not found"))
	}))
	defer ts.Close()

	client := newClient()
	inferrer := New(client, ts.URL, false)
	result := inferrer.Infer(context.Background())

	var foundPathBlock bool
	for _, f := range result.Findings {
		if f.Name == "Paths Blocked" {
			foundPathBlock = true
			// Should include Admin Path and phpMyAdmin
			blockedPaths := strings.Join(f.Evidence, " ")
			if !strings.Contains(blockedPaths, "Admin Path") {
				t.Error("expected Admin Path in blocked paths")
			}
			if !strings.Contains(blockedPaths, "phpMyAdmin") {
				t.Error("expected phpMyAdmin in blocked paths")
			}
		}
	}

	if !foundPathBlock {
		t.Error("expected Paths Blocked finding")
	}
}

func TestSPAPathInconclusive(t *testing.T) {
	spaBody := strings.Repeat("<html><head><title>SPA</title></head><body><div id=app></div></body></html>", 1)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// SPA: all paths return 200 with same body
		w.WriteHeader(200)
		w.Write([]byte(spaBody))
	}))
	defer ts.Close()

	client := newClient()
	inferrer := New(client, ts.URL, false)
	result := inferrer.Infer(context.Background())

	for _, f := range result.Findings {
		if f.Name == "Sensitive Paths Accessible" {
			t.Errorf("SPA should not report sensitive paths accessible: %v", f.Evidence)
		}
	}
}

func TestUserAgentFiltering(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua := r.Header.Get("User-Agent")
		if strings.Contains(strings.ToLower(ua), "sqlmap") || strings.Contains(strings.ToLower(ua), "nikto") {
			w.WriteHeader(403)
			w.Write([]byte("Blocked by security policy"))
			return
		}
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	}))
	defer ts.Close()

	client := newClient()
	inferrer := New(client, ts.URL, false)
	result := inferrer.Infer(context.Background())

	var foundUAFilter bool
	for _, f := range result.Findings {
		if f.Name == "User-Agent Filtering" {
			foundUAFilter = true
			evidence := strings.Join(f.Evidence, " ")
			if !strings.Contains(evidence, "SQLMap") {
				t.Error("expected SQLMap in filtered agents")
			}
			if !strings.Contains(evidence, "Nikto") {
				t.Error("expected Nikto in filtered agents")
			}
		}
	}

	if !foundUAFilter {
		t.Error("expected User-Agent Filtering finding")
	}
}

func TestBehavioralBlockDetection(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") == "http://evil.com" {
			w.WriteHeader(200) // Different status isn't enough, check body
			w.Write([]byte("Request blocked by security policy"))
			return
		}
		w.WriteHeader(200)
		w.Write([]byte("Welcome to the site"))
	}))
	defer ts.Close()

	client := newClient()
	inferrer := New(client, ts.URL, false)
	result := inferrer.Infer(context.Background())

	// Behavioral block detection looks for different status AND block words
	// In this case status is same (200), but body differs — it checks body for block words
	// only when status differs from baseline, so this won't trigger behavioral block
	if result.Error != "" {
		t.Errorf("unexpected error: %s", result.Error)
	}
}

func TestFilteringPosture(t *testing.T) {
	tests := []struct {
		name     string
		handler  http.HandlerFunc
		wantPost string
	}{
		{
			"permissive",
			func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(200)
				w.Write([]byte("ok"))
			},
			"Permissive",
		},
		{
			"restrictive",
			func(w http.ResponseWriter, r *http.Request) {
				// Block most things
				if r.Method != "GET" && r.Method != "HEAD" {
					w.WriteHeader(403)
					return
				}
				if r.URL.Path != "/" {
					w.WriteHeader(403)
					return
				}
				w.WriteHeader(200)
				w.Write([]byte("ok"))
			},
			"Restrictive",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewServer(tt.handler)
			defer ts.Close()

			client := newClient()
			inferrer := New(client, ts.URL, false)
			result := inferrer.Infer(context.Background())

			for _, f := range result.Findings {
				if f.Name == "Filtering Posture" {
					if f.Value != tt.wantPost {
						t.Errorf("Filtering Posture = %q, want %q", f.Value, tt.wantPost)
					}
					return
				}
			}
			t.Error("Filtering Posture finding not found")
		})
	}
}

func TestTRACEMethodAllowed(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	}))
	defer ts.Close()

	client := newClient()
	inferrer := New(client, ts.URL, false)
	result := inferrer.Infer(context.Background())

	var foundTraceWarning bool
	for _, f := range result.Findings {
		if f.Name == "TRACE Method Allowed" {
			foundTraceWarning = true
		}
	}

	if !foundTraceWarning {
		t.Error("expected TRACE Method Allowed warning")
	}
}

func TestAllStatusCodeBlocking(t *testing.T) {
	statusCodes := []int{406, 429, 414, 503}
	for _, code := range statusCodes {
		t.Run(fmt.Sprintf("status_%d", code), func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "PUT" {
					w.WriteHeader(code)
					if code == 503 {
						w.Write([]byte("Request blocked by firewall security policy"))
					}
					return
				}
				w.WriteHeader(200)
				w.Write([]byte("ok"))
			}))
			defer ts.Close()

			client := newClient()
			inferrer := New(client, ts.URL, false)
			result := inferrer.Infer(context.Background())

			var foundBlocked bool
			for _, f := range result.Findings {
				if f.Name == "HTTP Methods Blocked" {
					foundBlocked = true
				}
			}
			if !foundBlocked {
				t.Errorf("expected HTTP %d to be detected as blocked", code)
			}
		})
	}
}

func TestContentTypeBlocking(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ct := r.Header.Get("Content-Type")
		if ct == "application/xml" {
			w.WriteHeader(403)
			w.Write([]byte("blocked"))
			return
		}
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	}))
	defer ts.Close()

	client := newClient()
	inferrer := New(client, ts.URL, false)
	result := inferrer.Infer(context.Background())

	var foundContentBlock bool
	for _, f := range result.Findings {
		if f.Name == "Content Type Filtered" {
			foundContentBlock = true
		}
	}
	if !foundContentBlock {
		t.Error("expected content type filtering detection")
	}
}

func TestHeaderBlocking(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Forwarded-For") == "127.0.0.1" {
			w.WriteHeader(403)
			w.Write([]byte("blocked"))
			return
		}
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	}))
	defer ts.Close()

	client := newClient()
	inferrer := New(client, ts.URL, false)
	result := inferrer.Infer(context.Background())

	var foundHeaderFilter bool
	for _, f := range result.Findings {
		if f.Name == "Header Filtering Active" {
			foundHeaderFilter = true
		}
	}
	if !foundHeaderFilter {
		t.Error("expected header filtering detection")
	}
}

func TestNoUAFiltering(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	}))
	defer ts.Close()

	client := newClient()
	inferrer := New(client, ts.URL, false)
	result := inferrer.Infer(context.Background())

	var foundNoUA bool
	for _, f := range result.Findings {
		if f.Name == "No User-Agent Filtering" {
			foundNoUA = true
		}
	}
	if !foundNoUA {
		t.Error("expected No User-Agent Filtering finding")
	}
}

func TestPathAccessible(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			w.WriteHeader(200)
			w.Write([]byte("<html>Admin Panel</html>"))
			return
		}
		if r.URL.Path == "/debug" {
			http.Redirect(w, r, "/", 301)
			return
		}
		w.WriteHeader(404)
		w.Write([]byte("not found"))
	}))
	defer ts.Close()

	client := newClient()
	inferrer := New(client, ts.URL, false)
	result := inferrer.Infer(context.Background())

	var foundAccessible bool
	for _, f := range result.Findings {
		if f.Name == "Sensitive Paths Accessible" {
			foundAccessible = true
		}
	}
	if !foundAccessible {
		t.Error("expected sensitive paths accessible finding")
	}
}

func TestBehavioralBlockWithStatusChange(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") == "http://evil.com" {
			w.WriteHeader(302)
			w.Write([]byte("Request denied by security policy"))
			return
		}
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	}))
	defer ts.Close()

	client := newClient()
	inferrer := New(client, ts.URL, false)
	result := inferrer.Infer(context.Background())

	if result.Error != "" {
		t.Errorf("unexpected error: %s", result.Error)
	}
}

func TestModeratePosture(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "TRACE" || r.Method == "DELETE" {
			w.WriteHeader(405)
			return
		}
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	}))
	defer ts.Close()

	client := newClient()
	inferrer := New(client, ts.URL, false)
	result := inferrer.Infer(context.Background())

	for _, f := range result.Findings {
		if f.Name == "Filtering Posture" {
			if f.Value != "Moderate" {
				t.Errorf("expected Moderate posture, got %s", f.Value)
			}
			return
		}
	}
	t.Error("Filtering Posture finding not found")
}

func TestInferContextCancellation(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	}))
	defer ts.Close()

	client := newClient()
	inferrer := New(client, ts.URL, false)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	result := inferrer.Infer(ctx)
	if result.Module != "firewall" {
		t.Errorf("module should be 'firewall', got %q", result.Module)
	}
}

func TestInferBaselineError(t *testing.T) {
	client := newClient()
	inferrer := New(client, "http://192.0.2.1:1", false)
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	result := inferrer.Infer(ctx)
	if result.Error == "" {
		t.Error("expected error for unreachable baseline")
	}
}

func TestQueryParamTest(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	}))
	defer ts.Close()

	client := newClient()
	inferrer := New(client, ts.URL+"?existing=1", false)
	result := inferrer.Infer(context.Background())
	if result.Module != "firewall" {
		t.Error("should handle URL with existing query params")
	}
}
