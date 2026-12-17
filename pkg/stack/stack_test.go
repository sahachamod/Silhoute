package stack

import (
	"context"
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

func TestBodySimilar(t *testing.T) {
	tests := []struct {
		name string
		a, b []byte
		want bool
	}{
		{"empty both", []byte{}, []byte{}, true},
		{"empty one", []byte{}, []byte("hello"), false},
		{"identical", []byte("hello world"), []byte("hello world"), true},
		{"same prefix different suffix", makePaddedBody(600, 'A'), makePaddedBody(600, 'A'), true},
		{
			"different content same length",
			[]byte(strings.Repeat("A", 1000)),
			[]byte(strings.Repeat("B", 1000)),
			true, // same length within 5% threshold
		},
		{
			"same content slightly longer",
			[]byte(strings.Repeat("X", 1000)),
			[]byte(strings.Repeat("X", 1040)),
			true, // same prefix and within 5% length
		},
		{
			"very different lengths and content",
			[]byte(strings.Repeat("A", 1000)),
			[]byte(strings.Repeat("B", 2000)),
			false, // different prefix AND 100% length difference
		},
		{
			"same prefix 512 chars",
			append([]byte(strings.Repeat("H", 512)), []byte("AAAA")...),
			append([]byte(strings.Repeat("H", 512)), []byte("BBBB")...),
			true, // same 512-byte prefix
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := bodySimilar(tt.a, tt.b)
			if got != tt.want {
				t.Errorf("bodySimilar() = %v, want %v (len a=%d, b=%d)", got, tt.want, len(tt.a), len(tt.b))
			}
		})
	}
}

func makePaddedBody(size int, fill byte) []byte {
	b := make([]byte, size)
	for i := range b {
		b[i] = fill
	}
	return b
}

func TestIsNonHTMLPath(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"/core/misc/drupal.js", true},
		{"/style.css", true},
		{"/api/data.json", true},
		{"/sitemap.xml", true},
		{"/robots.txt", true},
		{"/info.php", true},
		{"/backup.sql", true},
		{"/wp-config.php.bak", true},
		{"/admin", false},
		{"/login", false},
		{"/", false},
		{"/administrator/", false},
		{"/wp-admin/", false},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			got := isNonHTMLPath(tt.path)
			if got != tt.want {
				t.Errorf("isNonHTMLPath(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

func TestContainsCI(t *testing.T) {
	tests := []struct {
		s, sub string
		want   bool
	}{
		{"Hello World", "hello", true},
		{"Hello World", "WORLD", true},
		{"Hello World", "xyz", false},
		{"", "", true},
		{"abc", "", true},
		{"", "abc", false},
		{"Apache/2.4.41", "apache", true},
		{"nginx/1.18.0", "NGINX", true},
	}

	for _, tt := range tests {
		got := containsCI(tt.s, tt.sub)
		if got != tt.want {
			t.Errorf("containsCI(%q, %q) = %v, want %v", tt.s, tt.sub, got, tt.want)
		}
	}
}

func TestServerHeaderDetection(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.18.0")
		w.Header().Set("X-Powered-By", "PHP/8.1")
		w.WriteHeader(200)
		w.Write([]byte("<html><body>Hello</body></html>"))
	}))
	defer ts.Close()

	client := newClient()
	profiler := New(client, ts.URL, false)
	result := profiler.Profile(context.Background())

	var foundServer, foundVersion, foundPHP bool
	for _, f := range result.Findings {
		if f.Name == "Server Header" && f.Value == "nginx/1.18.0" {
			foundServer = true
		}
		if f.Name == "Server Version Disclosed" {
			foundVersion = true
		}
		if f.Name == "X-Powered-By" && strings.Contains(f.Value, "PHP") {
			foundPHP = true
		}
	}

	if !foundServer {
		t.Error("expected Server Header finding for nginx")
	}
	if !foundVersion {
		t.Error("expected Server Version Disclosed finding")
	}
	if !foundPHP {
		t.Error("expected X-Powered-By finding for PHP")
	}
}

func TestTechDetectionByHeaders(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		w.Header().Set("X-Powered-By", "Express")
		w.WriteHeader(200)
		w.Write([]byte("<html><body>App</body></html>"))
	}))
	defer ts.Close()

	client := newClient()
	profiler := New(client, ts.URL, false)
	result := profiler.Profile(context.Background())

	var foundNginx, foundExpress bool
	for _, f := range result.Findings {
		if f.Name == "Nginx" && f.Value == "Detected" {
			foundNginx = true
		}
		if f.Name == "Express.js (Node.js)" && f.Value == "Detected" {
			foundExpress = true
		}
	}

	if !foundNginx {
		t.Error("expected Nginx detected via server header")
	}
	if !foundExpress {
		t.Error("expected Express.js detected via X-Powered-By")
	}
}

func TestSPADetectionSkipsPathProbes(t *testing.T) {
	spaBody := strings.Repeat("<html><head><title>SPA App</title></head><body><div id=app></div><script src=/app.js></script></body></html>", 1)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(200)
		w.Write([]byte(spaBody))
	}))
	defer ts.Close()

	client := newClient()
	profiler := New(client, ts.URL, false)
	result := profiler.Profile(context.Background())

	for _, f := range result.Findings {
		if f.Name == "WordPress" || f.Name == "Drupal" || f.Name == "Joomla" {
			if f.Value == "Detected" {
				// Check if only evidence is a path probe — this is a false positive
				for _, e := range f.Evidence {
					if strings.Contains(e, "Path accessible") {
						t.Errorf("SPA should not detect %s via path probe: %s", f.Name, e)
					}
				}
			}
		}
	}
}

func TestContentTypeRejectsFalsePositives(t *testing.T) {
	spaBody := "<html><head></head><body><div id=root></div></body></html>"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// All paths return HTML — SPA catch-all
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(200)
		w.Write([]byte(spaBody))
	}))
	defer ts.Close()

	client := newClient()
	profiler := New(client, ts.URL, false)
	result := profiler.Profile(context.Background())

	for _, f := range result.Findings {
		if f.Name == "Drupal" && f.Value == "Detected" {
			t.Error("should not detect Drupal when /core/misc/drupal.js returns text/html")
		}
		if f.Name == "Joomla" && f.Value == "Detected" {
			t.Error("should not detect Joomla when /media/system/js/core.js returns text/html")
		}
	}
}

func TestSecurityHeaderScoring(t *testing.T) {
	tests := []struct {
		name     string
		headers  map[string]string
		wantGrade string
	}{
		{
			"all headers",
			map[string]string{
				"Strict-Transport-Security":    "max-age=31536000",
				"Content-Security-Policy":      "default-src 'self'",
				"X-Frame-Options":              "DENY",
				"X-Content-Type-Options":       "nosniff",
				"X-XSS-Protection":             "1; mode=block",
				"Referrer-Policy":              "no-referrer",
				"Permissions-Policy":           "geolocation=()",
				"Cross-Origin-Opener-Policy":   "same-origin",
				"Cross-Origin-Embedder-Policy": "require-corp",
				"Cross-Origin-Resource-Policy": "same-origin",
			},
			"A",
		},
		{
			"no headers",
			map[string]string{},
			"F",
		},
		{
			"some headers",
			map[string]string{
				"Strict-Transport-Security": "max-age=31536000",
				"X-Frame-Options":           "DENY",
				"X-Content-Type-Options":    "nosniff",
				"X-XSS-Protection":          "1",
			},
			"C",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for k, v := range tt.headers {
					w.Header().Set(k, v)
				}
				w.WriteHeader(200)
				w.Write([]byte("<html></html>"))
			}))
			defer ts.Close()

			client := newClient()
			profiler := New(client, ts.URL, false)
			result := profiler.Profile(context.Background())

			for _, f := range result.Findings {
				if f.Name == "Security Headers Score" {
					if !strings.HasPrefix(f.Value, tt.wantGrade+" ") && !strings.HasPrefix(f.Value, tt.wantGrade+"(") {
						if !strings.Contains(f.Value, tt.wantGrade) {
							t.Errorf("expected grade %s, got %s", tt.wantGrade, f.Value)
						}
					}
					return
				}
			}
			t.Error("Security Headers Score finding not found")
		})
	}
}

func TestErrorPageDetection(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(200)
			w.Write([]byte("User-agent: *\nDisallow: /admin/"))
		case "/.git/HEAD":
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(200)
			w.Write([]byte("ref: refs/heads/main"))
		case "/.env":
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(200)
			w.Write([]byte("DB_HOST=localhost\nDB_PASS=secret"))
		default:
			w.WriteHeader(404)
			w.Write([]byte("<html><body>Not found</body></html>"))
		}
	}))
	defer ts.Close()

	client := newClient()
	profiler := New(client, ts.URL, false)
	result := profiler.Profile(context.Background())

	var foundRobots, foundGit, foundEnv bool
	for _, f := range result.Findings {
		if f.Name == "Robots.txt" {
			foundRobots = true
		}
		if f.Name == "Git Repository" {
			foundGit = true
		}
		if f.Name == "Environment File" {
			foundEnv = true
		}
	}

	if !foundRobots {
		t.Error("expected Robots.txt finding")
	}
	if !foundGit {
		t.Error("expected Git Repository finding")
	}
	if !foundEnv {
		t.Error("expected Environment File finding")
	}
}

func TestErrorPageFingerprints(t *testing.T) {
	tests := []struct {
		name     string
		body404  string
		wantFP   string
	}{
		{"apache", "<html><body><h1>Not Found</h1><p>Apache/2.4.41 Server</p></body></html>", "Apache"},
		{"nginx", "<html><head><title>404 Not Found</title></head><body><center><h1>nginx</h1></center></body></html>", "Nginx"},
		{"iis", "<html><body><h2>404 - File or directory not found. Microsoft IIS</h2></body></html>", "IIS"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.URL.Path, "should-not-exist") {
					w.WriteHeader(404)
					w.Write([]byte(tt.body404))
					return
				}
				w.WriteHeader(200)
				w.Write([]byte("<html>home</html>"))
			}))
			defer ts.Close()

			client := newClient()
			profiler := New(client, ts.URL, false)
			result := profiler.Profile(context.Background())

			var found bool
			for _, f := range result.Findings {
				if f.Name == "Error Page Fingerprint" && strings.Contains(f.Value, tt.wantFP) {
					found = true
				}
			}
			if !found {
				t.Errorf("expected %s error page fingerprint", tt.wantFP)
			}
		})
	}
}

func TestTechDetectionByPaths(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/wp-login.php":
			w.WriteHeader(200)
			w.Write([]byte("<html><body>WordPress Login</body></html>"))
		case "/wp-admin/":
			http.Redirect(w, r, "/wp-login.php", 302)
		default:
			w.WriteHeader(404)
			w.Write([]byte("not found"))
		}
	}))
	defer ts.Close()

	client := newClient()
	profiler := New(client, ts.URL, false)
	result := profiler.Profile(context.Background())

	var foundWP bool
	for _, f := range result.Findings {
		if f.Name == "WordPress" && f.Value == "Detected" {
			foundWP = true
		}
	}
	if !foundWP {
		t.Error("expected WordPress detection via path probe")
	}
}

func TestTechDetectionByBody(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte(`<html><head><meta name="generator" content="WordPress 6.0"></head><body>wp-content/themes/test</body></html>`))
	}))
	defer ts.Close()

	client := newClient()
	profiler := New(client, ts.URL, false)
	result := profiler.Profile(context.Background())

	var foundWP bool
	for _, f := range result.Findings {
		if f.Name == "WordPress" {
			foundWP = true
		}
	}
	if !foundWP {
		t.Error("expected WordPress detection via body regex")
	}
}

func TestTechDetectionByCookies(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "laravel_session=abc123; path=/")
		w.WriteHeader(200)
		w.Write([]byte("<html>app</html>"))
	}))
	defer ts.Close()

	client := newClient()
	profiler := New(client, ts.URL, false)
	result := profiler.Profile(context.Background())

	var foundLaravel bool
	for _, f := range result.Findings {
		if f.Name == "Laravel" {
			foundLaravel = true
		}
	}
	if !foundLaravel {
		t.Error("expected Laravel detection via cookie")
	}
}

func TestAnalyzeHeadersInteresting(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", "abc-123")
		w.Header().Set("X-Cache", "HIT")
		w.Header().Set("X-Backend-Server", "web-01")
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	}))
	defer ts.Close()

	client := newClient()
	profiler := New(client, ts.URL, false)
	result := profiler.Profile(context.Background())

	var foundRequestID, foundCache, foundBackend bool
	for _, f := range result.Findings {
		if f.Category == "header_intel" {
			if strings.Contains(f.Value, "X-Request-Id") {
				foundRequestID = true
			}
			if strings.Contains(f.Value, "X-Cache") {
				foundCache = true
			}
			if strings.Contains(f.Value, "X-Backend-Server") {
				foundBackend = true
			}
		}
	}
	if !foundRequestID {
		t.Error("expected X-Request-Id intel finding")
	}
	if !foundCache {
		t.Error("expected X-Cache intel finding")
	}
	if !foundBackend {
		t.Error("expected X-Backend-Server intel finding")
	}
}

func TestBodyHash(t *testing.T) {
	h1 := bodyHash([]byte("hello"))
	h2 := bodyHash([]byte("hello"))
	h3 := bodyHash([]byte("world"))

	if h1 != h2 {
		t.Error("same input should produce same hash")
	}
	if h1 == h3 {
		t.Error("different input should produce different hash")
	}
	if len(h1) != 32 {
		t.Errorf("hash length = %d, want 32 (hex md5)", len(h1))
	}
}

func TestProfileContextCancellation(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	}))
	defer ts.Close()

	client := newClient()
	profiler := New(client, ts.URL, false)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	result := profiler.Profile(ctx)
	if result.Module != "stack" {
		t.Errorf("module should be 'stack' even on cancellation, got %q", result.Module)
	}
}

func TestProfileRequestError(t *testing.T) {
	client := newClient()
	profiler := New(client, "http://192.0.2.1:1", false)

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	result := profiler.Profile(ctx)
	if result.Error == "" {
		t.Error("expected error for unreachable host")
	}
}

func TestSecurityHeaderGradeB(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-XSS-Protection", "1; mode=block")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	}))
	defer ts.Close()

	client := newClient()
	profiler := New(client, ts.URL, false)
	result := profiler.Profile(context.Background())

	for _, f := range result.Findings {
		if f.Name == "Security Headers Score" {
			if !strings.Contains(f.Value, "B") {
				t.Errorf("expected grade B with 6 headers, got %s", f.Value)
			}
			return
		}
	}
	t.Error("Security Headers Score not found")
}

func TestSecurityHeaderGradeD(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("X-Frame-Options", "DENY")
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	}))
	defer ts.Close()

	client := newClient()
	profiler := New(client, ts.URL, false)
	result := profiler.Profile(context.Background())

	for _, f := range result.Findings {
		if f.Name == "Security Headers Score" {
			if !strings.Contains(f.Value, "D") {
				t.Errorf("expected grade D with 2 headers, got %s", f.Value)
			}
			return
		}
	}
	t.Error("Security Headers Score not found")
}
