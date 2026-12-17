package httpclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newTestServer(handler http.HandlerFunc) (*httptest.Server, *Client) {
	ts := httptest.NewServer(handler)
	client := New(Config{
		Timeout:   5 * time.Second,
		UserAgent: "silhouette-test/1.0",
		RateLimit: 0,
	})
	return ts, client
}

func TestGet(t *testing.T) {
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Errorf("expected GET, got %s", r.Method)
		}
		w.Header().Set("X-Test", "hello")
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	})
	defer ts.Close()

	resp, err := client.Get(context.Background(), ts.URL, nil)
	if err != nil {
		t.Fatalf("Get() error: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Errorf("StatusCode = %d, want 200", resp.StatusCode)
	}
	if string(resp.Body) != "ok" {
		t.Errorf("Body = %q, want %q", string(resp.Body), "ok")
	}
	if resp.Headers.Get("X-Test") != "hello" {
		t.Errorf("X-Test header = %q, want %q", resp.Headers.Get("X-Test"), "hello")
	}
}

func TestPost(t *testing.T) {
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Errorf("expected POST, got %s", r.Method)
		}
		w.WriteHeader(201)
	})
	defer ts.Close()

	resp, err := client.Post(context.Background(), ts.URL, nil, `{"key":"val"}`)
	if err != nil {
		t.Fatalf("Post() error: %v", err)
	}
	if resp.StatusCode != 201 {
		t.Errorf("StatusCode = %d, want 201", resp.StatusCode)
	}
}

func TestHead(t *testing.T) {
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "HEAD" {
			t.Errorf("expected HEAD, got %s", r.Method)
		}
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(200)
	})
	defer ts.Close()

	resp, err := client.Head(context.Background(), ts.URL, nil)
	if err != nil {
		t.Fatalf("Head() error: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Errorf("StatusCode = %d, want 200", resp.StatusCode)
	}
}

func TestDoWithHeaders(t *testing.T) {
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Custom") != "myvalue" {
			t.Errorf("X-Custom = %q, want %q", r.Header.Get("X-Custom"), "myvalue")
		}
		if r.Header.Get("User-Agent") != "silhouette-test/1.0" {
			t.Errorf("User-Agent = %q, want %q", r.Header.Get("User-Agent"), "silhouette-test/1.0")
		}
		w.WriteHeader(200)
	})
	defer ts.Close()

	headers := map[string]string{"X-Custom": "myvalue"}
	_, err := client.Do(context.Background(), "GET", ts.URL, headers, "")
	if err != nil {
		t.Fatalf("Do() error: %v", err)
	}
}

func TestRequestCounting(t *testing.T) {
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	})
	defer ts.Close()

	if client.RequestCount() != 0 {
		t.Fatalf("initial RequestCount = %d, want 0", client.RequestCount())
	}

	for i := 0; i < 5; i++ {
		_, err := client.Get(context.Background(), ts.URL, nil)
		if err != nil {
			t.Fatalf("request %d error: %v", i, err)
		}
	}

	if client.RequestCount() != 5 {
		t.Errorf("RequestCount = %d, want 5", client.RequestCount())
	}
}

func TestRateLimiting(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer ts.Close()

	client := New(Config{
		Timeout:   5 * time.Second,
		UserAgent: "test",
		RateLimit: 100 * time.Millisecond,
	})

	start := time.Now()
	for i := 0; i < 3; i++ {
		_, err := client.Get(context.Background(), ts.URL, nil)
		if err != nil {
			t.Fatalf("request %d error: %v", i, err)
		}
	}
	elapsed := time.Since(start)

	// 3 requests with 100ms rate limit => at least 200ms (gap between 1-2 and 2-3)
	if elapsed < 180*time.Millisecond {
		t.Errorf("3 requests took %v, expected >= 180ms with 100ms rate limit", elapsed)
	}
}

func TestContextCancellation(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(5 * time.Second)
		w.WriteHeader(200)
	}))
	defer ts.Close()

	client := New(Config{Timeout: 2 * time.Second, UserAgent: "test"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := client.Get(ctx, ts.URL, nil)
	if err == nil {
		t.Error("expected error for cancelled context, got nil")
	}
}

func TestGetWithCustomHeaders(t *testing.T) {
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer token123" {
			t.Errorf("Authorization = %q, want %q", r.Header.Get("Authorization"), "Bearer token123")
		}
		w.WriteHeader(200)
	})
	defer ts.Close()

	headers := map[string]string{"Authorization": "Bearer token123"}
	_, err := client.Get(context.Background(), ts.URL, headers)
	if err != nil {
		t.Fatalf("Get() error: %v", err)
	}
}

func TestOptions(t *testing.T) {
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "OPTIONS" {
			t.Errorf("expected OPTIONS, got %s", r.Method)
		}
		w.Header().Set("Allow", "GET, POST, OPTIONS")
		w.WriteHeader(200)
	})
	defer ts.Close()

	resp, err := client.Options(context.Background(), ts.URL)
	if err != nil {
		t.Fatalf("Options() error: %v", err)
	}
	if !strings.Contains(resp.Headers.Get("Allow"), "OPTIONS") {
		t.Error("expected Allow header to contain OPTIONS")
	}
}

func TestDoWithBody(t *testing.T) {
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "PUT" {
			t.Errorf("expected PUT, got %s", r.Method)
		}
		buf := make([]byte, 1024)
		n, _ := r.Body.Read(buf)
		body := string(buf[:n])
		if body != "test body content" {
			t.Errorf("Body = %q, want %q", body, "test body content")
		}
		w.WriteHeader(200)
	})
	defer ts.Close()

	_, err := client.Do(context.Background(), "PUT", ts.URL, nil, "test body content")
	if err != nil {
		t.Fatalf("Do() error: %v", err)
	}
}

func TestResponseDuration(t *testing.T) {
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond)
		w.WriteHeader(200)
	})
	defer ts.Close()

	resp, err := client.Get(context.Background(), ts.URL, nil)
	if err != nil {
		t.Fatalf("Get() error: %v", err)
	}
	if resp.Duration < 40*time.Millisecond {
		t.Errorf("Duration = %v, expected >= 40ms", resp.Duration)
	}
}

func TestDefaultHeaders(t *testing.T) {
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") == "" {
			t.Error("Accept header should be set")
		}
		if r.Header.Get("Accept-Language") == "" {
			t.Error("Accept-Language header should be set")
		}
		if r.Header.Get("Connection") != "close" {
			t.Errorf("Connection = %q, want %q", r.Header.Get("Connection"), "close")
		}
		w.WriteHeader(200)
	})
	defer ts.Close()

	_, err := client.Get(context.Background(), ts.URL, nil)
	if err != nil {
		t.Fatalf("Get() error: %v", err)
	}
}

func TestNewWithProxy(t *testing.T) {
	client := New(Config{
		Timeout:   5 * time.Second,
		UserAgent: "test",
		Proxy:     "http://127.0.0.1:9999",
	})
	if client == nil {
		t.Fatal("New with proxy returned nil")
	}
	if client.RequestCount() != 0 {
		t.Error("initial request count should be 0")
	}
}

func TestNewWithInvalidProxy(t *testing.T) {
	client := New(Config{
		Timeout:   5 * time.Second,
		UserAgent: "test",
		Proxy:     "://invalid",
	})
	if client == nil {
		t.Fatal("New with invalid proxy should still return a client")
	}
}

func TestNewWithInsecure(t *testing.T) {
	client := New(Config{
		Timeout:  5 * time.Second,
		Insecure: true,
	})
	if client == nil {
		t.Fatal("New with insecure returned nil")
	}
}

func TestDoInvalidURL(t *testing.T) {
	client := New(Config{Timeout: 2 * time.Second, UserAgent: "test"})
	_, err := client.Do(context.Background(), "GET", "://bad", nil, "")
	if err == nil {
		t.Error("expected error for invalid URL")
	}
}

func TestDoUnreachable(t *testing.T) {
	client := New(Config{Timeout: 1 * time.Second, UserAgent: "test"})
	_, err := client.Get(context.Background(), "http://192.0.2.1:1", nil)
	if err == nil {
		t.Error("expected error for unreachable host")
	}
}

func TestRedirectFollowing(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/", 302)
			return
		}
		w.WriteHeader(200)
		w.Write([]byte("final"))
	}))
	defer ts.Close()

	client := New(Config{Timeout: 5 * time.Second, UserAgent: "test"})
	resp, err := client.Get(context.Background(), ts.URL+"/redirect", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(resp.Body) != "final" {
		t.Errorf("expected redirect to reach final, got %q", string(resp.Body))
	}
}
