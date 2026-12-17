package httpclient

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

type Config struct {
	Timeout   time.Duration
	UserAgent string
	Proxy     string
	Insecure  bool
	RateLimit time.Duration
}

type Response struct {
	StatusCode int
	Status     string
	Headers    http.Header
	Body       []byte
	Duration   time.Duration
	TLS        *tls.ConnectionState
	Proto      string
	RemoteAddr string
}

type Client struct {
	http     *http.Client
	cfg      Config
	lastReq  time.Time
	reqCount atomic.Int64
}

func New(cfg Config) *Client {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: cfg.Insecure,
		},
		DialContext: (&net.Dialer{
			Timeout:   cfg.Timeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:        100,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: cfg.Timeout,
		DisableKeepAlives:   false,
	}

	if cfg.Proxy != "" {
		proxyURL, err := url.Parse(cfg.Proxy)
		if err == nil {
			transport.Proxy = http.ProxyURL(proxyURL)
		}
	}

	return &Client{
		http: &http.Client{
			Transport: transport,
			Timeout:   cfg.Timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 10 {
					return fmt.Errorf("stopped after 10 redirects")
				}
				return nil
			},
		},
		cfg: cfg,
	}
}

func (c *Client) RequestCount() int64 {
	return c.reqCount.Load()
}

func (c *Client) Do(ctx context.Context, method, targetURL string, headers map[string]string, body string) (*Response, error) {
	if c.cfg.RateLimit > 0 {
		elapsed := time.Since(c.lastReq)
		if elapsed < c.cfg.RateLimit {
			time.Sleep(c.cfg.RateLimit - elapsed)
		}
	}
	c.lastReq = time.Now()

	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}

	req.Header.Set("User-Agent", c.cfg.UserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.5")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Connection", "close")

	for k, v := range headers {
		req.Header.Set(k, v)
	}

	start := time.Now()
	resp, err := c.http.Do(req)
	duration := time.Since(start)
	c.reqCount.Add(1)

	if err != nil {
		return nil, fmt.Errorf("executing request: %w", err)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // 1MB max
	if err != nil {
		return nil, fmt.Errorf("reading response body: %w", err)
	}

	result := &Response{
		StatusCode: resp.StatusCode,
		Status:     resp.Status,
		Headers:    resp.Header,
		Body:       bodyBytes,
		Duration:   duration,
		TLS:        resp.TLS,
		Proto:      resp.Proto,
	}

	return result, nil
}

func (c *Client) Get(ctx context.Context, targetURL string, headers map[string]string) (*Response, error) {
	return c.Do(ctx, http.MethodGet, targetURL, headers, "")
}

func (c *Client) Post(ctx context.Context, targetURL string, headers map[string]string, body string) (*Response, error) {
	return c.Do(ctx, http.MethodPost, targetURL, headers, body)
}

func (c *Client) Head(ctx context.Context, targetURL string, headers map[string]string) (*Response, error) {
	return c.Do(ctx, http.MethodHead, targetURL, headers, "")
}

func (c *Client) Options(ctx context.Context, targetURL string) (*Response, error) {
	return c.Do(ctx, http.MethodOptions, targetURL, nil, "")
}
