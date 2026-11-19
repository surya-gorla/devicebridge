// Package ownerclient supplies a bounded owner-local client for the private
// loopback runtime. It never logs in, selects a provider, signs approvals,
// initializes keys, or retries an uncertain operation automatically.
package ownerclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

var (
	ErrConfig              = errors.New("owner client configuration rejected")
	ErrInput               = errors.New("owner request rejected")
	ErrDenied              = errors.New("owner request denied")
	ErrUnavailable         = errors.New("owner service unavailable or response rejected")
	ErrUncertain           = errors.New("operation outcome not confirmed; inspect status using the retained operation ID before considering new approval")
	ErrEnrollmentUncertain = errors.New("enrollment outcome not confirmed; reconcile the existing device key without initializing or replacing it")
	ErrRevocationUncertain = errors.New("device revocation outcome not confirmed; inspect existing enrollment without reenrolling or replacing keys")
	ErrConsent             = errors.New("exact local review and explicit consent required")
	ErrProtectedFile       = errors.New("protected input or output unavailable; inspect existing state without overwriting it")
	operationIDPattern     = regexp.MustCompile(`^[a-f0-9]{32}$`)
	deviceIDPattern        = regexp.MustCompile(`^dev_[a-f0-9]{32}$`)
)

const (
	callTimeout        = 12 * time.Second
	maxRequestBytes    = 16 << 10
	maxResponseBytes   = 2 << 20 // Includes the SDK's text and structured forms.
	maxManagementBytes = 8 << 10
)

type Config struct {
	ResourceID string
	Roots      *x509.CertPool
}

// Client owns a fresh transport. Caller-mutated global clients, proxies,
// redirects, provider discovery, and token-derived endpoints are not used.
type Client struct {
	resource, origin string
	transport        *http.Transport
	closed           atomic.Bool
	now              func() time.Time
}

func parseResource(resource string) (*url.URL, error) {
	u, err := url.Parse(resource)
	if err != nil || len(resource) > 512 || u.Scheme != "https" || u.Path != "/mcp" ||
		u.User != nil || u.Opaque != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || u.RawFragment != "" || u.String() != resource {
		return nil, ErrConfig
	}
	host, port, err := net.SplitHostPort(u.Host)
	ip, ipErr := netip.ParseAddr(host)
	number, portErr := strconv.Atoi(port)
	if err != nil || ipErr != nil || !ip.IsLoopback() || ip.Is4In6() || ip.Zone() != "" || ip.String() != host ||
		portErr != nil || number < 1 || number > 65535 || strconv.Itoa(number) != port || net.JoinHostPort(host, port) != u.Host {
		return nil, ErrConfig
	}
	return u, nil
}

func New(cfg Config) (*Client, error) {
	u, err := parseResource(cfg.ResourceID)
	if err != nil || cfg.Roots == nil {
		return nil, ErrConfig
	}
	transport := &http.Transport{
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:     &tls.Config{RootCAs: cfg.Roots.Clone(), MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}},
		TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 10 * time.Second,
		MaxResponseHeaderBytes: 16 << 10, DisableCompression: true,
		MaxConnsPerHost: 4, MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second,
	}
	return &Client{resource: cfg.ResourceID, origin: "https://" + u.Host, transport: transport, now: time.Now}, nil
}

func (c *Client) Close() error {
	if c != nil && c.closed.CompareAndSwap(false, true) {
		c.transport.CloseIdleConnections()
	}
	return nil
}

func validToken(token string) bool {
	if len(token) < 32 || len(token) > 8192 {
		return false
	}
	for _, ch := range token {
		if ch <= 0x20 || ch > 0x7e {
			return false
		}
	}
	return true
}

type pinnedTransport struct {
	client          *Client
	token, endpoint string
	limit           int64
}

// A second endpoint check lives next to the credential attachment. Even an SDK
// response/session feature cannot redirect the bearer token to another route.
func (p pinnedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if p.client.closed.Load() || r == nil || r.URL == nil || r.URL.String() != p.endpoint ||
		(r.Host != "" && r.Host != r.URL.Host) || r.ContentLength > maxRequestBytes ||
		(r.Method != http.MethodPost && !(p.endpoint == p.client.resource && r.Method == http.MethodDelete)) {
		return nil, ErrDenied
	}
	request := r.Clone(r.Context())
	request.Header = r.Header.Clone()
	request.Header.Set("Authorization", "Bearer "+p.token)
	request.Header.Del("Idempotency-Key")
	request.Header.Del("X-Idempotency-Key")
	request.GetBody = nil // Do not make POSTs replayable by the HTTP transport.
	response, err := p.client.transport.RoundTrip(request)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
		return nil, ErrDenied
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 || response.Header.Get("Content-Encoding") != "" {
		return nil, ErrUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, p.limit+1))
	if err != nil || int64(len(data)) > p.limit {
		return nil, ErrUnavailable
	}
	if len(data) != 0 {
		media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
		if err != nil || media != "application/json" || !utf8.Valid(data) {
			return nil, ErrUnavailable
		}
		var document any
		if strictJSON(data, &document, int(p.limit)) != nil {
			return nil, ErrUnavailable
		}
	}
	if p.client.closed.Load() {
		return nil, ErrUnavailable
	}
	response.Body = io.NopCloser(bytes.NewReader(data))
	response.ContentLength = int64(len(data))
	return response, nil
}

func (c *Client) httpClient(token, endpoint string, limit int64) (*http.Client, error) {
	if c == nil || c.transport == nil || c.closed.Load() || !validToken(token) {
		return nil, ErrInput
	}
	return &http.Client{Transport: pinnedTransport{c, token, endpoint, limit}, Timeout: callTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

func (c *Client) post(ctx context.Context, token, route string, input, output any) error {
	if c == nil || ctx == nil {
		return ErrInput
	}
	endpoint := c.origin + route
	client, err := c.httpClient(token, endpoint, maxManagementBytes)
	if err != nil {
		return err
	}
	data, err := json.Marshal(input)
	if err != nil || len(data) > maxManagementBytes {
		return ErrInput
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return ErrInput
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		if errors.Is(err, ErrDenied) {
			return ErrDenied
		}
		return ErrUnavailable
	}
	defer response.Body.Close()
	data, err = io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || strictJSON(data, output, maxManagementBytes) != nil {
		return ErrUnavailable
	}
	return nil
}

// Strict bounded decoding also rejects duplicate/case-variant keys, which the
// ordinary Go decoder would otherwise resolve by accepting the last value.
func strictJSON(data []byte, output any, limit int) error {
	if len(data) == 0 || len(data) > limit || !utf8.Valid(data) {
		return ErrUnavailable
	}
	d := json.NewDecoder(bytes.NewReader(data))
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 12 {
			return ErrUnavailable
		}
		token, err := d.Token()
		if err != nil {
			return ErrUnavailable
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		if delim != '{' && delim != '[' {
			return ErrUnavailable
		}
		seen := map[string]bool{}
		for d.More() {
			if delim == '{' {
				key, err := d.Token()
				if err != nil {
					return ErrUnavailable
				}
				name, ok := key.(string)
				name = strings.ToLower(name)
				if !ok || seen[name] {
					return ErrUnavailable
				}
				seen[name] = true
			}
			if err := walk(depth + 1); err != nil {
				return err
			}
		}
		_, err = d.Token()
		return err
	}
	if walk(0) != nil {
		return ErrUnavailable
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrUnavailable
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(output) != nil {
		return ErrUnavailable
	}
	return nil
}
