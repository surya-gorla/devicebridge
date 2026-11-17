// bridgeprobe is a disposable test driver, not a product command. Its JSON
// stdin is fed only by the local maintained-provider experiment. No token,
// credential, key, grant, path or file content is printed or persisted.
package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/surya-gorla/devicebridge/internal/demodevice"
	"github.com/surya-gorla/devicebridge/internal/devicemcp"
	"github.com/surya-gorla/devicebridge/internal/opauth"
	"github.com/surya-gorla/devicebridge/internal/pairedlink"
	"github.com/surya-gorla/devicebridge/internal/pairing"
	"github.com/surya-gorla/devicebridge/internal/resourceauth"
)

type command struct {
	Action           string `json:"action"`
	Issuer           string `json:"issuer"`
	CA               string `json:"ca"`
	CertFile         string `json:"cert_file"`
	KeyFile          string `json:"key_file"`
	Token            string `json:"token"`
	Audience         string `json:"audience"`
	PublicKey        string `json:"public_key"`
	JWKSURL          string `json:"jwks_url"`
	IntrospectionURL string `json:"introspection_url"`
	ClientID         string `json:"client_id"`
	ClientSecret     string `json:"client_secret"`
}

type experiment struct {
	issuer, resource string
	providerClient   *http.Client
	certificate      tls.Certificate
	roots            *x509.CertPool
	server           *httptest.Server
	mu               sync.RWMutex
	handler          http.Handler
	remote           *resourceauth.RemoteVerifier
	coordinator      *pairing.Coordinator
	relayServer      *httptest.Server
	device           pairing.Device
	store            *opauth.BoltReplayStore
	signer           *opauth.Signer
	stateDir         string
	fixture          string
	stop             context.CancelFunc
	done             chan error
}

func (e *experiment) initialize(c command) error {
	if e.server != nil {
		return errors.New("already initialized")
	}
	certificate, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(c.CA)) {
		return errors.New("fixture CA unavailable")
	}
	e.issuer = c.Issuer
	e.certificate, e.roots = certificate, roots
	e.providerClient = &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}, Timeout: 3 * time.Second}
	e.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.RLock()
		handler := e.handler
		e.mu.RUnlock()
		if handler == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	e.server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}
	e.server.StartTLS()
	e.resource = e.server.URL + "/mcp"
	return nil
}

func (e *experiment) jwtControl(c command) (bool, bool, error) {
	block, _ := pem.Decode([]byte(c.PublicKey))
	if block == nil {
		return false, false, errors.New("fixture public key unavailable")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return false, false, err
	}
	public, ok := key.(*rsa.PublicKey)
	if !ok {
		return false, false, errors.New("fixture RSA public key unavailable")
	}
	verifier, err := resourceauth.NewVerifier(resourceauth.Config{
		Issuer: e.issuer, Audience: c.Audience, Keys: map[string]*rsa.PublicKey{"fixture-signing-key": public},
	})
	if err != nil {
		return false, false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := verifier.VerifyAccessToken(ctx, c.Token); err != nil {
		return false, false, err
	}
	remote, err := resourceauth.NewRemoteVerifier(ctx, resourceauth.RemoteConfig{
		Issuer: e.issuer, Audience: c.Audience, JWKSURL: c.JWKSURL, IntrospectionURL: c.IntrospectionURL,
		ClientID: c.ClientID, ClientSecret: c.ClientSecret, HTTPClient: e.providerClient, TokenMode: resourceauth.JWTAccessToken,
	})
	if err != nil {
		return true, false, err
	}
	defer remote.Close()
	_, err = remote.VerifyAccessToken(ctx, c.Token)
	return true, errors.Is(err, pairing.ErrDenied), nil
}

func (e *experiment) configure(c command) error {
	if e.server == nil || e.remote != nil {
		return errors.New("invalid configure state")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	remote, err := resourceauth.NewRemoteVerifier(ctx, resourceauth.RemoteConfig{
		Issuer: e.issuer, Audience: e.resource, IntrospectionURL: c.IntrospectionURL,
		ClientID: c.ClientID, ClientSecret: c.ClientSecret, HTTPClient: e.providerClient,
		TokenMode: resourceauth.OpaqueAccessToken,
	})
	if err != nil {
		return err
	}
	e.remote = remote
	owner, err := pairing.AuthorizeOwner(ctx, c.Token, remote, pairing.TokenRequirements{Issuer: e.issuer, Audience: e.resource}, time.Now())
	if err != nil {
		return err
	}
	guard, err := resourceauth.NewHTTPGuard(resourceauth.HTTPGuardConfig{
		ResourceID: e.resource, Issuer: e.issuer, Remote: remote,
		Scopes: []string{"devices:list"}, StepUpScopes: []string{"files:read", "devices:manage"},
	})
	if err != nil {
		return err
	}
	e.stateDir, err = os.MkdirTemp("", "devicebridge-oidc-go-state-")
	if err != nil {
		return err
	}
	e.coordinator, err = pairing.InitializeCoordinator(filepath.Join(e.stateDir, "pairing.db"), nil)
	if err != nil {
		return err
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	start, err := e.coordinator.Begin(public, "Disposable maintained-provider fixture")
	if err != nil {
		return err
	}
	if err := e.coordinator.Approve(owner, start.UserCode, start.Fingerprint); err != nil {
		return err
	}
	proof, err := pairing.EnrollmentProof(private, start.DeviceSecret, start.Challenge)
	if err != nil {
		return err
	}
	e.device, err = e.coordinator.Finish(start.DeviceSecret, proof)
	if err != nil {
		return err
	}
	e.relayServer = httptest.NewUnstartedServer(nil)
	endpoint := "wss://" + e.relayServer.Listener.Addr().String() + "/paired/connect"
	relay, err := pairedlink.NewLocalTLSServer(e.coordinator, endpoint)
	if err != nil {
		return err
	}
	e.relayServer.Config.Handler = relay.Handler()
	e.relayServer.TLS = &tls.Config{Certificates: []tls.Certificate{e.certificate}, MinVersion: tls.VersionTLS12}
	e.relayServer.StartTLS()
	e.fixture, err = demodevice.CreateFixture()
	if err != nil {
		return err
	}
	identity, err := demodevice.DemoIdentityForDevice(e.fixture, e.device.Owner.Tenant, e.device.Owner.User, e.device.ID)
	if err != nil {
		return err
	}
	ownerPublic, ownerPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	e.signer, err = opauth.NewSigner(ownerPrivate, identity)
	if err != nil {
		return err
	}
	e.store, err = opauth.OpenBoltReplayStore(filepath.Join(e.stateDir, "permissions.db"), ownerPublic, identity)
	if err != nil {
		return err
	}
	permissions, err := opauth.NewDurableVerifier(ownerPublic, identity, nil, e.store)
	if err != nil {
		return err
	}
	runnerCtx, stop := context.WithCancel(context.Background())
	e.stop = stop
	e.done = make(chan error, 1)
	go func() {
		e.done <- pairedlink.RunSyntheticDeviceTLSWithKey(runnerCtx,
			pairedlink.TLSClientConfig{Endpoint: endpoint, RootCAs: e.roots},
			e.device.ID, e.fixture, e.device.Owner.Tenant, e.device.Owner.User, private, permissions)
	}()
	deadline := time.Now().Add(3 * time.Second)
	for !relay.IsConnected(e.device.ID) {
		if time.Now().After(deadline) {
			return errors.New("fixture connection deadline")
		}
		time.Sleep(time.Millisecond)
	}
	handler, err := devicemcp.NewLocalHandler(devicemcp.Config{Guard: guard, Coordinator: e.coordinator, Relay: relay})
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.handler = handler
	e.mu.Unlock()
	return nil
}

type bearerTransport struct {
	token string
	base  http.RoundTripper
}

func (x bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	copy := r.Clone(r.Context())
	copy.Header.Set("Authorization", "Bearer "+x.token)
	return x.base.RoundTrip(copy)
}

func (e *experiment) read(token string) (bool, error) {
	if e.signer == nil {
		return false, errors.New("fixture not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "maintained-provider-fixture", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: e.resource, DisableStandaloneSSE: true,
		HTTPClient: &http.Client{Transport: bearerTransport{token: token, base: e.server.Client().Transport}},
	}, nil)
	if err != nil {
		return false, err
	}
	defer session.Close()
	grant, err := e.signer.Issue("read", "hello.txt", time.Now(), 30*time.Second)
	if err != nil {
		return false, err
	}
	result, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "read_text_file", Arguments: map[string]any{"device_id": e.device.ID, "path": "hello.txt", "approval": grant},
	})
	if err != nil || result == nil || result.IsError {
		return false, errors.New("fixture operation refused")
	}
	output, ok := result.StructuredContent.(map[string]any)
	if !ok {
		return false, errors.New("invalid fixture result")
	}
	content, ok := output["content"].(string)
	return ok && output["bytes"] == float64(46) && strings.Contains(content, "synthetic DeviceBridge computer"), nil
}

func (e *experiment) deny(token string) (bool, error) {
	if e.signer == nil {
		return false, errors.New("fixture not configured")
	}
	grant, err := e.signer.Issue("read", "hello.txt", time.Now(), 30*time.Second)
	if err != nil {
		return false, err
	}
	request, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{
			"name": "read_text_file", "arguments": map[string]any{"device_id": e.device.ID, "path": "hello.txt", "approval": grant},
			"_meta": map[string]any{mcp.MetaKeyProtocolVersion: "2026-07-28", mcp.MetaKeyClientInfo: map[string]any{"name": "negative-provider-test", "version": "1"}, mcp.MetaKeyClientCapabilities: map[string]any{}},
		},
	})
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.resource, strings.NewReader(string(request)))
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2026-07-28")
	req.Header.Set("Mcp-Method", "tools/call")
	req.Header.Set("Mcp-Name", "read_text_file")
	req.Header.Set("Mcp-Session-Id", "untrusted-previous-session")
	response, err := e.server.Client().Do(req)
	if err != nil {
		return false, err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 128<<10))
	return response.StatusCode == http.StatusUnauthorized && strings.Contains(response.Header.Get("WWW-Authenticate"), "resource_metadata="), nil
}

func (e *experiment) consumed() (int, error) {
	if e.store == nil {
		return 0, errors.New("fixture store not configured")
	}
	n, revoked, err := e.store.State()
	if err != nil || revoked {
		return 0, errors.New("fixture permission state unavailable")
	}
	return n, nil
}

func (e *experiment) close() {
	if e.stop != nil {
		e.stop()
		select {
		case <-e.done:
		case <-time.After(2 * time.Second):
		}
		e.stop = nil
	}
	if e.server != nil {
		e.server.Close()
		e.server = nil
	}
	if e.relayServer != nil {
		e.relayServer.Close()
		e.relayServer = nil
	}
	if e.remote != nil {
		e.remote.Close()
	}
	if e.store != nil {
		_ = e.store.Close()
	}
	if e.coordinator != nil {
		_ = e.coordinator.Close()
	}
	if e.providerClient != nil {
		e.providerClient.CloseIdleConnections()
	}
	if e.fixture != "" {
		_ = os.RemoveAll(e.fixture)
	}
	if e.stateDir != "" {
		_ = os.RemoveAll(e.stateDir)
	}
}

func main() {
	e := &experiment{}
	defer e.close()
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 4096), 64<<10)
	encoder := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		var c command
		err := json.Unmarshal(scanner.Bytes(), &c)
		response := map[string]any{"ok": false, "stage": c.Action}
		if err == nil {
			switch c.Action {
			case "init":
				err = e.initialize(c)
				response["resource"] = e.resource
				response["go_version"] = runtime.Version()
			case "jwt_control":
				response["local_signature_verified"], response["live_jwt_denied"], err = e.jwtControl(c)
			case "configure":
				err = e.configure(c)
				response["ready"] = err == nil
			case "read", "deny":
				if c.Action == "read" {
					response["fixture_read"], err = e.read(c.Token)
				} else {
					response["denied"], err = e.deny(c.Token)
				}
				if err == nil {
					response["consumed_permissions"], err = e.consumed()
				}
			case "close":
				e.close()
			default:
				err = errors.New("unknown fixture action")
			}
		}
		response["ok"] = err == nil
		if encoder.Encode(response) != nil || c.Action == "close" {
			return
		}
	}
}
