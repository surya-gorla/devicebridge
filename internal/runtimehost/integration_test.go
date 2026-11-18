package runtimehost

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/surya-gorla/devicebridge/internal/demodevice"
	"github.com/surya-gorla/devicebridge/internal/opauth"
	"github.com/surya-gorla/devicebridge/internal/pairing"
	"github.com/surya-gorla/devicebridge/internal/statefile"
)

// This is a local introspection FIXTURE, not an authorization server, a login
// flow or evidence of real human/provider consent policy. Every bridge request
// still crosses the actual configured HTTPS verifier and public HTTP routes.
type integrationProvider struct {
	server   *httptest.Server
	resource string
	secret   string
	mu       sync.Mutex
	tokens   map[string]map[string]any
	calls    atomic.Int64
	up       atomic.Bool
}

func integrationID(t *testing.T) string {
	t.Helper()
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		t.Fatal("fixture randomness unavailable")
	}
	return hex.EncodeToString(value[:])
}

func newIntegrationProvider(t *testing.T, resource string) *integrationProvider {
	t.Helper()
	p := &integrationProvider{resource: resource, secret: integrationID(t), tokens: map[string]map[string]any{}}
	p.up.Store(true)
	p.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.calls.Add(1)
		user, password, ok := r.BasicAuth()
		user, _ = url.QueryUnescape(user)
		password, _ = url.QueryUnescape(password)
		if !ok || user != "runtime-integration" || password != p.secret || r.Method != http.MethodPost ||
			r.URL.Path != "/introspect" || r.URL.RawQuery != "" || r.ParseForm() != nil ||
			r.PostForm.Get("token_type_hint") != "access_token" {
			t.Error("runtime violated the fixture introspection contract")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if !p.up.Load() {
			http.Error(w, "fixture provider unavailable", http.StatusServiceUnavailable)
			return
		}
		p.mu.Lock()
		status := p.tokens[r.PostForm.Get("token")]
		copy := make(map[string]any, len(status))
		for key, value := range status {
			copy[key] = value
		}
		p.mu.Unlock()
		if len(copy) == 0 {
			copy["active"] = false
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(copy)
	}))
	t.Cleanup(p.server.Close)
	return p
}

func (p *integrationProvider) token(t *testing.T, tenant, subject, scopes string) string {
	t.Helper()
	token := integrationID(t) + integrationID(t)
	now := time.Now().Unix()
	p.mu.Lock()
	p.tokens[token] = map[string]any{
		"active": true, "iss": p.server.URL, "sub": subject, "tenant_id": tenant,
		"principal_type": "user", "aud": p.resource, "iat": now - 1, "exp": now + 300,
		"client_id": "fixture-mcp-client", "token_type": "Bearer", "scope": scopes,
	}
	p.mu.Unlock()
	return token
}

func (p *integrationProvider) revoke(token string) {
	p.mu.Lock()
	p.tokens[token]["active"] = false
	p.mu.Unlock()
}

type integrationKeys struct {
	device, owner   crypto.Signer
	deviceDirectory string
	localID         string
}

type integrationRun struct {
	stop context.CancelFunc
	done chan struct{}
	err  error // observed only after done closes
}

type runtimeIntegration struct {
	cfg            Config
	runtime        *Runtime
	provider       *integrationProvider
	http           *http.Client
	transport      *http.Transport
	profile        string
	fixture        string
	ownerToken     string
	subject        string
	keys           integrationKeys
	enrolled       enrollmentRecord
	identity       opauth.Identity
	signer         *opauth.Signer
	permissionFile string
	runDevice      func(context.Context) error
	running        *integrationRun
	deviceConfig   DeviceConfig // populated only by the native protected-key variant
}

func integrationCertificates(t *testing.T, profile string) TLSConfig {
	t.Helper()
	rootPublic, rootPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("fixture CA generation failed")
	}
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, rootPublic, rootPrivate)
	if err != nil {
		t.Fatal("fixture CA certificate failed")
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("fixture TLS key generation failed")
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, public, rootPrivate)
	if err != nil {
		t.Fatal("fixture TLS certificate failed")
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal("fixture TLS key encoding failed")
	}
	defer clear(privateDER)
	defer clear(private)
	defer clear(rootPrivate)
	cfg := TLSConfig{CertificateFile: filepath.Join(profile, "server.pem"), PrivateKeyFile: filepath.Join(profile, "server.key"), RootsFile: filepath.Join(profile, "roots.pem")}
	for filename, data := range map[string][]byte{
		cfg.CertificateFile: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		cfg.PrivateKeyFile:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}),
		cfg.RootsFile:       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}),
	} {
		if err := writePrivateFile(filename, data); err != nil {
			t.Fatal("private fixture TLS material could not be written")
		}
		clear(data)
	}
	return cfg
}

func newRuntimeIntegration(t *testing.T, enrollers ...func(*testing.T, *runtimeIntegration, string, string)) *runtimeIntegration {
	t.Helper()
	h := &runtimeIntegration{profile: filepath.Join(t.TempDir(), "profile")}
	if err := InitializeConfigDirectory(h.profile); err != nil {
		t.Fatal(err)
	}
	fixture, err := demodevice.CreateFixture()
	if err != nil {
		t.Fatal("disposable workspace unavailable")
	}
	h.fixture = fixture
	t.Cleanup(func() { _ = os.RemoveAll(fixture) })
	initial, err := demodevice.DemoIdentity(fixture)
	if err != nil {
		t.Fatal("disposable workspace identity unavailable")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("private fixture listener unavailable")
	}
	t.Cleanup(func() { _ = listener.Close() })
	h.cfg = Config{Schema: 1, Profile: "private-loopback", Name: "runtime-integration", Listen: listener.Addr().String(),
		StateDirectory: filepath.Join(t.TempDir(), "state"), WorkspaceID: initial.Workspace, MaxOperations: 64,
		TLS: integrationCertificates(t, h.profile)}
	h.provider = newIntegrationProvider(t, h.cfg.ResourceID())
	providerRoots := filepath.Join(h.profile, "provider-roots.pem")
	if err := writePrivateFile(providerRoots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.provider.server.Certificate().Raw})); err != nil {
		t.Fatal("private provider trust fixture unavailable")
	}
	h.cfg.Provider = ProviderConfig{Issuer: h.provider.server.URL, TokenMode: "opaque", IntrospectionURL: h.provider.server.URL + "/introspect",
		ClientID: "runtime-integration", SecretEnvironment: "DEVICEBRIDGE_RUNTIME_FIXTURE_SECRET", RootsFile: providerRoots}
	t.Setenv(h.cfg.Provider.SecretEnvironment, h.provider.secret)
	encoded, _ := json.Marshal(h.cfg)
	configFile := filepath.Join(h.profile, "runtime.json")
	if err := writePrivateFile(configFile, encoded); err != nil {
		t.Fatal("runtime fixture profile unavailable")
	}
	h.cfg, err = LoadConfig(configFile)
	if err != nil {
		t.Fatal("runtime could not load its trusted profile")
	}
	if err := InitializeState(h.cfg); err != nil {
		t.Fatal(err)
	}
	h.startRuntime(t, listener)
	roots, err := loadRoots(h.cfg.TLS.RootsFile)
	if err != nil {
		t.Fatal(err)
	}
	h.transport = &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	h.http = &http.Client{Transport: h.transport, Timeout: 4 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(h.transport.CloseIdleConnections)
	h.subject = "fixture-account"
	h.ownerToken = h.provider.token(t, "fixture-tenant", h.subject, "devices:list devices:manage files:read")
	var account struct{ Tenant, Owner string }
	subjectHash := sha256.Sum256([]byte(h.provider.server.URL + "\x00" + h.subject))
	if code := h.post(t, "/owner/account", h.ownerToken, struct{}{}, &account); code != http.StatusOK ||
		account.Tenant != "fixture-tenant" || account.Owner != "u_"+hex.EncodeToString(subjectHash[:16]) {
		t.Fatalf("authenticated account route did not return the fixture principal: HTTP %d, provider calls %d", code, h.provider.calls.Load())
	}
	h.keys = newIntegrationKeys(t, account.Tenant, account.Owner)
	if len(enrollers) == 0 {
		h.enroll(t, account.Tenant, account.Owner)
	} else if len(enrollers) == 1 {
		enrollers[0](t, h, account.Tenant, account.Owner)
	} else {
		t.Fatal("one explicit fixture enrollment driver required")
	}
	h.identity, err = demodevice.DemoIdentityForDevice(h.fixture, h.enrolled.Tenant, h.enrolled.Owner, h.enrolled.DeviceID)
	if err != nil || h.identity.Workspace != h.cfg.WorkspaceID {
		t.Fatal("runtime and local executor workspace bindings differ")
	}
	h.signer, err = opauth.NewSignerWithKey(h.keys.owner, h.identity)
	if err != nil {
		t.Fatal(err)
	}
	prepareIntegrationDevice(t, h)
	return h
}

func (h *runtimeIntegration) startRuntime(t *testing.T, listener net.Listener) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	var err error
	if listener == nil {
		h.runtime, err = Start(ctx, h.cfg)
	} else {
		h.runtime, err = start(ctx, h.cfg, listener)
	}
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	runtime := h.runtime
	t.Cleanup(func() {
		cancel()
		_ = runtime.Close()
		wait, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		if errors.Is(runtime.Wait(wait), context.DeadlineExceeded) {
			t.Error("private runtime did not stop")
		}
	})
}

func (h *runtimeIntegration) post(t *testing.T, route, token string, input, output any) int {
	t.Helper()
	data, err := json.Marshal(input)
	if err != nil {
		t.Fatal("fixture request could not be encoded")
	}
	request, err := http.NewRequest(http.MethodPost, "https://"+h.cfg.Listen+route, bytes.NewReader(data))
	if err != nil {
		t.Fatal("fixture request could not be built")
	}
	request.Header.Set("Content-Type", "application/json")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := h.http.Do(request)
	if err != nil {
		t.Fatal("private management HTTPS request failed")
	}
	defer response.Body.Close()
	data, err = io.ReadAll(io.LimitReader(response.Body, 16<<10))
	if err != nil {
		t.Fatal("private management response could not be read")
	}
	if response.StatusCode == http.StatusOK && output != nil && json.Unmarshal(data, output) != nil {
		t.Fatal("private management returned an invalid response")
	}
	return response.StatusCode
}

func (h *runtimeIntegration) enroll(t *testing.T, tenant, owner string) {
	t.Helper()
	public := h.keys.device.Public().(ed25519.PublicKey)
	input := map[string]string{"public_key": hex.EncodeToString(public), "name": "Disposable runtime fixture"}
	listing := h.provider.token(t, tenant, h.subject, "devices:list")
	if h.post(t, "/owner/enrollment/begin", listing, input, nil) != http.StatusForbidden {
		t.Fatal("listing-only identity could begin enrollment")
	}
	var begin pairing.StartResult
	if h.post(t, "/owner/enrollment/begin", h.ownerToken, input, &begin) != http.StatusOK {
		t.Fatal("authenticated enrollment begin failed")
	}
	digest := sha256.Sum256(public)
	if begin.Fingerprint != strings.ToUpper(hex.EncodeToString(digest[:8])) || begin.Challenge == "" {
		t.Fatal("enrollment did not bind the local device public key")
	}
	other := h.provider.token(t, "another-tenant", "another-owner", "devices:manage")
	if h.post(t, "/owner/enrollment/inspect", other, map[string]string{"code": begin.UserCode}, nil) != http.StatusForbidden {
		t.Fatal("another account inspected an enrollment request")
	}
	var preview struct{ Fingerprint string }
	if h.post(t, "/owner/enrollment/inspect", h.ownerToken, map[string]string{"code": begin.UserCode}, &preview) != http.StatusOK || preview.Fingerprint != begin.Fingerprint {
		t.Fatal("enrollment preview did not match")
	}
	approval := map[string]string{"code": begin.UserCode, "fingerprint": begin.Fingerprint, "acknowledgement": ""}
	if h.post(t, "/owner/enrollment/approve", h.ownerToken, approval, nil) != http.StatusForbidden {
		t.Fatal("enrollment skipped explicit acknowledgement")
	}
	approval["acknowledgement"] = EnrollmentAcknowledgement
	if h.post(t, "/owner/enrollment/approve", h.ownerToken, approval, nil) != http.StatusOK {
		t.Fatal("acknowledged fixture enrollment failed")
	}
	proof, err := pairing.EnrollmentProofWithKey(h.keys.device, begin.DeviceSecret, begin.Challenge)
	if err != nil {
		t.Fatal("local enrolled-key proof failed")
	}
	finish := map[string]string{"device_secret": begin.DeviceSecret, "signature": hex.EncodeToString(proof)}
	if h.post(t, "/owner/enrollment/finish", other, finish, nil) != http.StatusForbidden {
		t.Fatal("another account completed enrollment with a device proof")
	}
	if h.post(t, "/owner/enrollment/finish", h.ownerToken, finish, &h.enrolled) != http.StatusOK ||
		h.enrolled.DeviceID == "" || h.enrolled.Tenant != tenant || h.enrolled.Owner != owner || h.enrolled.PublicKey != input["public_key"] {
		t.Fatal("enrolled receipt did not preserve authenticated identity and device key")
	}
	var reconciled enrollmentRecord
	if h.post(t, "/owner/enrollment/reconcile", h.ownerToken, map[string]string{"public_key": input["public_key"]}, &reconciled) != http.StatusOK || reconciled != h.enrolled {
		t.Fatal("read-only enrollment reconciliation changed the enrolled identity")
	}
	data, _ := json.Marshal(h.enrolled)
	if writePrivateFile(filepath.Join(h.profile, "enrollment.json"), data) != nil {
		t.Fatal("private enrollment receipt could not be stored")
	}
}

func integrationWait(t *testing.T, predicate func() bool) {
	t.Helper()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for !predicate() {
		select {
		case <-deadline.C:
			t.Fatal("runtime lifecycle condition was not reached")
		case <-ticker.C:
		}
	}
}

func (h *runtimeIntegration) startDevice(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	run := &integrationRun{stop: cancel, done: make(chan struct{})}
	h.running = run
	go func() { run.err = h.runDevice(ctx); close(run.done) }()
	t.Cleanup(func() { stopIntegrationRun(t, run) })
	integrationWait(t, func() bool {
		select {
		case <-run.done:
			t.Fatalf("prepared runtime device exited before readiness: %v", run.err)
		default:
		}
		return h.runtime.relay.IsConnected(h.enrolled.DeviceID)
	})
}

func stopIntegrationRun(t *testing.T, run *integrationRun) {
	t.Helper()
	if run == nil {
		return
	}
	run.stop()
	select {
	case <-run.done:
	case <-time.After(2 * time.Second):
		t.Error("runtime device did not stop")
	}
}

func (h *runtimeIntegration) stopDevice(t *testing.T) {
	t.Helper()
	stopIntegrationRun(t, h.running)
	h.running = nil
	integrationWait(t, func() bool { return h.runtime.relay.ConnectedCount() == 0 })
}

func (h *runtimeIntegration) consumed(t *testing.T) int {
	t.Helper()
	if h.running != nil {
		t.Fatal("permission history inspection requires a stopped device")
	}
	store, err := opauth.OpenExistingBoltReplayStore(h.permissionFile, h.keys.owner.Public().(ed25519.PublicKey), h.identity, statefile.Options{RequirePrivateCustody: true})
	if err != nil {
		t.Fatal("durable permission history did not reopen")
	}
	defer store.Close()
	count, revoked, err := store.State()
	if err != nil || revoked {
		t.Fatal("durable permission history was unavailable or unexpectedly revoked")
	}
	return count
}

type integrationBearer struct {
	base  http.RoundTripper
	token string
}

func (b integrationBearer) RoundTrip(request *http.Request) (*http.Response, error) {
	copy := request.Clone(request.Context())
	copy.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(copy)
}

func (h *runtimeIntegration) mcpClient(t *testing.T, token string) *mcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "private-runtime-fixture", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: h.cfg.ResourceID(), DisableStandaloneSSE: true, MaxRetries: -1,
		HTTPClient: &http.Client{Transport: integrationBearer{base: h.transport, token: token},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil)
	if err != nil {
		t.Fatal("official MCP SDK could not connect to private runtime")
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func integrationCall(t *testing.T, client *mcp.ClientSession, name string, arguments any) (*mcp.CallToolResult, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	return client.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: arguments})
}

func integrationResult(t *testing.T, result *mcp.CallToolResult, err error) map[string]any {
	t.Helper()
	if err != nil || result == nil || result.IsError {
		t.Fatal("authorized private runtime operation failed")
	}
	data, ok := result.StructuredContent.(map[string]any)
	if !ok {
		t.Fatal("runtime result omitted its structured contract")
	}
	return data
}

func integrationDenied(t *testing.T, result *mcp.CallToolResult, err error) {
	t.Helper()
	if err == nil && (result == nil || !result.IsError) {
		t.Fatal("unauthorized or unavailable runtime operation succeeded")
	}
	if result != nil && result.StructuredContent != nil {
		t.Fatal("denied runtime operation disclosed structured data")
	}
}

func (h *runtimeIntegration) grant(t *testing.T, operation, path string) string {
	t.Helper()
	grant, err := h.signer.Issue(operation, path, time.Now(), time.Minute)
	if err != nil {
		t.Fatal("separate owner permission signing failed")
	}
	return grant
}

func (h *runtimeIntegration) arguments(id, path, grant string) map[string]any {
	return map[string]any{"device_id": h.enrolled.DeviceID, "path": path, "approval": grant, "operation_id": id}
}

func integrationMetadata(t *testing.T, data map[string]any, id, state string) {
	t.Helper()
	if data["id"] != id || data["state"] != state || data["created_at"] == nil || data["updated_at"] == nil {
		t.Fatal("durable operation metadata lost its identity or outcome")
	}
	for key := range data {
		switch key {
		case "id", "state", "created_at", "updated_at", "reason", "outcome_sha256", "outcome_bytes":
		default:
			t.Fatal("durable metadata disclosed a non-whitelisted field")
		}
	}
}

func TestPrivateRuntimeHTTPSMCPWSSDurableLifecycle(t *testing.T) {
	h := newRuntimeIntegration(t)
	if h.runtime.relay.IsConnected(h.enrolled.DeviceID) {
		t.Fatal("enrollment alone advertised executor readiness")
	}
	h.startDevice(t)
	client := h.mcpClient(t, h.ownerToken)
	grant := h.grant(t, "read", "hello.txt")
	readID := integrationID(t)
	args := h.arguments(readID, "hello.txt", grant)
	untracked := h.arguments("", "hello.txt", grant)
	delete(untracked, "operation_id")
	result, err := integrationCall(t, client, "read_text_file", untracked)
	integrationDenied(t, result, err)
	listing := h.mcpClient(t, h.provider.token(t, h.enrolled.Tenant, h.subject, "devices:list"))
	result, err = integrationCall(t, listing, "read_text_file", args)
	integrationDenied(t, result, err)
	other := h.mcpClient(t, h.provider.token(t, "different-tenant", "different-owner", "files:read"))
	result, err = integrationCall(t, other, "read_text_file", args)
	integrationDenied(t, result, err)
	result, err = integrationCall(t, client, "read_text_file", args)
	out := integrationResult(t, result, err)
	if out["content"] != "Hello from a synthetic DeviceBridge computer.\n" || out["bytes"] != float64(46) {
		t.Fatal("runtime did not return the approved disposable fixture read")
	}
	integrationMetadata(t, out["operation"].(map[string]any), readID, "completed")
	result, err = integrationCall(t, client, "read_text_file", args)
	out = integrationResult(t, result, err)
	if out["duplicate"] != true || out["content"] != nil || out["bytes"] != nil {
		t.Fatal("duplicate operation replayed its file content")
	}
	result, err = integrationCall(t, client, "read_text_file", h.arguments(integrationID(t), "hello.txt", grant))
	integrationDenied(t, result, err)
	listID := integrationID(t)
	result, err = integrationCall(t, client, "list_directory", h.arguments(listID, ".", h.grant(t, "list", ".")))
	out = integrationResult(t, result, err)
	if entries, ok := out["entries"].([]any); !ok || len(entries) == 0 {
		t.Fatal("approved runtime listing was empty")
	}
	integrationMetadata(t, out["operation"].(map[string]any), listID, "completed")

	// An established SDK session cannot retain a revoked provider principal.
	h.provider.revoke(h.ownerToken)
	before := h.provider.calls.Load()
	result, err = integrationCall(t, client, "operation_status", map[string]any{"device_id": h.enrolled.DeviceID, "operation_id": readID})
	integrationDenied(t, result, err)
	if h.provider.calls.Load() <= before {
		t.Fatal("SDK session bypassed fresh provider verification")
	}
	_ = client.Close()
	h.ownerToken = h.provider.token(t, h.enrolled.Tenant, h.subject, "devices:list devices:manage files:read")
	h.stopDevice(t)
	if h.consumed(t) != 2 {
		t.Fatal("denials or duplicate requests consumed extra owner permissions")
	}
	if err := h.runtime.Close(); err != nil {
		t.Fatal(err)
	}
	wait, stop := context.WithTimeout(context.Background(), 2*time.Second)
	if err := h.runtime.Wait(wait); err != nil {
		stop()
		t.Fatal("explicit private runtime shutdown failed")
	}
	stop()
	h.startRuntime(t, nil)
	h.startDevice(t)
	client = h.mcpClient(t, h.ownerToken)
	for _, id := range []string{readID, listID} {
		result, err = integrationCall(t, client, "operation_status", map[string]any{"device_id": h.enrolled.DeviceID, "operation_id": id})
		integrationMetadata(t, integrationResult(t, result, err), id, "completed")
	}
	result, err = integrationCall(t, client, "read_text_file", args)
	out = integrationResult(t, result, err)
	if out["duplicate"] != true || out["content"] != nil || out["bytes"] != nil {
		t.Fatal("runtime restart replayed a completed result")
	}
	result, err = integrationCall(t, client, "read_text_file", h.arguments(integrationID(t), "hello.txt", grant))
	integrationDenied(t, result, err)
	result, err = integrationCall(t, client, "read_text_file", h.arguments(integrationID(t), "hello.txt", h.grant(t, "read", "hello.txt")))
	if integrationResult(t, result, err)["bytes"] != float64(46) {
		t.Fatal("fresh operation failed after runtime restart")
	}
	if h.post(t, "/owner/devices/revoke", h.ownerToken, map[string]string{"device_id": h.enrolled.DeviceID, "acknowledgement": "revoke-this-exact-device"}, nil) != http.StatusOK {
		t.Fatal("authenticated device revocation failed")
	}
	integrationWait(t, func() bool { return !h.runtime.relay.IsConnected(h.enrolled.DeviceID) })
	result, err = integrationCall(t, client, "operation_status", map[string]any{"device_id": h.enrolled.DeviceID, "operation_id": readID})
	integrationDenied(t, result, err)
	result, err = integrationCall(t, client, "read_text_file", h.arguments(integrationID(t), "hello.txt", h.grant(t, "read", "hello.txt")))
	integrationDenied(t, result, err)
	h.stopDevice(t)
	if h.consumed(t) != 3 {
		t.Fatal("restart/revocation changed durable one-use permission accounting")
	}
}

func TestPrivateRuntimeClosedJournalCannotDispatch(t *testing.T) {
	h := newRuntimeIntegration(t)
	h.startDevice(t)
	client := h.mcpClient(t, h.ownerToken)
	if err := h.runtime.journal.Close(); err != nil {
		t.Fatal(err)
	}
	result, err := integrationCall(t, client, "read_text_file", h.arguments(integrationID(t), "hello.txt", h.grant(t, "read", "hello.txt")))
	integrationDenied(t, result, err)
	h.stopDevice(t)
	if h.consumed(t) != 0 {
		t.Fatal("closed required journal fell back to untracked execution")
	}
}

func TestPrivateRuntimeProviderOutageCannotConsumeApproval(t *testing.T) {
	h := newRuntimeIntegration(t)
	h.startDevice(t)
	client := h.mcpClient(t, h.ownerToken)
	args := h.arguments(integrationID(t), "hello.txt", h.grant(t, "read", "hello.txt"))
	h.provider.up.Store(false)
	result, err := integrationCall(t, client, "read_text_file", args)
	integrationDenied(t, result, err)
	h.provider.up.Store(true)
	// Without an OAuth handler the SDK treats HTTP401 as a failed logical
	// connection. Recovery is an explicit new client and request, not an
	// automatic reauthorization or replay of the blocked file operation.
	_ = client.Close()
	client = h.mcpClient(t, h.ownerToken)
	result, err = integrationCall(t, client, "read_text_file", args)
	if integrationResult(t, result, err)["bytes"] != float64(46) {
		t.Fatal("provider outage consumed the subsequent explicit request's approval")
	}
	h.stopDevice(t)
	if h.consumed(t) != 1 {
		t.Fatal("provider outage changed device permission history")
	}
}

func TestPrivateRuntimeMarkerLossIsStickyAndClosesExecutor(t *testing.T) {
	h := newRuntimeIntegration(t)
	h.startDevice(t)
	marker := filepath.Join(h.cfg.StateDirectory, "runtime.json")
	if err := os.Remove(marker); err != nil {
		t.Fatal("temporary runtime marker could not be removed")
	}
	wait, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := h.runtime.Wait(wait); !errors.Is(err, ErrState) {
		t.Fatalf("runtime marker loss did not report its terminal cause: %v", err)
	}
	if h.runtime.relay.IsConnected(h.enrolled.DeviceID) {
		t.Fatal("stopped runtime retained an online executor")
	}
	h.stopDevice(t)
	if h.consumed(t) != 0 {
		t.Fatal("runtime marker loss consumed an owner approval")
	}
	if restarted, err := Start(context.Background(), h.cfg); !errors.Is(err, ErrState) || restarted != nil {
		if restarted != nil {
			_ = restarted.Close()
		}
		t.Fatal("ordinary startup repaired missing runtime state")
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed startup recreated a missing runtime marker")
	}
	// Restoration cannot revive the failed instance or erase its reported cause.
	data, _ := json.Marshal(stateMarker{Schema: 1, Binding: h.cfg.binding()})
	if writePrivateFile(marker, data) != nil || !errors.Is(h.runtime.Wait(wait), ErrState) || !h.runtime.closed.Load() {
		t.Fatal("marker restoration revived a failed runtime instance")
	}
}
