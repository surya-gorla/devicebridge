package ownerclient

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/surya-gorla/devicebridge/internal/agent"
	"github.com/surya-gorla/devicebridge/internal/opauth"
	"github.com/surya-gorla/devicebridge/internal/operationlog"
	"github.com/surya-gorla/devicebridge/internal/pairing"
	"github.com/surya-gorla/devicebridge/internal/resourceauth"
)

const protocolDevice = "dev_0123456789abcdef0123456789abcdef"
const protocolOperation = "0123456789abcdef0123456789abcdef"

// This TLS fixture uses the production RemoteVerifier/HTTPGuard/account-bound
// coordinator against an explicit test introspection provider. Its MCP tool
// outcomes are controlled fixtures, not proof of native file execution or a
// production human login. Runtime/device integration is tested separately.
type protocolFixture struct {
	server, provider                                                          *httptest.Server
	client                                                                    *Client
	account                                                                   Account
	coordinator                                                               *pairing.Coordinator
	active, filesScope                                                        atomic.Bool
	dropFinish, mismatchFinish, mismatchBegin, dropTool, badStatus, toolError atomic.Bool
	providerCalls, toolCalls, executions                                      atomic.Int64
	mu                                                                        sync.Mutex
	calls                                                                     map[string]int
	statuses                                                                  map[string]operationlog.Status
}

func (f *protocolFixture) called(route string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[route]
}

func newProtocolFixture(t *testing.T) *protocolFixture {
	t.Helper()
	f := &protocolFixture{calls: map[string]int{}, statuses: map[string]operationlog.Status{}}
	f.active.Store(true)
	f.filesScope.Store(true)
	f.server = httptest.NewUnstartedServer(nil)
	resource := "https://" + f.server.Listener.Addr().String() + "/mcp"
	f.provider = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.providerCalls.Add(1)
		user, secret, ok := r.BasicAuth()
		if r.Method != http.MethodPost || r.URL.Path != "/introspect" || !ok || user != "fixture-client" || secret != "fixture-secret-not-a-real-credential" || r.ParseForm() != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if !f.active.Load() || r.Form.Get("token") != fixtureToken {
			fmt.Fprint(w, `{"active":false}`)
			return
		}
		scopes := "devices:list devices:manage"
		if f.filesScope.Load() {
			scopes += " files:read"
		}
		now := time.Now().UTC()
		json.NewEncoder(w).Encode(map[string]any{"active": true, "iss": f.provider.URL, "sub": "fixture-owner",
			"aud": resource, "exp": now.Add(time.Minute).Unix(), "iat": now.Add(-time.Second).Unix(),
			"client_id": "fixture-client", "scope": scopes, "token_type": "Bearer", "tenant_id": "tenant", "principal_type": "user"})
	}))
	t.Cleanup(f.provider.Close)
	remote, err := resourceauth.NewRemoteVerifier(context.Background(), resourceauth.RemoteConfig{
		Issuer: f.provider.URL, Audience: resource, IntrospectionURL: f.provider.URL + "/introspect",
		ClientID: "fixture-client", ClientSecret: "fixture-secret-not-a-real-credential", TokenMode: resourceauth.OpaqueAccessToken,
		HTTPClient: f.provider.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remote.Close)
	guard, err := resourceauth.NewHTTPGuard(resourceauth.HTTPGuardConfig{ResourceID: resource, Issuer: f.provider.URL, Remote: remote,
		Scopes: []string{"devices:list"}, StepUpScopes: []string{"devices:manage", "files:read"}})
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	f.coordinator, err = pairing.InitializeCoordinator(filepath.Join(directory, "pairing.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.coordinator.Close() })
	digest := sha256.Sum256([]byte(f.provider.URL + "\x00fixture-owner"))
	f.account = Account{"tenant", "u_" + hex.EncodeToString(digest[:16])}
	routes := map[string]http.Handler{}
	for _, route := range []string{"account", "enrollment/begin", "enrollment/inspect", "enrollment/approve", "enrollment/finish", "enrollment/reconcile", "devices/revoke"} {
		full := "/owner/" + route
		routes[full], err = guard.ProtectRoute("devices:manage", full, http.HandlerFunc(f.management))
		if err != nil {
			t.Fatal(err)
		}
	}
	sdk := mcp.NewServer(&mcp.Implementation{Name: "controlled-owner-client-fixture", Version: "1"}, &mcp.ServerOptions{Capabilities: &mcp.ServerCapabilities{}})
	mcp.AddTool(sdk, &mcp.Tool{Name: "read_text_file"}, f.read)
	mcp.AddTool(sdk, &mcp.Tool{Name: "list_directory"}, f.list)
	mcp.AddTool(sdk, &mcp.Tool{Name: "operation_status"}, f.status)
	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return sdk }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, MaxRequestBodyBytes: 16 << 10})
	protected, err := guard.Authenticate(mcpHandler)
	if err != nil {
		t.Fatal(err)
	}
	f.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handler, ok := routes[r.URL.Path]; ok {
			handler.ServeHTTP(w, r)
			return
		}
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		data, _ := io.ReadAll(io.LimitReader(r.Body, 16<<10))
		r.Body = io.NopCloser(bytes.NewReader(data))
		if f.dropTool.Load() && bytes.Contains(data, []byte(`"method":"tools/call"`)) {
			recorder := httptest.NewRecorder()
			protected.ServeHTTP(recorder, r)
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
			return
		}
		protected.ServeHTTP(w, r)
	})
	f.server.StartTLS()
	t.Cleanup(f.server.Close)
	f.client = clientForServer(t, f.server)
	return f
}

func (f *protocolFixture) management(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.calls[r.URL.Path]++
	f.mu.Unlock()
	principal, _ := resourceauth.PrincipalFromContext(r.Context())
	w.Header().Set("Content-Type", "application/json")
	var result any
	var err error
	switch r.URL.Path {
	case "/owner/account":
		owner := principal.Owner()
		result = Account{owner.Tenant, owner.User}
	case "/owner/enrollment/begin":
		var in struct {
			PublicKey string `json:"public_key"`
			Name      string `json:"name"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		public, _ := hex.DecodeString(in.PublicKey)
		var start pairing.StartResult
		start, err = f.coordinator.BeginForAccount(principal, ed25519.PublicKey(public), in.Name)
		if f.mismatchBegin.Load() {
			start.Fingerprint = "0000000000000000"
		}
		result = start
	case "/owner/enrollment/inspect":
		var in struct {
			Code string `json:"code"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		var preview pairing.Preview
		preview, err = f.coordinator.Inspect(principal, in.Code)
		result = map[string]any{"name": preview.Name, "fingerprint": preview.Fingerprint, "expires_at": preview.ExpiresAt}
	case "/owner/enrollment/approve":
		var in struct {
			Code            string `json:"code"`
			Fingerprint     string `json:"fingerprint"`
			Acknowledgement string `json:"acknowledgement"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		if in.Acknowledgement != EnrollmentAcknowledgement {
			err = ErrConsent
		} else {
			err = f.coordinator.Approve(principal, in.Code, in.Fingerprint)
		}
		result = map[string]bool{"approved": err == nil}
	case "/owner/enrollment/finish":
		var in struct {
			DeviceSecret string `json:"device_secret"`
			Signature    string `json:"signature"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		proof, _ := hex.DecodeString(in.Signature)
		var device pairing.Device
		device, err = f.coordinator.FinishForAccount(principal, in.DeviceSecret, proof)
		if err == nil && f.dropFinish.Load() {
			conn, _, e := w.(http.Hijacker).Hijack()
			if e == nil {
				conn.Close()
			}
			return
		}
		receipt := receiptFor(device)
		if f.mismatchFinish.Load() {
			receipt.Owner = "another-owner"
		}
		result = receipt
	case "/owner/enrollment/reconcile":
		var in struct {
			PublicKey string `json:"public_key"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		public, _ := hex.DecodeString(in.PublicKey)
		var device pairing.Device
		device, err = f.coordinator.EnrollmentForAccountKey(principal, ed25519.PublicKey(public))
		result = receiptFor(device)
	case "/owner/devices/revoke":
		var in struct {
			DeviceID        string `json:"device_id"`
			Acknowledgement string `json:"acknowledgement"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		if in.Acknowledgement != RevocationAcknowledgement {
			err = ErrConsent
		} else {
			err = f.coordinator.Revoke(principal, in.DeviceID)
		}
		result = map[string]bool{"revoked": err == nil}
	}
	if err != nil {
		http.Error(w, "fixture request denied", http.StatusForbidden)
		return
	}
	json.NewEncoder(w).Encode(result)
}

func receiptFor(d pairing.Device) DeviceReceipt {
	return DeviceReceipt{d.ID, d.Owner.Tenant, d.Owner.User, d.Name, d.Fingerprint, hex.EncodeToString(d.PublicKey)}
}

type toolInput struct {
	DeviceID    string `json:"device_id"`
	Path        string `json:"path"`
	Approval    string `json:"approval"`
	OperationID string `json:"operation_id"`
}

func (f *protocolFixture) tool(ctx context.Context, input toolInput, list bool) (*mcp.CallToolResult, Result, error) {
	principal, ok := resourceauth.PrincipalFromContext(ctx)
	if !ok || !principal.HasScope("files:read", time.Now()) {
		return nil, Result{}, ErrDenied
	}
	f.toolCalls.Add(1)
	if f.toolError.Load() {
		return nil, Result{}, errors.New("PRIVATE-PATH PRIVATE-GRANT PRIVATE-CONTENT")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if status, ok := f.statuses[input.OperationID]; ok {
		return nil, Result{Operation: &status, Duplicate: true}, nil
	}
	f.executions.Add(1)
	now := time.Now().UTC()
	sum := sha256.Sum256([]byte("fixture outcome"))
	status := operationlog.Status{ID: input.OperationID, State: operationlog.Completed, CreatedAt: now, UpdatedAt: now, OutcomeSHA256: hex.EncodeToString(sum[:]), OutcomeBytes: 15}
	f.statuses[input.OperationID] = status
	result := Result{Operation: &status}
	if list {
		entries := []agent.Entry{{Name: "fixture.txt"}}
		result.Entries = &entries
	} else {
		text := "private fixture result"
		size := len(text)
		result.Content = &text
		result.Bytes = &size
	}
	return nil, result, nil
}
func (f *protocolFixture) read(ctx context.Context, _ *mcp.CallToolRequest, input toolInput) (*mcp.CallToolResult, Result, error) {
	return f.tool(ctx, input, false)
}
func (f *protocolFixture) list(ctx context.Context, _ *mcp.CallToolRequest, input toolInput) (*mcp.CallToolResult, Result, error) {
	return f.tool(ctx, input, true)
}
func (f *protocolFixture) status(ctx context.Context, _ *mcp.CallToolRequest, input struct {
	DeviceID    string `json:"device_id"`
	OperationID string `json:"operation_id"`
}) (*mcp.CallToolResult, map[string]any, error) {
	principal, ok := resourceauth.PrincipalFromContext(ctx)
	if !ok || !principal.HasScope("files:read", time.Now()) {
		return nil, nil, ErrDenied
	}
	f.mu.Lock()
	status, ok := f.statuses[input.OperationID]
	f.mu.Unlock()
	if !ok {
		return nil, nil, ErrDenied
	}
	data, _ := json.Marshal(status)
	result := map[string]any{}
	json.Unmarshal(data, &result)
	if f.badStatus.Load() {
		result["content"] = "PRIVATE-CONTENT"
	}
	return nil, result, nil
}

type countedSigner struct {
	key   ed25519.PrivateKey
	signs atomic.Int64
}

func (k *countedSigner) Public() crypto.PublicKey { return k.key.Public() }
func (k *countedSigner) Sign(random io.Reader, message []byte, options crypto.SignerOpts) ([]byte, error) {
	k.signs.Add(1)
	return k.key.Sign(random, message, options)
}

func fixtureKey(t *testing.T) *countedSigner {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(key) })
	return &countedSigner{key: key}
}

func beginReviewed(t *testing.T, f *protocolFixture, key *countedSigner) (*Enrollment, EnrollmentReview) {
	t.Helper()
	pending, err := f.client.Begin(context.Background(), fixtureToken, f.account, key.Public().(ed25519.PublicKey), "Disposable device")
	if err != nil {
		t.Fatalf("begin: %v; account calls=%d, begin calls=%d", err, f.called("/owner/account"), f.called("/owner/enrollment/begin"))
	}
	review, err := f.client.Inspect(context.Background(), fixtureToken, pending)
	if err != nil {
		t.Fatalf("inspect: %v; inspect calls=%d", err, f.called("/owner/enrollment/inspect"))
	}
	return pending, review
}

func TestEnrollmentRequiresExactConsentAndDeviceProof(t *testing.T) {
	f := newProtocolFixture(t)
	key := fixtureKey(t)
	pending, review := beginReviewed(t, f, key)
	if _, err := f.client.Finish(context.Background(), fixtureToken, pending, key); err == nil || key.signs.Load() != 0 {
		t.Fatal("unapproved enrollment signed")
	}
	for _, consent := range []EnrollmentConsent{{}, {review.Code, "wrong", EnrollmentAcknowledgement}, {"wrong", review.Fingerprint, EnrollmentAcknowledgement}, {review.Code, review.Fingerprint, ""}} {
		if err := f.client.Approve(context.Background(), fixtureToken, pending, consent); err == nil {
			t.Fatal("inexact consent accepted")
		}
	}
	if f.called("/owner/enrollment/approve") != 0 {
		t.Fatal("invalid consent reached server")
	}
	if err := f.client.Approve(context.Background(), fixtureToken, pending, EnrollmentConsent{review.Code, review.Fingerprint, EnrollmentAcknowledgement}); err != nil {
		t.Fatal(err)
	}
	wrong := fixtureKey(t)
	if _, err := f.client.Finish(context.Background(), fixtureToken, pending, wrong); err == nil || wrong.signs.Load() != 0 {
		t.Fatal("different key used for proof")
	}
	receipt, err := f.client.Finish(context.Background(), fixtureToken, pending, key)
	if err != nil || !receipt.matches(f.account, key.Public().(ed25519.PublicKey)) || key.signs.Load() != 1 || f.called("/owner/enrollment/finish") != 1 {
		t.Fatal("approved proof did not enroll exact key")
	}
	if _, err := f.client.Finish(context.Background(), fixtureToken, pending, key); err == nil || key.signs.Load() != 1 {
		t.Fatal("finish retried automatically")
	}
	reconciled, err := f.client.Reconcile(context.Background(), fixtureToken, f.account, key.Public().(ed25519.PublicKey))
	if err != nil || reconciled != receipt || key.signs.Load() != 1 {
		t.Fatal("reconciliation changed identity or signed")
	}
}

func TestLostFinishResponseReconcilesWithoutSigningOrRekey(t *testing.T) {
	f := newProtocolFixture(t)
	key := fixtureKey(t)
	pending, review := beginReviewed(t, f, key)
	if err := f.client.Approve(context.Background(), fixtureToken, pending, EnrollmentConsent{review.Code, review.Fingerprint, EnrollmentAcknowledgement}); err != nil {
		t.Fatal(err)
	}
	f.dropFinish.Store(true)
	if _, err := f.client.Finish(context.Background(), fixtureToken, pending, key); !errors.Is(err, ErrEnrollmentUncertain) {
		t.Fatal("lost finish was not uncertain")
	}
	if f.called("/owner/enrollment/finish") != 1 || key.signs.Load() != 1 {
		t.Fatal("lost finish retried")
	}
	if _, err := f.client.Finish(context.Background(), fixtureToken, pending, key); err == nil || key.signs.Load() != 1 {
		t.Fatal("uncertain finish signed again")
	}
	receipt, err := f.client.Reconcile(context.Background(), fixtureToken, f.account, key.Public().(ed25519.PublicKey))
	if err != nil || !receipt.matches(f.account, key.Public().(ed25519.PublicKey)) || key.signs.Load() != 1 || f.called("/owner/enrollment/begin") != 1 {
		t.Fatal("reconciliation failed or created new enrollment")
	}
}

func TestEnrollmentRejectsIdentityPinExpiryAndRevokedToken(t *testing.T) {
	f := newProtocolFixture(t)
	key := fixtureKey(t)
	if _, err := f.client.Begin(context.Background(), fixtureToken, Account{"tenant", "different-owner"}, key.Public().(ed25519.PublicKey), "Device"); err == nil || f.called("/owner/enrollment/begin") != 0 {
		t.Fatal("wrong local account accepted")
	}
	f.mismatchBegin.Store(true)
	if _, err := f.client.Begin(context.Background(), fixtureToken, f.account, key.Public().(ed25519.PublicKey), "Device"); err == nil {
		t.Fatal("changed public fingerprint accepted")
	}
	f.mismatchBegin.Store(false)
	pending, review := beginReviewed(t, f, key)
	f.client.now = func() time.Time { return review.ExpiresAt }
	if err := f.client.Approve(context.Background(), fixtureToken, pending, EnrollmentConsent{review.Code, review.Fingerprint, EnrollmentAcknowledgement}); err == nil || f.called("/owner/enrollment/approve") != 0 {
		t.Fatal("expired consent reached service")
	}
	f.client.now = time.Now
	f.active.Store(false)
	if _, err := f.client.Account(context.Background(), fixtureToken); err == nil {
		t.Fatal("revoked account token accepted")
	}
	if err := f.client.Approve(context.Background(), fixtureToken, pending, EnrollmentConsent{review.Code, review.Fingerprint, EnrollmentAcknowledgement}); err == nil || f.called("/owner/enrollment/approve") != 0 || key.signs.Load() != 0 {
		t.Fatal("revocation did not stop enrollment")
	}
}

func TestFinishResponseCannotReplaceLocalIdentity(t *testing.T) {
	f := newProtocolFixture(t)
	key := fixtureKey(t)
	pending, review := beginReviewed(t, f, key)
	if err := f.client.Approve(context.Background(), fixtureToken, pending, EnrollmentConsent{review.Code, review.Fingerprint, EnrollmentAcknowledgement}); err != nil {
		t.Fatal(err)
	}
	f.mismatchFinish.Store(true)
	if _, err := f.client.Finish(context.Background(), fixtureToken, pending, key); !errors.Is(err, ErrEnrollmentUncertain) {
		t.Fatal("mismatched receipt accepted")
	}
	receipt, err := f.client.Reconcile(context.Background(), fixtureToken, f.account, key.Public().(ed25519.PublicKey))
	if err != nil || receipt.Owner != f.account.Owner || key.signs.Load() != 1 {
		t.Fatal("exact existing-key reconciliation failed")
	}
}

func TestRevocationRequiresExactAccountAndExplicitAcknowledgement(t *testing.T) {
	f := newProtocolFixture(t)
	key := fixtureKey(t)
	pending, review := beginReviewed(t, f, key)
	if err := f.client.Approve(context.Background(), fixtureToken, pending, EnrollmentConsent{review.Code, review.Fingerprint, EnrollmentAcknowledgement}); err != nil {
		t.Fatal(err)
	}
	receipt, err := f.client.Finish(context.Background(), fixtureToken, pending, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		account     Account
		device, ack string
	}{
		{Account{"tenant", "other-owner"}, receipt.DeviceID, RevocationAcknowledgement},
		{f.account, receipt.DeviceID, ""}, {f.account, "not-a-device", RevocationAcknowledgement},
	} {
		if err := f.client.RevokeDevice(context.Background(), fixtureToken, tc.account, tc.device, tc.ack); err == nil {
			t.Fatal("inexact revocation accepted")
		}
	}
	if f.called("/owner/devices/revoke") != 0 {
		t.Fatal("invalid revocation reached service")
	}
	if err := f.client.RevokeDevice(context.Background(), fixtureToken, f.account, receipt.DeviceID, RevocationAcknowledgement); err != nil {
		t.Fatal(err)
	}
	if f.called("/owner/devices/revoke") != 1 || key.signs.Load() != 1 {
		t.Fatal("revocation retried or signed")
	}
	if _, err := f.client.Reconcile(context.Background(), fixtureToken, f.account, key.Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("revoked enrollment treated as active")
	}
}

func signedRequest(t *testing.T, f *protocolFixture, operation, id string) SubmitRequest {
	t.Helper()
	key := fixtureKey(t)
	identity := opauth.Identity{Tenant: f.account.Tenant, Owner: f.account.Owner, Device: protocolDevice, Workspace: "fixture-workspace"}
	signer, err := opauth.NewSignerWithKey(key, identity)
	if err != nil {
		t.Fatal(err)
	}
	path := "fixture.txt"
	if operation == "list" {
		path = "."
	}
	grant, err := signer.Issue(operation, path, time.Now().UTC().Truncate(time.Second), 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return SubmitRequest{OperationID: id, Identity: identity, OwnerPublicKey: key.Public().(ed25519.PublicKey), Operation: operation, Path: path, Approval: grant}
}

func TestSDKSubmitReadListDuplicateAndMetadataOnlyStatus(t *testing.T) {
	f := newProtocolFixture(t)
	for i, operation := range []string{"read", "list"} {
		id := protocolOperation
		if i == 1 {
			id = strings.Repeat("a", 32)
		}
		request := signedRequest(t, f, operation, id)
		result, err := f.client.Submit(context.Background(), fixtureToken, request)
		if err != nil || result.Duplicate || result.Operation == nil || result.Operation.ID != id {
			t.Fatal("SDK submission failed")
		}
		if operation == "read" && (result.Content == nil || *result.Content != "private fixture result") {
			t.Fatal("intentional API result absent")
		}
		if operation == "list" && (result.Entries == nil || len(*result.Entries) != 1) {
			t.Fatal("list API result absent")
		}
		duplicate, err := f.client.Submit(context.Background(), fixtureToken, request)
		if err != nil || !duplicate.Duplicate || duplicate.Content != nil || duplicate.Entries != nil {
			t.Fatal("duplicate response replayed content")
		}
		status, err := f.client.Status(context.Background(), fixtureToken, protocolDevice, id)
		if err != nil || status.ID != id || status.State != operationlog.Completed {
			t.Fatal("metadata status failed")
		}
	}
	if f.executions.Load() != 2 {
		t.Fatal("explicit duplicate executed again")
	}
	f.badStatus.Store(true)
	if _, err := f.client.Status(context.Background(), fixtureToken, protocolDevice, protocolOperation); err == nil || strings.Contains(err.Error(), "PRIVATE-CONTENT") {
		t.Fatal("status accepted or echoed content")
	}
}

func TestSubmitRejectsMissingIDChangedGrantScopeAndExpiredGrantBeforeNetwork(t *testing.T) {
	f := newProtocolFixture(t)
	valid := signedRequest(t, f, "read", protocolOperation)
	before := f.providerCalls.Load()
	for _, mutate := range []func(*SubmitRequest){func(r *SubmitRequest) { r.OperationID = "" }, func(r *SubmitRequest) { r.OperationID = "BAD" },
		func(r *SubmitRequest) { r.Path = "changed.txt" }, func(r *SubmitRequest) { r.Operation = "list" }, func(r *SubmitRequest) { r.Identity.Owner = "other" },
		func(r *SubmitRequest) { r.OwnerPublicKey = make(ed25519.PublicKey, 32) }, func(r *SubmitRequest) { r.Approval = "invalid" }} {
		request := valid
		mutate(&request)
		if _, err := f.client.Submit(context.Background(), fixtureToken, request); err == nil {
			t.Fatal("invalid request accepted")
		}
	}
	f.client.now = func() time.Time { return time.Now().Add(time.Minute) }
	if _, err := f.client.Submit(context.Background(), fixtureToken, valid); err == nil {
		t.Fatal("expired grant accepted")
	}
	if f.toolCalls.Load() != 0 || f.providerCalls.Load() != before {
		t.Fatal("invalid local approval reached network")
	}
}

func TestSDKLostOutcomeNeverRetriesAndFreshScopeRevocationDenies(t *testing.T) {
	f := newProtocolFixture(t)
	request := signedRequest(t, f, "read", protocolOperation)
	f.dropTool.Store(true)
	if _, err := f.client.Submit(context.Background(), fixtureToken, request); !errors.Is(err, ErrUncertain) {
		t.Fatal("lost outcome was not uncertain")
	}
	if f.toolCalls.Load() != 1 || f.executions.Load() != 1 {
		t.Fatal("uncertain operation automatically retried")
	}
	f.dropTool.Store(false)
	if status, err := f.client.Status(context.Background(), fixtureToken, protocolDevice, protocolOperation); err != nil || status.State != operationlog.Completed {
		t.Fatal("retained ID did not recover metadata")
	}
	f.filesScope.Store(false)
	if _, err := f.client.Status(context.Background(), fixtureToken, protocolDevice, protocolOperation); err == nil {
		t.Fatal("removed file scope retained status access")
	}
	f.active.Store(false)
	if _, err := f.client.Submit(context.Background(), fixtureToken, request); err == nil || f.toolCalls.Load() != 1 {
		t.Fatal("revoked token dispatched work")
	}
}

func TestSDKToolErrorsNeverEchoServerDiagnostics(t *testing.T) {
	f := newProtocolFixture(t)
	f.toolError.Store(true)
	_, err := f.client.Submit(context.Background(), fixtureToken, signedRequest(t, f, "read", protocolOperation))
	if err == nil || strings.Contains(err.Error(), "PRIVATE-") {
		t.Fatal("server diagnostics escaped client boundary")
	}
}
