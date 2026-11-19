package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/surya-gorla/devicebridge/internal/ownerclient"
)

type requestFixture struct {
	n                        *networkFixture
	files                    map[string][]byte
	requestFile, receiptFile string
	clients                  int
}

func newRequestFixture(t *testing.T) *requestFixture {
	t.Helper()
	n := newNetworkFixture(t)
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(public)
	n.service.receipt.PublicKey = hex.EncodeToString(public)
	n.service.receipt.Fingerprint = strings.ToUpper(hex.EncodeToString(digest[:8]))
	r := &requestFixture{n: n, files: map[string][]byte{}, requestFile: filepath.Join(n.f.vault.directory, "request.json"),
		receiptFile: filepath.Join(n.f.vault.directory, "enrollment.json")}
	r.files[r.receiptFile], _ = json.Marshal(n.service.receipt)
	r.files[n.grantFile] = []byte(n.grant + "\n")
	n.f.app.network.read = func(name string, limit int64) ([]byte, error) {
		data, ok := r.files[name]
		if !ok || int64(len(data)) > limit {
			return nil, ownerclient.ErrProtectedFile
		}
		return bytes.Clone(data), nil
	}
	n.f.app.network.checkOutput = func(name string) error {
		if _, exists := r.files[name]; exists {
			return ownerclient.ErrProtectedFile
		}
		return nil
	}
	n.f.app.network.write = func(name string, data []byte) error {
		if _, exists := r.files[name]; exists {
			return ownerclient.ErrProtectedFile
		}
		r.files[name] = bytes.Clone(data)
		n.written++
		return nil
	}
	n.f.app.network.newClient = func(ownerclient.Config) (ownerService, error) {
		r.clients++
		return n.service, nil
	}
	return r
}

func (r *requestFixture) args(command string) []string {
	n := r.n
	args := []string{command, "--config", n.config, "--request-file", r.requestFile}
	if command != "approve-request" {
		args = append(args, "--token-env", "DEVICEBRIDGE_TEST_TOKEN")
	}
	switch command {
	case "prepare":
		args = append(args, "--receipt-file", r.receiptFile, "--workspace", n.f.identity.Workspace,
			"--owner-public-key", hex.EncodeToString(n.f.vault.public), "--operation", "read", "--path", "hello.txt")
	case "approve-request":
		args = append(args, "--vault", n.f.vault.directory, "--local-id", n.f.vault.binding.LocalID, "--root", n.f.root)
	case "submit-request":
		args = append(args, "--grant-file", n.grantFile, "--result-file", n.resultFile)
	}
	return args
}

func (r *requestFixture) prepare(t *testing.T) ownerclient.OperationRequest {
	t.Helper()
	if err := r.n.f.app.run(r.args("prepare")); err != nil {
		t.Fatal(err)
	}
	request, err := ownerclient.ParseOperationRequest(r.files[r.requestFile])
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func TestRequestWorkflowPreparesReviewsSubmitsAndRecoversExactIntent(t *testing.T) {
	r := newRequestFixture(t)
	n := r.n
	request := r.prepare(t)
	if n.service.reconciles != 1 || n.service.submissions != 0 || n.f.vault.opens != 0 || n.f.vault.signs != 0 ||
		request.Identity() != n.f.identity || request.Path != "hello.txt" {
		t.Fatal("preparation signed, dispatched or changed identity")
	}
	retained := bytes.Clone(r.files[r.requestFile])
	n.f.out.Reset()
	before := r.clients
	n.f.app.interactive = true
	n.f.app.in = strings.NewReader("APPROVE\n")
	if err := n.f.app.run(r.args("approve-request")); err != nil {
		t.Fatal(err)
	}
	if r.clients != before || n.f.vault.signs != 1 || n.f.vault.initializations != 0 || n.f.outputs != 1 ||
		!strings.Contains(n.f.review.String(), request.OperationID) || !strings.Contains(n.f.review.String(), "hello.txt") {
		t.Fatal("approval lost exact review, used network or initialized identity")
	}
	r.files[n.grantFile] = []byte(n.f.grant + "\n")
	n.f.out.Reset()
	n.f.review.Reset()
	n.service.result.Operation.ID = request.OperationID
	if err := n.f.app.run(r.args("submit-request")); err != nil {
		t.Fatal(err)
	}
	if n.service.submissions != 1 || n.service.accountCalls != 1 || n.f.vault.signs != 1 || n.f.vault.opens != 1 ||
		n.service.request.OperationID != request.OperationID || n.service.request.Identity != request.Identity() ||
		n.service.request.Approval != n.f.grant || !bytes.Contains(r.files[n.resultFile], []byte("PRIVATE-RESULT-CONTENT")) {
		t.Fatal("submission changed request, signed again or lost protected content")
	}
	if err := n.f.app.run(r.args("status-request")); err != nil {
		t.Fatal(err)
	}
	if n.service.statuses != 1 || n.service.submissions != 1 || n.f.vault.signs != 1 || !bytes.Equal(retained, r.files[r.requestFile]) {
		t.Fatal("recovery changed the retained request or reexecuted")
	}
	for _, secret := range []string{n.f.grant, "PRIVATE-RESULT-CONTENT", "PRIVATE-ACCESS-TOKEN", r.requestFile, "hello.txt"} {
		if strings.Contains(n.f.out.String()+n.f.review.String(), secret) {
			t.Fatal("ordinary receipt disclosed protected data")
		}
	}
}

func TestRequestPreparationRejectsHistoricalReceiptMismatchAndExistingOutput(t *testing.T) {
	r := newRequestFixture(t)
	r.n.service.receipt.Owner = "different"
	if err := r.n.f.app.run(r.args("prepare")); !errors.Is(err, ownerclient.ErrDenied) || r.n.written != 0 || r.n.service.submissions != 0 {
		t.Fatal("stale or mismatched enrollment receipt promoted to a request")
	}
	r = newRequestFixture(t)
	r.files[r.requestFile] = []byte("existing retained request")
	if err := r.n.f.app.run(r.args("prepare")); !errors.Is(err, ownerclient.ErrProtectedFile) || r.clients != 0 || r.n.loaded != 0 ||
		string(r.files[r.requestFile]) != "existing retained request" {
		t.Fatal("existing request overwritten or network used")
	}
}

func TestRequestCommandsRejectOverridesAndRepeatedFlagsBeforeSideEffects(t *testing.T) {
	for _, command := range []string{"prepare", "approve-request", "submit-request", "status-request"} {
		for _, extra := range [][]string{{"--operation-id", strings.Repeat("b", 32)}, {"--endpoint", "https://outside.invalid/mcp"},
			{"--request-file", "other.json"}, {"--tenant", "different"}, {"--token", "secret"}} {
			t.Run(command+extra[0], func(t *testing.T) {
				r := newRequestFixture(t)
				if err := r.n.f.app.run(append(r.args(command), extra...)); !errors.Is(err, errArguments) || r.n.loaded != 0 || r.clients != 0 || r.n.f.vault.opens != 0 {
					t.Fatal("request override/repeated flag reached side effects")
				}
			})
		}
	}
}

func TestRequestCommandsRejectChangedResourceAndAccount(t *testing.T) {
	for _, command := range []string{"approve-request", "submit-request", "status-request"} {
		r := newRequestFixture(t)
		request := r.prepare(t)
		request.ResourceID = "https://127.0.0.1:12346/mcp"
		r.files[r.requestFile], _ = request.Encode()
		before := r.clients
		if err := r.n.f.app.run(r.args(command)); !errors.Is(err, ownerclient.ErrInput) || r.clients != before || r.n.f.vault.opens != 0 || r.n.service.submissions != 0 {
			t.Fatal("request rebound to a different service")
		}
	}
	for _, command := range []string{"submit-request", "status-request"} {
		r := newRequestFixture(t)
		r.prepare(t)
		r.n.service.account.Owner = "different"
		if err := r.n.f.app.run(r.args(command)); !errors.Is(err, ownerclient.ErrDenied) || r.n.service.submissions != 0 || r.n.service.statuses != 0 {
			t.Fatal("retained request used by a different verified account")
		}
	}
}

func TestRequestApprovalStillRequiresExactConsentPinAndFixture(t *testing.T) {
	for _, mutate := range []func(*requestFixture){
		func(r *requestFixture) {},
		func(r *requestFixture) { r.n.f.app.interactive = true; r.n.f.app.in = strings.NewReader("YES\n") },
		func(r *requestFixture) {
			r.n.f.app.interactive = true
			r.n.f.app.in = strings.NewReader("APPROVE\n")
			r.n.f.vault.public[0] ^= 1
		},
		func(r *requestFixture) {
			r.n.f.app.interactive = true
			r.n.f.app.in = strings.NewReader("APPROVE\n")
			r.n.f.root = filepath.Join(r.n.f.root, "missing")
		},
	} {
		r := newRequestFixture(t)
		r.prepare(t)
		before := r.clients
		mutate(r)
		if err := r.n.f.app.run(r.args("approve-request")); err == nil || r.n.f.vault.signs != 0 || r.n.f.outputs != 0 || r.clients != before {
			t.Fatal("request bypassed explicit review, pin or guarded root")
		}
	}
}

func TestRequestUncertaintyAndOutputFailuresNeverRetryOrResign(t *testing.T) {
	r := newRequestFixture(t)
	r.prepare(t)
	retained := bytes.Clone(r.files[r.requestFile])
	r.n.service.submitErr = ownerclient.ErrUncertain
	if err := r.n.f.app.run(r.args("submit-request")); !errors.Is(err, ownerclient.ErrUncertain) || r.n.service.submissions != 1 || r.n.f.vault.signs != 0 {
		t.Fatal("uncertain submission retried or signed")
	}
	if err := r.n.f.app.run(r.args("status-request")); err != nil || r.n.service.submissions != 1 || r.n.service.statuses != 1 || !bytes.Equal(retained, r.files[r.requestFile]) {
		t.Fatal("status recovery changed request or dispatched")
	}
	r = newRequestFixture(t)
	r.prepare(t)
	r.n.f.app.network.write = func(string, []byte) error { return ownerclient.ErrProtectedFile }
	if err := r.n.f.app.run(r.args("submit-request")); err == nil || !strings.Contains(err.Error(), "query status") || r.n.service.submissions != 1 || r.n.f.vault.signs != 0 {
		t.Fatal("failed result storage retried or hid recovery requirement")
	}
}
