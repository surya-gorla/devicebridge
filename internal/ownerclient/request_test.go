package ownerclient

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/surya-gorla/devicebridge/internal/opauth"
)

func retainedRequest(t *testing.T) OperationRequest {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewOperationRequest("https://127.0.0.1:8443/mcp", opauth.Identity{Tenant: "tenant", Owner: "owner",
		Device: "dev_" + strings.Repeat("a", 32), Workspace: "workspace"}, public, "read", "diagnostic.txt")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestOperationRequestRetainsOneIdentityAndContainsNoAuthority(t *testing.T) {
	r := retainedRequest(t)
	first, err := r.Encode()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ParseOperationRequest(first)
	if err != nil || decoded != r {
		t.Fatal("retained request changed during round trip")
	}
	second, err := decoded.Encode()
	if err != nil || !bytes.Equal(first, second) {
		t.Fatal("request encoding changed its identity")
	}
	if other := retainedRequest(t); other.OperationID == r.OperationID {
		t.Fatal("preparation reused a recovery ID")
	}
	for _, secretField := range []string{"approval", "access_token", "private_key", "content"} {
		if bytes.Contains(first, []byte(`"`+secretField+`"`)) {
			t.Fatal("authority or content included in retained intent")
		}
	}
	submission, err := decoded.Submission(r.ResourceID, "separately-supplied-existing-grant")
	if err != nil || submission.OperationID != r.OperationID || submission.Identity != r.Identity() ||
		submission.Path != r.Path || submission.Operation != r.Operation ||
		hex.EncodeToString(submission.OwnerPublicKey) != r.OwnerPublicKey {
		t.Fatal("submission did not preserve exact retained intent")
	}
	if _, err := decoded.Submission("https://127.0.0.1:8444/mcp", "grant"); err == nil {
		t.Fatal("retained request moved to a different trusted service")
	}
	decoded.Operation, decoded.Path = "list", "."
	if _, err := decoded.Encode(); err != nil {
		t.Fatal("bounded root listing rejected")
	}
}

func TestOperationRequestRejectsInvalidScopeAndNonlocalResources(t *testing.T) {
	base := retainedRequest(t)
	cases := map[string]func(*OperationRequest){
		"version":       func(r *OperationRequest) { r.Version = 2 },
		"missing-id":    func(r *OperationRequest) { r.OperationID = "" },
		"uppercase-id":  func(r *OperationRequest) { r.OperationID = strings.Repeat("A", 32) },
		"tenant":        func(r *OperationRequest) { r.Tenant = "other/tenant" },
		"owner":         func(r *OperationRequest) { r.Owner = "" },
		"device":        func(r *OperationRequest) { r.Device = "unenrolled" },
		"workspace":     func(r *OperationRequest) { r.Workspace = strings.Repeat("x", 65) },
		"pin":           func(r *OperationRequest) { r.OwnerPublicKey = "bad" },
		"uppercase-pin": func(r *OperationRequest) { r.OwnerPublicKey = strings.Repeat("A", 64) },
		"shell":         func(r *OperationRequest) { r.Operation = "shell" },
		"traversal":     func(r *OperationRequest) { r.Path = "../secret" },
		"absolute":      func(r *OperationRequest) { r.Path = "/secret" },
		"unclean":       func(r *OperationRequest) { r.Path = "nested/../secret" },
		"drive":         func(r *OperationRequest) { r.Path = "C:/secret" },
		"backslash":     func(r *OperationRequest) { r.Path = `nested\secret` },
		"root-read":     func(r *OperationRequest) { r.Path = "." },
		"long-path":     func(r *OperationRequest) { r.Path = strings.Repeat("x", 513) },
		"newline":       func(r *OperationRequest) { r.Path = "a\nb" },
		"bidi":          func(r *OperationRequest) { r.Path = "a\u202eb" },
		"zero-width":    func(r *OperationRequest) { r.Path = "a\u200bb" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			r := base
			mutate(&r)
			data, _ := json.Marshal(r)
			if _, err := ParseOperationRequest(data); err == nil {
				t.Fatal("invalid retained intent accepted")
			}
			if _, err := r.Encode(); err == nil {
				t.Fatal("invalid retained intent encoded")
			}
		})
	}
	for _, resource := range []string{"http://127.0.0.1:8443/mcp", "https://remote.invalid:8443/mcp", "https://192.0.2.1:8443/mcp",
		"https://localhost:8443/mcp", "https://127.0.0.1/mcp", "https://127.0.0.1:08443/mcp", "https://127.0.0.1:0/mcp",
		"https://127.0.0.1:8443/mcp?", "https://127.0.0.1:8443/%6dcp", "https://user@127.0.0.1:8443/mcp",
		"https://[::ffff:127.0.0.1]:8443/mcp", "https://127.0.0.1:8443/mcp#fragment"} {
		r := base
		r.ResourceID = resource
		data, _ := json.Marshal(r)
		if _, err := ParseOperationRequest(data); err == nil {
			t.Fatal("noncanonical or nonlocal resource accepted by packet parser")
		}
	}
}

func TestOperationRequestRejectsAmbiguousJSONAndNeverFillsMissingFields(t *testing.T) {
	base := retainedRequest(t)
	raw, _ := base.Encode()
	text := strings.TrimSpace(string(raw))
	for name, data := range map[string][]byte{
		"empty":              nil,
		"null":               []byte("null"),
		"duplicate":          []byte(strings.Replace(text, `"version":1`, `"version":1,"version":1`, 1)),
		"case-duplicate":     []byte(strings.Replace(text, `"version":1`, `"version":1,"VERSION":1`, 1)),
		"case-variant":       []byte(strings.Replace(text, `"version":1`, `"VERSION":1`, 1)),
		"unknown-credential": []byte(strings.Replace(text, `"version":1`, `"version":1,"access_token":"secret"`, 1)),
		"second-object":      []byte(text + text),
		"large":              bytes.Repeat([]byte(" "), MaxOperationRequestBytes+1),
		"invalid-utf8":       append(append([]byte(nil), raw...), 0xff),
		"missing-field":      []byte(strings.Replace(text, `"version":1,`, "", 1)),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseOperationRequest(data); err == nil {
				t.Fatal("ambiguous or incomplete packet accepted")
			}
		})
	}
}

func TestDeviceReceiptParsingDoesNotPromoteMalformedHistoricalEvidence(t *testing.T) {
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	r := DeviceReceipt{DeviceID: "dev_" + strings.Repeat("a", 32), Tenant: "tenant", Owner: "owner", Name: "Fixture",
		PublicKey: hex.EncodeToString(public), Fingerprint: fingerprint(public)}
	data, _ := json.Marshal(r)
	if got, err := ParseDeviceReceipt(data); err != nil || got != r {
		t.Fatal("existing valid receipt rejected")
	}
	for _, change := range []func(*DeviceReceipt){
		func(r *DeviceReceipt) { r.Fingerprint = "wrong" },
		func(r *DeviceReceipt) { r.Tenant = "invalid/tenant" },
		func(r *DeviceReceipt) { r.PublicKey = "bad" },
		func(r *DeviceReceipt) { r.DeviceID = "" },
	} {
		changed := r
		change(&changed)
		data, _ := json.Marshal(changed)
		if _, err := ParseDeviceReceipt(data); err == nil {
			t.Fatal("malformed receipt accepted")
		}
	}
}
