package runtimehost

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/surya-gorla/devicebridge/internal/resourceauth"
)

const EnrollmentAcknowledgement = "enroll-this-exact-device"

func body(w http.ResponseWriter, r *http.Request, output any) bool {
	media, parameters, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || err != nil || media != "application/json" || len(parameters) != 0 || r.Header.Get("Content-Encoding") != "" {
		http.Error(w, "JSON POST required", http.StatusBadRequest)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	data, err := io.ReadAll(r.Body)
	if err != nil || decodeStrict(data, output) != nil {
		http.Error(w, "request rejected", http.StatusBadRequest)
		return false
	}
	return true
}

func reply(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

// Management routes are separate from AI tools. Every action revalidates the
// owner through the same remote verifier/audience, requires devices:manage,
// and uses account-bound pairing. The acknowledgement is an explicit request,
// not evidence that a human attended an integration test.
func (r *Runtime) management(guard *resourceauth.HTTPGuard) (map[string]http.Handler, error) {
	actions := map[string]http.HandlerFunc{
		"/owner/account": func(w http.ResponseWriter, request *http.Request) {
			var input struct{}
			if !body(w, request, &input) {
				return
			}
			principal, _ := resourceauth.PrincipalFromContext(request.Context())
			if !principal.HasScope("devices:manage", time.Now()) {
				http.Error(w, "account denied", http.StatusForbidden)
				return
			}
			owner := principal.Owner()
			reply(w, map[string]string{"tenant": owner.Tenant, "owner": owner.User})
		},
		"/owner/enrollment/reconcile": func(w http.ResponseWriter, request *http.Request) {
			var input struct {
				PublicKey string `json:"public_key"`
			}
			if !body(w, request, &input) {
				return
			}
			principal, _ := resourceauth.PrincipalFromContext(request.Context())
			public, err := hex.DecodeString(input.PublicKey)
			if err != nil || len(public) != ed25519.PublicKeySize {
				http.Error(w, "enrollment unavailable", http.StatusForbidden)
				return
			}
			device, err := r.coordinator.EnrollmentForAccountKey(principal, ed25519.PublicKey(public))
			if err != nil {
				http.Error(w, "enrollment unavailable", http.StatusForbidden)
				return
			}
			reply(w, map[string]any{"device_id": device.ID, "tenant": device.Owner.Tenant, "owner": device.Owner.User,
				"name": device.Name, "fingerprint": device.Fingerprint, "public_key": hex.EncodeToString(device.PublicKey)})
		},
		"/owner/enrollment/begin": func(w http.ResponseWriter, request *http.Request) {
			var input struct {
				PublicKey string `json:"public_key"`
				Name      string `json:"name"`
			}
			if !body(w, request, &input) {
				return
			}
			principal, _ := resourceauth.PrincipalFromContext(request.Context())
			pub, err := hex.DecodeString(input.PublicKey)
			if err != nil || len(pub) != ed25519.PublicKeySize {
				http.Error(w, "enrollment denied", http.StatusForbidden)
				return
			}
			result, err := r.coordinator.BeginForAccount(principal, ed25519.PublicKey(pub), input.Name)
			if err != nil {
				http.Error(w, "enrollment denied", http.StatusForbidden)
				return
			}
			reply(w, result)
		},
		"/owner/enrollment/inspect": func(w http.ResponseWriter, request *http.Request) {
			var input struct {
				Code string `json:"code"`
			}
			if !body(w, request, &input) {
				return
			}
			principal, _ := resourceauth.PrincipalFromContext(request.Context())
			result, err := r.coordinator.Inspect(principal, input.Code)
			if err != nil {
				http.Error(w, "enrollment denied", http.StatusForbidden)
				return
			}
			reply(w, map[string]any{"name": result.Name, "fingerprint": result.Fingerprint, "expires_at": result.ExpiresAt})
		},
		"/owner/enrollment/approve": func(w http.ResponseWriter, request *http.Request) {
			var input struct {
				Code            string `json:"code"`
				Fingerprint     string `json:"fingerprint"`
				Acknowledgement string `json:"acknowledgement"`
			}
			if !body(w, request, &input) {
				return
			}
			principal, _ := resourceauth.PrincipalFromContext(request.Context())
			if input.Acknowledgement != EnrollmentAcknowledgement || r.coordinator.Approve(principal, input.Code, input.Fingerprint) != nil {
				http.Error(w, "enrollment denied", http.StatusForbidden)
				return
			}
			reply(w, map[string]bool{"approved": true})
		},
		"/owner/enrollment/finish": func(w http.ResponseWriter, request *http.Request) {
			var input struct {
				DeviceSecret string `json:"device_secret"`
				Signature    string `json:"signature"`
			}
			if !body(w, request, &input) {
				return
			}
			principal, _ := resourceauth.PrincipalFromContext(request.Context())
			signature, err := hex.DecodeString(input.Signature)
			if err != nil {
				http.Error(w, "enrollment denied", http.StatusForbidden)
				return
			}
			device, err := r.coordinator.FinishForAccount(principal, input.DeviceSecret, signature)
			if err != nil {
				http.Error(w, "enrollment denied", http.StatusForbidden)
				return
			}
			reply(w, map[string]any{"device_id": device.ID, "tenant": device.Owner.Tenant, "owner": device.Owner.User,
				"name": device.Name, "fingerprint": device.Fingerprint, "public_key": hex.EncodeToString(device.PublicKey)})
		},
		"/owner/devices/revoke": func(w http.ResponseWriter, request *http.Request) {
			var input struct {
				DeviceID        string `json:"device_id"`
				Acknowledgement string `json:"acknowledgement"`
			}
			if !body(w, request, &input) {
				return
			}
			principal, _ := resourceauth.PrincipalFromContext(request.Context())
			if input.Acknowledgement != "revoke-this-exact-device" || !principal.HasScope("devices:manage", time.Now()) ||
				r.coordinator.Revoke(principal, input.DeviceID) != nil {
				http.Error(w, "revocation denied", http.StatusForbidden)
				return
			}
			reply(w, map[string]bool{"revoked": true})
		},
	}
	result := make(map[string]http.Handler, len(actions))
	for route, handler := range actions {
		protected, err := guard.ProtectRoute("devices:manage", route, handler)
		if err != nil {
			return nil, err
		}
		result[route] = protected
	}
	return result, nil
}
