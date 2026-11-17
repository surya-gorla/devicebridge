# ADR-0013 — Local OAuth HTTP authorization seam (not public release)

**Status:** Development-only contract. No public listener, account enrollment or customer file access is authorized.

## Why

The signed RFC 9068 JWT verifier and RFC 9728 discovery helper existed as independent packages. A valid JWT is not enough: a resource server must bind its authorization-server issuer and exact resource audience to the discovery document, validate every HTTP request, enforce the *individual requested scope*, and deliver only a verified opaque owner to subsequent device-policy checks.

## Decision

- `internal/resourceauth.HTTPGuard` constructs the existing pinned-RSA verifier and existing RFC 9728 metadata endpoint from **one configuration**. Neither issuer nor resource URL can silently diverge between discovery and token validation. It issues no tokens and runs no server.
- `Protect` checks the canonical Host and path, rejects query/alternate route aliases and foreign or duplicate browser Origin headers, requires exactly one bounded Bearer header, and independently checks every signed access token with the existing issuer/audience/time/principal/tenant checks.
- The guard enforces `files:read`, `devices:list` or `devices:manage` separately, even when the JWT signature is valid. An opaque `pairing.VerifiedOwner` is available only from the authenticated request context, not tool arguments.
- Missing, malformed, forged, wrong-audience or expired tokens receive a scoped 401 RFC 9728 challenge. An otherwise valid token without the particular scope receives a scoped 403 `insufficient_scope` RFC 6750 challenge. No raw tokens or personal paths appear in errors.
- Metadata publishes only initial scopes; higher `StepUpScopes` may be challenged but are not advertised as blanket initial consent.
- No cookies, refresh-token shortcut, login sessions or unverified tenant IDs are accepted.

## Trust boundaries still missing

This is an isolated **HTTP handler primitive tested with in-memory synthetic RSA credentials**. It does NOT implement OAuth Authorization Code + PKCE, real IdP client registration/consent, CIMD trust validation, key rotation/revocation/introspection, user disabling, TLS termination, proxy Host integrity, request rate limits, trusted logging, real MCP transport, account linking or external deployment.

A real MCP tool handler MUST, after this HTTP check, additionally call `pairing.Coordinator.DeviceForWorkspaceRead` for the exact enrolled owner/device, recheck time and revocation at dispatch **and response delivery**, and require the separately owner-signed one-use grant on the actual device. Never use a signed human token or a discovery response as device permission. The test fixture cannot access a real computer.

## Validation and operational gate

Test this on the authorized Windows machine using official Linux/amd64 Go >=1.25 inside network-disabled, capability-dropped, resource-limited Docker with repository source and module cache read-only. Include wrong issuer/audience, expired token, service principal, forged JWT, malformed/multiple headers, wrong path/Host, missing and wrong scope, concurrent request isolation, and disclosure-free challenge responses. Run `go test -race ./...` and `go vet ./...` before merge; do not call earlier Mac evidence current.

Before even a private real-account pilot, independently verify real IdP signed claims and issuer resource indicators, PKCE/login/consent flow, key rollover and revocation, client allowlisting, actual TLS/proxy behavior, owner/device and one-use grant integration, Windows OS-protected keys and signed installer, and privacy-preserving aggregate audit metrics. No paid provider or public listener is implied by this ADR.
