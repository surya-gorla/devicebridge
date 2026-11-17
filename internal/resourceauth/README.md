# RFC 9068 pinned JWT resource-token verifier — development draft

**Status:** Isolated JWT verification helper; full Go 1.25.14 Linux race/vet tests executed on the owner-approved Windows-hosted Docker environment on 2026-11-17. No production auth server, real IdP, live client login, or public MCP route. The implementation remains under draft PR review.
This source is intentionally not connected to a public HTTP endpoint.

## Purpose

Reuse the existing Go JWT v5.3.1 library and the pairing.TokenVerifier
interface to verify an externally issued OAuth access token without
building a custom login or authorization server.

The verifier accepts only explicitly typed JWT **access** tokens, with:

- RS256 signature checked against a preconfigured public-key ID and
  locally pinned RSA public key (minimum 2048-bit modulus, exponent 65537)
- Exact HTTPS issuer and single configured resource audience
- Signed exp, nbf, iat, jti, sub and client_id claims
- Structurally valid issuer-signed `client_id`, including an opaque
  identifier or an HTTPS Client ID Metadata Document URL with a path.
  The verifier never fetches that URL and **cannot infer client
  registration, consent or trust from its shape**. The chosen authorization
  server MUST independently verify OAuth client registration, redirect URIs,
  token audience, requested scopes and the human owner's grant.
- One-hour maximum token lifetime, strict token size and input bounds
- No dynamic key downloads, untrusted header URLs, embedded JWK, or
  algorithm fallback; extra JOSE header fields are rejected
- At least one narrowly recognized `files:read`, `devices:list`, or `devices:manage` scope; file reading never implies device inventory or management privileges
- A provider-specific **principal_type=user** assertion. This claim is
  NOT standardized by RFC 9068: production IdP integration must explicitly
  configure, audit and guarantee its meaning.
- A provider-specific tenant_id claim. Its source and issuance must be
  constrained by the IdP; values are never accepted from tool parameters.
- A stable issuer+subject-derived opaque user ID, avoiding raw emails
  as the primary local device owner identifier.

A verified token is not blanket desktop access. Device enrollment and
each file operation still require independent authorization (ADR-0003,
ADR-0007, ADR-0008, ADR-0009).

Standards:
- RFC 9068, JWT profile for OAuth access tokens:
  https://www.rfc-editor.org/rfc/rfc9068.html
- OAuth protected resource metadata RFC 9728:
  https://www.rfc-editor.org/rfc/rfc9728.html

## Deliberately not included

- OAuth authorization-code + PKCE browser login/consent.
- A production IdP, identity-provider configuration or JWKS refresh.
- Handling opaque tokens (would require separate token introspection).
- Revocation from a remote provider, account lockout, or key rotation
  propagation across a production deployment.
- Production client_id registration and tenant policy. In particular, this
  implementation does **not** allowlist, discover or validate client
  registration metadata and does not know whether the IdP emitted the
  provider-specific human/tenant claims under an enforceable policy.
- HTTP resource-server middleware, WWW-Authenticate/RFC 9728 discovery,
  real MCP client account linking or direct access to a computer.

## Negative tests and exact execution evidence (2026-11-17)

The helper has issuer-signed synthetic RSA tests for forged signatures,
algorithm-confusion attempts, unknown `kid`, embedded JWK/JWKS URLs, ID-token
`typ`, wrong issuer/audience and cross-resource audiences, missing or expired
timestamps, structurally invalid client IDs (opaque and HTTPS CIMD variants),
nonhuman principals, malformed/duplicate scopes, wrong tenant identity,
oversized token input, mutable configuration keys and concurrent verification.

An additional positive regression verifies that a signed `files:read`-only
token passes the current `pairing.AuthorizeOwner` boundary without requiring
unrelated `devices:list` or `devices:manage` permissions.

From the owner's **Windows PC**, inside an official Linux **Go 1.25.14**
Docker image with read-only source, restricted resources and **no container
network**, this code was already included in the five-PR combined candidate:
`go test -race -count=1 ./...` **PASS**, `go vet ./...` **PASS**, and
`go test -race -count=10 ./internal/pairedlink ./internal/pairing
./internal/opauth ./internal/resourceauth ./internal/oauthmeta
./internal/opcontract` **PASS**. Full isolated JWT tests actually executed,
including synthetic RSA signing; this is no longer compile-only evidence.

**The latest additional scope-to-pairing test above must be separately
rerun against a current `development` integration before merging this PR.**
No Windows security feature was disabled, no Mac was used, and no private
production keys or customer files were loaded.

## Deployment boundary (not waived)

The helper is **not connected to a public HTTP endpoint**. Before any
genuine account is authorized, pick and configure a trusted IdP and prove
its issuance of the nonstandard `principal_type=user` and `tenant_id`
claims, client registration and consent, authorization-code+PKCE, exact
audience/resource binding, key rotation and revocation, account lockouts,
OAuth protected-resource challenge flows, per-tool policies, real ChatGPT/
Claude interoperability, and independent device enrollment and local consent.

**Do not connect this primitive directly to real customer computers or
treat a structurally valid signed client ID as client consent.**
