# RFC 9068 pinned JWT resource-token verifier — development draft

**Status:** UNMERGED / UNTESTED implementation proposal as of 2026-11-16.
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
- At least one narrowly recognized device-management/listing scope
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

## Negative test design (source written, NOT EXECUTED)

Unit tests contain cases for forged RSA signatures, wrong algorithm,
unknown key ID, injected JWK/JWKS URL, ID token typ, wrong issuer,
wrong/cross-resource audience, missing/expired/future time claims,
missing/malformed client_id (including unsafe URL/URI cases),
service principal, malformed/duplicated scopes,
tenant confusion, oversized tokens, and concurrent valid verification.
The full verifier tests use ephemeral local RSA keys with a synthetic issuer.
The separately isolated, pure standard-library client-ID validation helper was
formatted and passed Go 1.23.2 `go test -race -count=3 ./...` and `go vet ./...`,
with 100% isolated statement coverage. This **does not** count as executing
the JWT verifier, its RSA-signature tests or the repository's Go 1.25+ suite.

## Windows testing blocker

On 2026-11-16, Windows Code Integrity event IDs 3033/3077 and
Application Control error 4551 blocked the official Go compiler tool
and gofmt.exe. Rust binaries were similarly blocked. No security
restriction was disabled or bypassed. This code has **not compiled,
formatted, passed tests, or been reviewed on a working toolchain**.

Keep the associated pull request DRAFT. Only merge after a human
administrator provides an approved Go toolchain or another authorized
build environment and the full Go race tests/vet, targeted negative
tests and code review pass. Do not ship this test token verifier or
treat the synthetic principal assertion as real customer login.
