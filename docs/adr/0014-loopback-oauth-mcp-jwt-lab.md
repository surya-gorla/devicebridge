# ADR-0014 — Modern MCP handshake through one reviewed OAuth resource guard

**Status:** Tested loopback-only synthetic integration. Not a public OAuth service or real device-access product.
**Date:** 2026-11-17. Related: ADR-0003, ADR-0009, ADR-0010 and ADR-0013, issue #18.

## Why this exists

The official Go MCP SDK, signed JWT access-token verifier and RFC 9728
protected-resource discovery helper previously passed separate tests, but
that did not prove they could interoperate. The first local MCP experiment
also duplicated bearer-token, Origin and signed-owner checks. That is
unnecessary code and creates two possible sources of authorization truth.

**Decision:** retain `resourceauth.HTTPGuard` as the **only** HTTP
token-validation, issuer/audience, Origin, Host/path and scope enforcement
layer. The local `internal/oauthmcp` wrapper only restricts peers to a
loopback socket, serves the guard's public discovery endpoint and routes
`/mcp` to the protected official MCP SDK handler. The tool receives
an already verified opaque owner through
`resourceauth.PrincipalFromContext`, then rechecks the scope and expiry.

## What the local test does

1. Create an ephemeral RSA signing key, synthetic owner identity, configured
   issuer and a temporary **TLS** listener on `127.0.0.1`.
2. Bind a resource ID using the *actual* ephemeral HTTPS loopback address
   and `/mcp`. The JWT audience, metadata, HTTP Host and origin checks
   all refer to that same resource. The test client trusts only the
   temporary test-server certificate.
3. Use the official Go MCP SDK client with a deliberately signed
   synthetic owner access token. Negotiate MCP version **2026-07-28**.
4. List exactly one tool, `devicebridge_status`, and invoke it. It returns
   only `ready` and `synthetic-only, no devices`.
5. Repeat with missing, tampered, expired, wrong-issuer, wrong-audience,
   service-principal, malformed, duplicate-Authorization and insufficient
   scope tokens. Invalid credentials receive a discoverable **401**; a
   valid token lacking `devices:list` receives **403 insufficient_scope**.
6. Verify foreign or repeated Origin headers, spoofed Host/nonloopback
   peers and unconfigured required scopes fail closed. Confirm that
   file reading, directory listing and shell tools were **never exposed**.

The handler itself provides **no listener, account, device, file or payment
operation**; only tests create the loopback HTTPS server. The
HTTPGuard has an independent package-level negative and concurrency suite.

## Actually executed evidence

On approved Windows-hosted Docker/Linux using Go 1.25.14, network-disabled
container, read-only source and dependency cache, bounded CPU/memory/processes,
and no Windows security bypass:

- An isolated worktree merged current `development` (including reviewed
  PR #51's HTTPGuard) with the updated MCP source. The original feature
  branch had conflicts in shared `oauthmeta` and `pairing` helpers.
  The merged guard's reviewed `WriteInsufficientScope` and `HasScope`
  implementations were retained; obsolete duplicated getters/functions
  in the draft were not reintroduced.
- `go test -race -count=1 -v ./internal/oauthmcp`: **PASS**, including
  genuine TLS official-client handshake, authorization failures and
  forbidden-computer-tool cases.
- `gofmt` was executed in the throwaway worktree and the two final
  Go source blob identities were matched byte-for-byte in the GitHub
  feature branch. A full post-reconciliation security suite is required
  before merging the reviewed PR to `development`.

## Security limits and production blockers

**None of this constitutes customer authorization.** It is still synthetic,
localhost-only and status-only. A proxy can forward an external socket over
loopback, so socket/Host checking is NOT sufficient public deployment
security. No signed real client credentials, browser OAuth Authorization
Code+PKCE, actual identity provider, key rotation/revocation or customer
account linking was tested.

There is no approved physical Windows-agent installation, protected
persistent signing key, signed user-visible consent, real file operations,
cloud TLS ingress, durable operation accounting or billing in this lab.
Those must be independently integrated and fault-tested under
`AGENTS.md` before a controlled owner-approved pilot.

**Before product integration:** keep one OAuth guard, check a real IdP's
actual issuer/claims/scopes and refresh/revocation behavior, and retain
separate device enrollment plus signed one-use device approvals.
