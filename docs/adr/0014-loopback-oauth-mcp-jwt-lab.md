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

On the approved Windows-hosted Docker/Linux Go 1.25.14 environment,
without container network access and with read-only source and module cache,
bounded CPU/memory/processes and no Windows security bypass:

- A disposable Git worktree merged the current development branch,
  including the reviewed OAuth HTTPGuard in PR #51, with the latest
  official MCP status-only integration. Earlier merge conflicts in the
  shared oauthmeta and pairing helpers were resolved by retaining the
  already-reviewed single guard and HasScope implementation; no second
  bearer-token parser was introduced.
- go test -race -count=5 ./internal/oauthmcp ./internal/resourceauth
  ./internal/oauthmeta ./internal/pairing: PASS.
- go test -race -count=1 ./...: PASS for every Go package.
- go vet ./...: PASS.
- gofmt -l internal/oauthmcp/*.go: clean.

The official MCP SDK client's synthetic signed-token TLS handshake,
RFC 9728 discovery, 401 and 403 scope challenges, wrong Host/Origin and
duplicate headers, and refusal to run unavailable file/shell tools
were executed as tests. These are real tests of this LOCAL fixture,
not a real ChatGPT account or a remotely accessed user computer.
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
