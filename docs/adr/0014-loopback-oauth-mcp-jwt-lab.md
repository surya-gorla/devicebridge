# ADR-0014 — Loopback-only JWT-authenticated modern MCP handshake lab

**Status:** Synthetic proof, draft. **Not product authentication or customer file access.**  
**Date:** 2026-11-17. Related: ADR-0003, ADR-0009, ADR-0010, issue #18.

## What this actually proves

The repository now has three independently tested building blocks:

1. A pinned RS256 OAuth access-token verifier with fail-closed issuer, audience,
   expiry, `client_id`, `principal_type=user` and explicit scope checks.
2. RFC 9728 protected-resource discovery and a configured 401 Bearer challenge.
3. An official MCP Go SDK server supporting modern **2026-07-28** MCP tools.

`internal/oauthmcp.NewLocalHandler` combines these pieces in an **in-process,
loopback-peer-only, synthetic status-only** handler, without any public command
or customer-facing URL. Its sole tool is `devicebridge_status` returning
`synthetic-only, no devices`. A synthetic RSA signer generates short-lived
test JWTs. The handler enforces exact configured issuer/resource binding,
an explicit `devices:list` scope and owner expiry at HTTP entry and status
tool handling. No user-defined account IDs, filesystem access, raw shell,
deployment or persistent authorization state is introduced.

The local test constructs `httptest.NewServer`, connects through the official
MCP Go client, negotiates **2026-07-28**, lists the **one status-only tool**,
and calls it with the test JWT. This establishes the SDK integration seam,
**not live ChatGPT/Claude login**.

The HTTP handler rejects non-loopback peers, spoofed or malformed Host/Origin,
ambiguous repeated Origin headers, duplicate Authorization headers, missing
Bearer credentials, expired/wrong-issuer/wrong-audience/nonhuman and insufficient
scope tokens. Incorrect issuer/resource metadata, missing challenge scope,
and mismatched MCP endpoint path fail at construction.

A successfully authenticated status token still cannot use `read_text_file`,
`list_directory` or `run_shell` because they are never registered.

## Executed evidence

On the owner's approved Windows PC, with the **official Go 1.25.14 Linux/amd64
Docker image**, no container network, source and module cache read-only, restricted
CPU/memory/process limits and no extra capabilities:

- `go test -race -count=5 ./internal/oauthmcp ./internal/oauthmeta
  ./internal/pairing ./internal/resourceauth` — **PASS** on branch tip
  `fa2bd99e8398e6dfbaca6ef13c4393c5417f0a71` (gofmt-only changes).
- `go test -race -count=1 ./...` — **PASS**.
- `go vet ./...` — **PASS**.
- `gofmt -l internal/oauthmcp/*.go internal/pairing/auth.go
  internal/oauthmeta/metadata.go` — **clean**.
- The two modified OAuth MCP Go source files were formatted in a disposable
  worktree and verified against their exact GitHub blob identities.
- No Mac access, paid infrastructure, live IdP, shell or personal files.

## Why this must not be deployed

This is a **status-only technical fixture**, not an OAuth authorization
server, production IdP client, real desktop controller or commercial plugin.
It does **not** handle browser Authorization Code + PKCE, client registration,
real consent, provider-specific claim policy audits, JWK rotations/revocation,
account deletion, ingress/proxy trust, throttling, signed agent installers,
device-key custody, real computer permissions, billing or durable jobs.

**Architecture review:** another in-progress branch implements a reusable
`resourceauth.HTTPGuard` with per-tool/scope enforcement. The new local
fixture intentionally demonstrates a functioning modern MCP SDK handshake,
but its provisional HTTP header/token checks overlap with that guard.
Before merging beyond an isolated test fixture, choose **one reusable
HTTP authentication source of truth** and adapt this integration test to it,
rather than maintaining competing production-auth implementations.

The synthetic principal and challenge here must never be treated as sufficient
to enroll a computer, approve a directory, execute an operation, or charge a user.
Every actual device operation still needs owner/device enrollment checks and
an independently signed one-use approval verified by the on-device agent.

## Next acceptance gate

1. Review/merge the reusable HTTP guard with negative/race tests before
   promoting this SDK handshake, or explicitly reject it with an evidence-based
   replacement.
2. Reconcile the local test to that guard; preserve modern MCP, denial tests,
   no-public-listener behavior and successful signed-token status handshake.
3. Implement and test a real trusted IdP adapter and owner-attended device
   approval only in an isolated, opt-in pilot with no production files.
