# ADR-0010 — Fail-closed OAuth protected-resource discovery

**Status:** Isolated Go helper tested; not connected to public API and not approved for deployment.
**Date:** 2026-11-16. Related: ADR-0003, issue #18, draft PR #33.

## Decision

Reuse Go's standard HTTP and JSON libraries for a narrow RFC 9728 protected-resource metadata helper. Do not build a custom OAuth authorization server, and do not mistake metadata for authentication.

The helper returns a static GET document describing one operator-configured HTTPS resource and one operator-configured authorization-server issuer. **`Scopes` is deliberately limited to basic-access scopes** advertised as `scopes_supported`, because MCP clients can request all of them by default at login. Separately configured `StepUpScopes` are omitted from discovery but may be named later in a scoped `401 WWW-Authenticate` challenge after an independent authorization layer has rejected the request. This is a least-privilege discovery contract, NOT a step-up authorization engine: the IdP and resource server must independently enforce consent and per-tool scopes.

The helper does **not** verify a token, authenticate an account, authorize a device, serve an MCP tool, connect to a computer, or open a network listener. Its configuration rejects non-HTTPS URLs, noncanonical or encoded resource paths, issuer URLs with queries/fragments, duplicate scopes and header-injection attempts. A path-based protected resource is explicitly supported: the configured resource URL must **exactly match the client-facing MCP endpoint** (for example `https://mcp.example.test/mcp`). RFC 9728 requires the metadata document's `resource` value to identify the actual protected resource, not merely the HTTPS origin.

## Example (synthetic values only)

GET `/.well-known/oauth-protected-resource/mcp`:

```json
{"resource":"https://mcp.example.test/mcp","authorization_servers":["https://identity.example.test/tenant/v1"],"scopes_supported":["devices:list"]}
```

For an independently rejected `files:read` request:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource/mcp", scope="files:read"
```

A later challenge may request `files:read` or `devices:manage` only if separately configured as a step-up scope and authorized by the real IdP, while neither is automatically requested just because the user starts account linking. Challenge-only scopes must never be interpreted as capabilities granted merely by appearing in a header.

These URLs are examples, not deployed VantageWave endpoints.

## Verified test evidence and acceptance boundaries (2026-11-17)

The isolated standard-library Go helper has negative tests for malformed
HTTPS resource IDs, encoded separators or ambiguous URL paths, spoofed
issuer URLs, duplicate/basic/step-up scopes, header-injection attempts,
incorrect methods and paths, unwanted scope escalation, and mutated
configuration slices. A path-based resource exposes RFC 9728 metadata at
its corresponding path-specific well-known endpoint; both root and path
variants are tested. It issues a `401 Bearer` challenge **only** for
explicitly configured scopes and never authorizes a user.

The exact code was included in the current five-PR combined temporary
worktree and actually tested inside official Linux **Go 1.25.14** running
in Docker on the owner-approved Windows PC:

- `go test -race -count=1 ./...`: **PASS**.
- `go vet ./...`: **PASS**.
- `go test -race -count=10 ./internal/pairedlink ./internal/pairing
  ./internal/opauth ./internal/resourceauth ./internal/oauthmeta
  ./internal/opcontract`: **PASS**.
- `gofmt -l`: **clean** for this helper.
- Earlier isolated Go 1.23.2 run reported **93.0% statement coverage**;
  do not confuse historical coverage with production validation.

Those checks were in a non-Mac, network-disabled Linux environment with
read-only source and resource limits. They establish correct isolated
test behavior and safe integration with the current Go tree. They **do not
prove OAuth interoperability with a real IdP or ChatGPT**, even though
the helper accepts synthetic metadata requests.

## Production integration remains prohibited

Before this helper is used for a live MCP resource server, the project
must independently implement and test actual access-token verification and
trusted issuer mapping, Authorization Code with PKCE, exact audience/resource
binding, browser client registration/discovery, per-tool required scopes,
correct SDK-level authentication errors/security metadata, account status
and revocation, cross-tenant negative tests, and user-attended per-device
consent. No real customer files, cloud endpoint, paid tier or deployment
is authorized by merging this isolated source.

This helper remains a **discovery/challenge primitive**. It is intentionally
not an authentication middleware or access-control decision.

## References

- [OpenAI plugin authentication](https://developers.openai.com/plugins/build/auth)
- [MCP authorization 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
- [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)
- [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)
