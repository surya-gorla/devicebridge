# ADR-0010 — Fail-closed OAuth protected-resource discovery

**Status:** Isolated Go helper tested; not connected to public API and not approved for deployment.
**Date:** 2026-11-16. Related: ADR-0003, issue #18, draft PR #33.

## Decision

Reuse Go's standard HTTP and JSON libraries for a narrow RFC 9728 protected-resource metadata helper. Do not build a custom OAuth authorization server, and do not mistake metadata for authentication.

The helper returns a static GET document describing one operator-configured HTTPS resource and one operator-configured authorization-server issuer, plus a strict allowlist of scopes. It generates a scoped `401 WWW-Authenticate` challenge when called by a future authorization layer after that layer has already rejected the request.

The helper does **not** verify a token, authenticate an account, authorize a device, serve an MCP tool, connect to a computer, or open a network listener. Its configuration rejects non-HTTPS URLs, resource IDs with paths, issuer URLs with queries/fragments, duplicate scopes and header-injection attempts. A future review may add path-specific resource identifiers after client interoperability is established.

## Example (synthetic values only)

GET `/.well-known/oauth-protected-resource`:

```json
{"resource":"https://mcp.example.test","authorization_servers":["https://identity.example.test/tenant/v1"],"scopes_supported":["devices:list","files:read"]}
```

For an independently rejected `files:read` request:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource", scope="files:read"
```

These URLs are examples, not deployed VantageWave endpoints.

## Evidence and required gates

Isolated, dependency-free Go helper on Linux AMD64 was formatted with Go 1.23 and passed `go test -race -count=3 ./oauthmeta` and `go vet ./oauthmeta`. This preflight does **not** establish compatibility with the repository's Go 1.25 requirement or a passing full-repository test suite. Windows Go/Rust tests remain blocked by Smart App Control, and WSL failed to initialize on the connected Windows host.

Before merge: reproduce on an authorized Go 1.25+ environment, run `go test -race ./...`, `go vet ./...`, inspect diff, and evaluate RFC 9728 compliance. The branch must remain DRAFT until these gates pass.

Before wiring into the real MCP endpoint: implement and test a real resource-server token validator, trusted IdP integration, Authorization Code + PKCE and resource/audience binding, OAuth client registration/discovery, scopes per tool, appropriate tool-level `securitySchemes` and MCP authentication errors, account state and revocation, cross-tenant negative tests, and human device consent.

Draft PR #33 is separate, unmerged and untested; this helper is not dependent on it. No paid infrastructure, public route or real customer file access is authorized.

## References

- [OpenAI plugin authentication](https://developers.openai.com/plugins/build/auth)
- [MCP authorization 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
- [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)
- [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)
