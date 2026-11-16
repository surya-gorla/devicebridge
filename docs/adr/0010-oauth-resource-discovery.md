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

## Evidence and required gates

After correcting the endpoint path binding, the exact committed source blobs of the isolated, dependency-free Go helper on Linux AMD64 were formatted with Go 1.23 and passed `go test -race -count=3 ./oauthmeta` and `go vet ./oauthmeta`. After splitting basic and step-up scopes, the **exact current GitHub source blobs** (`metadata.go=972a3f4e45074f543350b1ddbac200dc992fd1a3` and `metadata_test.go=3005956f817267f9112215eebfcef5e5286ee67e`) were reproduced byte-for-byte in isolated Go 1.23.2 Linux, then passed `go test -race -count=3 ./oauthmeta`, `go vet ./oauthmeta` and `gofmt -l` (clean). Coverage is now **93.0%** of statements on this isolated package. This preflight does **not** establish compatibility with the repository's Go 1.25 requirement or a passing full-repository test suite. Windows Go/Rust tests remain blocked by Smart App Control, and WSL failed to initialize on the connected Windows host.

Important: both `/.well-known/oauth-protected-resource/mcp` and the root `/.well-known/oauth-protected-resource` forms can be valid when they describe the **corresponding resource identifier**. This helper exposes the path-specific form for a path-scoped MCP endpoint and retains a root form only for a root-scoped resource. It does not yet allow arbitrary URL path syntax, query components or per-tenant dynamic resources.

Before merge: reproduce on an authorized Go 1.25+ environment, run `go test -race ./...`, `go vet ./...`, inspect diff, and evaluate RFC 9728 compliance. The branch must remain DRAFT until these gates pass.

Before wiring into the real MCP endpoint: implement and test a real resource-server token validator, trusted IdP integration, Authorization Code + PKCE and resource/audience binding, OAuth client registration/discovery, scopes per tool, appropriate tool-level `securitySchemes` and MCP authentication errors, account state and revocation, cross-tenant negative tests, and human device consent.

Draft PR #33 is separate, unmerged and untested; this helper is not dependent on it. No paid infrastructure, public route or real customer file access is authorized.

## References

- [OpenAI plugin authentication](https://developers.openai.com/plugins/build/auth)
- [MCP authorization 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
- [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)
- [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)
