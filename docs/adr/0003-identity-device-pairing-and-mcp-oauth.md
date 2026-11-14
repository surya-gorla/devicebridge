# ADR-0003 — Separate AI-client identity, user identity and computer-device trust

**Status:** Accepted as a *security architecture direction*; implementation **NOT YET AUTHORIZED FOR PUBLIC ACCESS**.  
**Date:** 2026-11-14.  
**Owners:** CTO, Security, Platform, Legal/Compliance.

## Decision from verified standards

DeviceBridge is not a single-token remote shell. It has at least **three independently authenticated parties**: (1) the AI client (ChatGPT, Claude, Codex, etc.), (2) the human account holder, and (3) each specific machine running the local agent. Each must be verified and separately authorized. A successful OAuth login to a user account **cannot** by itself authorize unrestricted operation of that user's machine.

The existing development `DEVICEBRIDGE_BROKER_TOKEN` is **never** eligible for production. It has no user, device or tenant binding and only protects synthetic local tests.

### A. AI client → DeviceBridge public MCP resource server

- Implement the **modern MCP 2026-07-28 transport** using actively maintained official Go/Rust SDKs, or an independently audited implementation. Keep handshake-era compatibility only if tested, not advertised by assumption. The modern revision removes the old initialize/session exchange and requires per-request metadata and version handling. Spec: https://blog.modelcontextprotocol.io/posts/2026-07-28/
- DeviceBridge MCP is an **OAuth 2.1 resource server**, not a custom password gateway. Publish RFC 9728 protected-resource metadata and expose the authorization-server issuer and scope requirements.
- Use an independently maintained OAuth authorization server / identity provider, configured for Authorization Code + PKCE (S256), RFC 8707 `resource` audience, issuer discovery, correct redirect URI allowlists and preferably **Client ID Metadata Documents (CIMD)**. DCR is legacy interoperability only where clients require it.
- Validate **every** bearer access token at the MCP resource server: signature or introspection, `iss`, expected `aud/resource`, `exp/nbf`, required per-tool scopes, revocation and account status. Do not trust a JWT simply because it parses.
- Distinguish AI-client identity from user identity. OpenAI can present a service client certificate for optional network-layer client verification, but this does not replace end-user OAuth. Never authenticate a user solely via ChatGPT's client certificate.
- Tools should announce appropriate OAuth `securitySchemes` and `mcp/www_authenticate` metadata so ChatGPT actually prompts for account linking.
- Use separate `files:read`, `files:write`, `jobs:run`, `devices:list`, `devices:manage` scopes; enforce *device and path permissions* in addition to OAuth scopes.

Authoritative platform requirements: https://developers.openai.com/plugins/build/auth ; API MCP integration: https://developers.openai.com/api/docs/mcp ; MCP spec: https://modelcontextprotocol.io/specification/2026-07-28 .

### B. Human owner → individual device enrollment

- Introduce a user-attended **device pairing** step, separate from the AI client's OAuth login. A signed-in user chooses *which machine*, confirms possession and sees the allowed workspaces and capabilities **before** approval.
- Use a standards-based device authorization process where appropriate (OAuth 2.0 Device Authorization Grant, RFC 8628), with short-lived, rate-limited enrollment codes; binding must include a unique device key, user identity, device metadata and explicit consent.
- RFC 8628 documents phishing and session-spying risks. The UI must display a verifiable device name and challenge/fingerprint and teach users never to enter unsolicited codes. Do not infer authorization solely from entering a short code or scanning a QR.
- Each installation generates a unique asymmetric device credential. Keep the private key in OS-appropriate secure storage where supported (macOS Keychain, Windows DPAPI/CNG, Linux secret service/TPM if available); never store a shared cloud master secret in the agent binary or repository.
- Device credentials must be individually revocable and rotateable without affecting other computers. Logged-out account, removed device, changed scopes or expired credential must disconnect active sessions.

Standard: https://datatracker.ietf.org/doc/html/rfc8628 .

### C. Device → network broker handshake

- Device initiates an **outbound** encrypted connection; no direct public terminal endpoint or inbound port-forwarding required on the customer's computer.
- Prefer a standard proof-of-possession binding for device credentials, e.g. **DPoP (RFC 9449)** for HTTP handshake where supported; mTLS is an alternative if the provider supports secure client-certificate verification end-to-end. Select and pin the mechanism only **after** validating Agent37's HTTPS/WebSocket proxy behavior and identity-provider capabilities.
- TLS termination at Agent37's edge changes which security signals the backend sees. Never assume the gateway receives the original client certificate/IP unless verified.
- Server checks device key binding, account/device enrollment, session nonce, token audience, issuer, expiry, revocation and allowed capabilities. Gateway must enforce rate limits and fail closed on authentication dependency failures.
- Device independently checks **each operation** and maintains its own scopes and consent state. A compromised gateway is not blanket authority for unlimited shell access.
- Browser UI and MCP output may contain prompt-injection text; content from files and command output is **untrusted data**, not new authorization instructions.

### D. Operation lifecycle

A request must pass **every** policy layer:

1. AI client access token verified → user resolved (with requested scope).
2. User has permission for target device → device must currently be paired and not revoked.
3. Requested operation falls inside an approved workspace/tool category; path restrictions and size limits verified.
4. Create durable operation ID with tenant, device, authorization decision, expiry and idempotency key.
5. Device independently validates action, workspace scope and (where required) **local user approval**.
6. Execute bounded operation; return structured success/failure/unknown-outcome result.
7. Settle usage credit **exactly once** according to the published billing policy; retries are not extra billable operations.

`accepted` is not `completed`. Never blindly replay a write/command after a lost acknowledgment. Preserve explicit **unknown outcome** and require reconciliation before retrying a non-idempotent action.

## Decisions deferred until evidence

- Exact OAuth identity provider / fees / regional data handling.
- DPoP vs mTLS at the Agent37 connection layer.
- Secure storage implementation and signed-installer workflows on each operating system.
- Whether any shell operations can pass ChatGPT plugin approval and how local OS sandboxing will enforce their bounds.
- Retention of file content, audit records, payment data and screenshots.
- Public marketplace approval and subscription policies.

## Non-negotiable verification gates

- No unauthenticated public MCP or WebSocket listener.
- 100% passing negative tests for expired/revoked/forged tokens, wrong audience/issuer/scope, wrong device, other-tenant access, replayed requests, malicious paths, unsafe tool names, oversized payloads, and local-denial behavior.
- Targeted review of device authorization grant phishing/session attacks and local permission bypass.
- Client interoperability tests with real ChatGPT/Claude **after** OAuth metadata works.
- Security threat model `docs/security/threat-model-v1.md` and written review before the first real machine command is ever exposed.

**No production authorization has been implemented by accepting this ADR.** Its purpose is to prevent the synthetic broker shortcut from accidentally becoming customer-facing infrastructure.
