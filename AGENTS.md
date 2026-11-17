# Development instructions

- Temporary device-access restriction (2026-11-16): the owner has made the Mac unavailable. Do not access, query, connect to, run builds on, or otherwise use that Mac until the owner explicitly reauthorizes it. Continue via the connected Windows machine, GitHub, and other owner-approved non-Mac environments; do not weaken Windows security controls to run compilers.

- Never deploy paid infrastructure or start high-load traffic without explicit authorization and a cost cap.
- Treat DeviceBridge as security-sensitive remote computer control software.
- Default to denied permissions; no arbitrary shell execution in early milestones.
- Keep Go and Rust external behavior aligned through contracts and conformance tests.
- Never commit credentials, customer files, tokens or personal computer paths.
- Test locally before requesting review. Record the executed commands and outcomes.
- Changes to device authorization, quota accounting and protocol compatibility require negative tests.
- Use small PRs from feature branches to development; reserve main for reviewed releases.
- Never let a connected device fall back to in-memory-only authorization state; failed, missing, locked, mismatched or corrupt replay storage must deny access.
- A device must not silently reinitialize deleted used-grant or revoked-permission state; explicit enrollment is the only initialization path.
- Enrollment and device revocation must use an externally validated owner identity
  with exact issuer, audience, expiry and required scope; never accept tenant/user
  from a request body as authenticated identity.
- A display pairing code or AI-client login is never sufficient for device
  enrollment; require explicit owner consent plus possession of the device key.
- Do not expose the synthetic pairing-lab's fake account verifier on a network
  or claim RFC 8628 compliance for its custom local demo.
- A broker MUST authenticate each physical device with its individually
  enrolled private-key proof bound to the same connection; never fall back
  to the legacy single shared device test token for any product data path.
- Device revocation or loss of authorization storage must disconnect live
  sessions and deny every subsequent operation.
- Every MCP request involving an enrolled device must recheck the
  authenticated account/tenant, original identity-token expiry, device
  enrollment/revocation, AND a separate one-use owner-signed on-device
  operation permission; successful connection is not blanket access.
- Do not store a reusable owner signing private key in the network broker.
  File contents, signed operation grants and personal paths must not enter logs.
- Do not expose the pairedlink synthetic runner or fake account verifier
  publicly; normal OAuth resource-server middleware is still missing.

## Reuse-before-build and production acceptance

- Before creating another broker, device runner, authentication path, installer, or computer-control engine from scratch: inspect directly competing open-source products AND maintained libraries, their actual source/license, upstream commits, scope and tests. Record a concrete KEEP / ADAPT / BUILD / REJECT decision in the PR or an ADR, including why an existing implementation is insufficient. Public docs and README-only repos are **not** reusable implementation evidence.
- Prototype competitor-derived components only in separate isolated throwaway environments, never on customers' machines or the owner's forbidden Mac. Do not run an upstream installer, cloud login, or unrestricted shell against real personal files as a test. Reuse snippets only with checked licenses/notice obligations, isolated review and behavior-level tests.
- Separate reviews for correctness, security/authorization, negative testing, connection/restart reliability, supply chain/licensing and actual CPU/RAM/egress/credit costs. These are review responsibilities, not proof of independent human specialists. Do not report green status without exact executed commands and outcomes.
- Never reuse an upstream fail-open operation claim, broad default-allow access rule, or log that records tool arguments, file paths, signed grants or result contents. A disconnected/reconnecting device is not online unless its local operation executor is ready. Authorization database or replay history being unavailable must deny, not permit execution.
- Keep modern MCP account authentication and on-device operation approval as separate barriers. Do not maintain competing JWT verification middleware; consolidate to one reviewed source of truth before integration. The synthetic OAuth lab and fake device runners must remain loopback-only until real IdP policies, TLS, signing, consent and revocation are proven.
- **Production release is separate from component passing tests.** No public or customer rollout until real authenticated MCP-client-to-enrolled-Windows-device operation succeeds with explicit owner consent, stable OS-protected key custody, signed agent/install/update/rollback, negative cross-tenant and permission tests, crash/retry/idempotency controls, privacy-safe supportability, measured real traffic costs and an authorized pilot. Open a specific blocker rather than reporting guessed percentages, invented capacity or a passing demo as launch readiness.
