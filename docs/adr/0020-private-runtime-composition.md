# ADR-0020: Compose the private runtime around existing authority boundaries

Date: 18 November 2026. Status: implemented on a feature branch; composed and native acceptance are recorded separately. This decision does not authorize a public listener, broader device privileges, a production identity policy or distribution without signatures.

## Problem

The repository had individually exercised account-token validation, device enrollment, protected Windows identities, a TLS device relay, one-use owner grants and durable outcome records. The packaged commands did not connect them into an operator-configured service and device lifecycle. A provider fixture with an optional journal did not establish the complete supported flow.

The required invariant is an authenticated account operating its own enrolled, ready device, with a separate explicit owner permission for each bounded operation and a durable identifier retained by the caller. Neither login, enrollment nor socket connection grants blanket filesystem authority.

## Reuse decision

**KEEP** the shared `resourceauth.RemoteVerifier`/`HTTPGuard`, official Go MCP SDK, `pairing.Coordinator`, `pairedlink`, `opauth`, `operationlog` and Windows `keycustody` implementation. There is one account-verification path, one enrolled-device proof path and one grant-consumption path. No replacement broker, JWT verifier, key vault, installer or execution engine is introduced.

**ADAPT behavior and tests** from the source-reviewed competitor work: readiness must follow a usable executor; retries are bounded and distinguish transient transport loss from authentication/protocol failure; recovery preserves uncertain outcomes. The pinned Desktop Commander source was `bce370e9395f5bc74eda34913e5ae1dee48df8f8` under MIT, including `src/remote-device/device-authenticator.ts`. Its fixed-backend authentication and transport contract are not a drop-in DeviceBridge account/device authorization system. No competitor source code was copied into this runtime. The prior [executed reuse decision](../competitive/executed-oss-reuse-decision-2026-11-17.md) and [subsequent source review](../competitive/DECISION_REVIEW_2026-11-18.md) retain the inspected implementation, license and rejection reasons. Maintained dependencies remain pinned by `go.mod`/`go.sum`; this composition adds no dependency.

**BUILD** only the missing trusted configuration, account-bound management adapters, lifecycle composition and owner-local delivery seams. These preserve the existing primitive implementations and their negative tests.

## Decisions

### One explicit private service profile

`cmd/devicebridge` composes the account guard, management routes, MCP handler, durable operation journal and enrolled WSS relay on one certificate-verified TLS listener. Its sole profile is `private-loopback`, with a canonical numeric loopback address and fixed `/mcp` resource. There is no public-listener switch, default identity provider, generated production certificate, insecure TLS fallback or automatically created account.

Configuration is bounded, strict JSON. Duplicate keys, case variants, unknown fields and multiple documents are rejected. It selects the issuer, audience derived from the fixed resource, token mode, introspection endpoint, optional JWKS endpoint, trusted roots and named process environment variable for the provider secret. Configuration files and TLS material are read through private-file checks; a private parent directory alone is insufficient. Windows checks the opened native handle's owner, protected DACL, reparse status, link count and bounds. Read sharing permits other validated readers while excluding writers/deletion. The original key-vault envelope limits and exclusive handles remain unchanged.

`init` is a separate, exclusive provisioning operation. It creates a new private directory, initializes enrollment and outcome stores, closes them successfully, and writes the configuration-binding marker last. Ordinary `serve` only opens existing state. Partial, missing, corrupt, replaced or differently bound state is an error, never an instruction to reset it. Observed marker failure latches the running service closed; restoring the marker does not revive that process. The first terminal state error remains observable from `Wait`.

The composed runtime also hardcodes private custody for all three authority databases. [ADR-0021](0021-private-authority-database-custody.md) supplies the separate leaf-creation and live-transaction contract through existing bbolt and native keycustody APIs. An explicit protected parent without inheritable ACEs does not establish a child file's DACL. The strict profile supplies the descriptor at creation, retains the live DB/parent handles, and latches observed ownership, DACL or hard-link changes. Existing history is never recreated or permission-repaired by startup. Legacy lab defaults remain explicitly unqualified for this native leaf-privacy guarantee.

### Account-bound enrollment

Management routes use `HTTPGuard.ProtectRoute`, which applies the same token, issuer, audience, expiry, scope, host and origin policy as MCP. `devices:manage` is required. Tenant and owner come from the verified principal, never a body field.

The beginning of an enrollment pins the verified account and full device public key. Inspect, approve and finish must use that same account. Explicit approval of the displayed fingerprint and proof of the existing device private key are both necessary. Local identity creation is not enrollment. The approval acknowledgement field is a protocol requirement; an automated fixture supplying it is not evidence of a human's consent.

Finish consumes its secret and code. If the reply is lost, authenticated reconciliation accepts the exact previously enrolled public key and returns only that account's active enrollment. It does not initialize a key, create another enrollment, reactivate a revoked device or weaken proof/consent. A pending connection challenge can remain until its existing expiry after an interruption; recovery does not bypass anti-overwrite rules.

### Separate owner and device identities

The Windows device profile opens its existing DPAPI-protected device identity using a full trusted public pin and local binding. It also checks the private enrollment receipt against the exact account, device and full public key. It receives only the separate owner public key. The broker and device runner never load the reusable owner signing private key.

Device permission-state initialization is explicit and bound to the enrollment, protected identity, owner pin and marked disposable workspace. Ordinary `device-agent run` opens existing replay/revocation state; there is no in-memory fallback, rekey or reset path. The profile remains `private-disposable-device`, and no shell or general personal-filesystem capability is enabled by this decision. Broader consenting-user access remains a product decision requiring its own reviewed permission policy.

### Readiness, retry and shutdown

An authenticated WebSocket is not an online executor. The device prepares its root and durable authorization state, sends `executor_ready`, and receives an acknowledgement on that same authenticated socket. Dispatch requires this readiness. Authentication capacity and executor readiness are separately represented.

The runner allows at most three reconnects per invocation with cancellable bounded backoff/jitter. The budget does not reset on repeated flaps. Only classified transient TCP dial/read/write failures are eligible; fatal TLS alerts, proof/protocol errors, revocation and unavailable local authority state are terminal. No operation request or result is replayed during reconnection.

Shutdown closes tracked upgraded connections, including connections still waiting for proof or readiness; `net/http` shutdown alone does not own hijacked WebSockets. Request cancellation remains propagated into the MCP and device operation path. Periodic local marker checks are bounded detection, not an instantaneous revocation claim. Provider introspection runs for each authenticated HTTP request; it does not continuously reevaluate provider revocation during an already executing request.

### Mandatory durable operation identifiers

The composed service sets `RequireDurableOperations`. Every read/list call must supply a caller-retained operation ID; both SDK schema and direct handler validation enforce this. There is no untracked fallback or generated replacement identifier. A duplicate with the same request/grant digest returns outcome metadata without reexecution or stored file-content replay. A conflicting reuse is denied.

The one-use grant signs account/device/workspace, operation and relative path. It does **not** sign the operation ID, the configured root or every transport limit. The journal binds its request/grant digest to the ID, while trusted local configuration selects the root and bounds. These are separate guarantees and must remain distinct in documentation and client validation.

The journal persists bounded status metadata, not file contents. Interruption after dispatch can produce `unknown`; success must not be inferred from a missing reply. Reconciliation never silently re-signs a grant, chooses a different operation ID or reexecutes an uncertain operation. Capacity is explicit and bounded; reaching the configured record limit denies new tracked operations rather than deleting history.

## Acceptance and evidence

Focused configuration and command race tests, account-bound enrollment/route negatives, lifecycle tests and native protected-file controls establish different properties. The composed acceptance additionally needs actual TLS management and official SDK calls, a ready enrolled executor, one-use approval delivery, result and status, restart, revocation and loss of authority state. Native Windows acceptance must execute the same device entry point with protected handles; a cross-compile or Linux ephemeral-key control is insufficient.

The feature includes regressions for two source-review findings: hard-link/broad-leaf aliases beneath a private directory, and marker loss that previously could resume after restoration. Lifecycle review also reproduced a fatal TLS alert wrapped in `net.OpError` being incorrectly retried before narrowing the retry classifier. Exact commands, source pins and executed results belong in the launch evidence, not an unqualified green status in this ADR.

The current implementation does not establish real provider tenant/MFA policy, actual ChatGPT or Claude linking, public remote access, a consented customer task, signed installation/update, a durable fleet service, measured production economics or release authority. Those remain specific external or engineering gates in [the canonical queue](https://github.com/surya-gorla/devicebridge/issues/62). They do not prevent continued private engineering acceptance.
