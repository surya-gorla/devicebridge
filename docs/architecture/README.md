# Architecture: implemented private runtime and open choices

Updated 18 November 2026 (Asia/Kolkata). Runtime/client implementation was inspected at `01c924793feb659de6e69c34f4e7c658ac175eae`; later test and aggregate receipts retain their own source pins below. [Founder intent](../product/FOUNDER_INTENT.md) distinguishes confirmed goals from historical implementation choices. Existing `AGENTS.md` remains the execution authority; this document changes no permissions or release approval. [Issue #62](https://github.com/surya-gorla/devicebridge/issues/62) and its linked work remain the engineering queue.

## What is connected today

The **private-loopback** profile now composes trusted configuration, one shared external access-token verifier, account-bound enrollment, the official Go MCP SDK, a ready enrolled-device WSS executor, separate one-use owner approval and a mandatory durable operation journal. The owner-local client delivers reviewed enrollment consent and existing signed grants through this service. This is implemented composition, with Linux integration evidence; it is still restricted to a canonical numeric loopback endpoint and bounded read/list operations in a marked disposable workspace. See the [runtime guide](../runtime/PRIVATE_RUNTIME.md), [service composition](../../internal/runtimehost/server.go), [device runtime](../../internal/runtimehost/device.go) and [owner client](../../internal/ownerclient/README.md).

The service validates the operator-selected issuer, audience, token profile and live introspection through `resourceauth.RemoteVerifier`; JWT mode also uses the configured JWKS. Management routes require a freshly verified `devices:manage` account. Enrollment binds that account to a full device public key, explicit consent and device-key proof. File access separately requires `files:read`, current enrollment/readiness, exact workspace/operation/path approval and the device's durable one-use/revocation check. The broker holds no owner signing private key. [Configuration](../../internal/runtimehost/config.go), [management routes](../../internal/runtimehost/management.go) and [shared verifier](../../internal/resourceauth/remote.go) define those boundaries.

```mermaid
flowchart TD
    O["Owner-local client and separate approval"] --> R["Private TLS service and shared guard"]
    P["Pinned external provider"] <--> R
    R --> J["Mandatory outcome journal"]
    R --> D["Ready enrolled WSS executor"]
    D --> G["Durable one-use permission check"]
    G --> W["Marked disposable workspace"]
```

The owner CLI first checks the verified account, then requires interactive confirmation of the exact enrollment code/fingerprint or exact revocation target. It opens an existing device-purpose key; it never silently initializes or replaces one. Lost enrollment completion is reconciled by the same full public key. The separate local `approve` command creates a deliberately scoped grant; `submit` reads that existing protected file and has no signing path. Tokens come from explicitly named environment variables, not CLI values. Client endpoints and roots are fixed by trusted configuration, redirects/proxies are rejected, and each explicit MCP action opens a fresh SDK session with retries disabled. [Owner-client source and tests](../../internal/ownerclient/README.md) record these guarantees and their limits.

The service sets `RequireDurableOperations: true`. Read/list calls without a retained operation ID are rejected before device dispatch. Matching duplicates and `status` return outcome metadata, never cached file contents; changed requests under an old ID are denied. A dispatched operation with an uncertain outcome stays `unknown` and is not resumed automatically. Results are withheld if the final journal commit fails. The journal accepts a configured **1–1,024 total retained operation records**, never evicts identities, and denies new work at capacity. It is neither a monthly credit allowance nor an exactly-once-effects guarantee. The library's optional legacy mode remains for compatibility; it is not the composed service's mode. See [MCP handler](../../internal/devicemcp/handler.go), [required-journal tests](../../internal/devicemcp/required_recovery_test.go) and [journal implementation](../../internal/operationlog/store.go).

Initialization and restart are separate actions. Service/device initialization creates new bound state explicitly; ordinary startup opens existing state only. Missing, corrupt, replaced or locked authority state denies work, and observed state loss latches the affected runtime closed. A reconnect is not online until the local executor is ready and cannot replay an old operation. Existing valid-backup rollback and privileged mutation races are not solved merely by pathname checks. [State initialization](../../internal/runtimehost/state.go), [lifecycle integration tests](../../internal/runtimehost/integration_test.go), [interruption tests](../../internal/runtimehost/interruption_integration_test.go) and [durable-store limitations](../adr/0016-durable-operations.md) keep these distinctions explicit.

## Commands, packaging and executed evidence

Three source entrypoints now have separate roles. Their presence in source does not establish that any earlier two-binary ZIP contains them or that a new package has passed native acceptance.

| Command | Implemented role | Boundary |
| --- | --- | --- |
| [`devicebridge`](../../cmd/devicebridge/main.go) | Creates a private configuration directory/imports new protected files, explicitly initializes service state and serves existing state over TLS. | Foreground, numeric loopback only; no account creation, token issuance, public listener or Windows service installation. |
| [`device-agent`](../../cmd/device-agent/main.go) | Prepares a new marked workspace, initializes device state from existing enrollment/key pins and runs the authenticated executor with bounded reconnect. | Windows protected device key and durable permission state; disposable read/list only. The earlier explicit local-root utility remains a separate command path. |
| [`devicectl`](../../cmd/devicectl/network.go) | Retains local key/approval commands and adds account inspection, explicit enrollment/reconciliation/revocation, existing-grant submission and metadata status. | No provider login/refresh or automatic owner approval. CLI receipts/results use exclusively created protected files; no content/grant/token diagnostics. |

| Evidence | What it establishes | What it does not establish |
| --- | --- | --- |
| [Maintained-provider experiment](../../experiments/identity/oidc-provider/README.md): 23 checks, Go 1.27.4, TLS/WSS | Authorization code, S256 PKCE, resource selection, development-login consent, live opaque introspection and independently approved fixture operations. | Real credentials/MFA/tenant issuance policy or ChatGPT/Claude linking. This older helper does not configure the journal, so its result is not the combined runtime/durability run. |
| [Composed runtime](../../internal/runtimehost/integration_test.go) and [interruption suites](../../internal/runtimehost/interruption_integration_test.go), executed on Linux | Actual TLS test-provider introspection, management enrollment, official MCP SDK, WSS fixture execution and durable restart/revocation/unknown outcomes in one path. | A production identity provider, real human login or native Windows protected custody for this changed source. Portable signers and fixture credentials are explicit test dependencies. |
| [Owner-client verification](../../internal/ownerclient/README.md#executed-verification--2026-11-18), executed on Linux | Fixed TLS endpoints, real account-bound pairing/proof, explicit CLI consent boundaries, existing-grant delivery and no implicit retry. | Its package-local MCP outcomes are controlled values. They must not be relabeled as actual device execution or Windows native file-I/O acceptance. |
| [Owner client through the runtime](../../internal/runtimehost/ownerclient_integration_test.go), test source `8e0e20a`, focused Linux race/vet passed | Real client enrollment/reconciliation, existing-grant read, duplicate/status metadata, replay rejection, explicit same-ID recovery after provider outage and revocation against the actual TLS/WSS/journal fixture. | Programmatic test consent does not establish a human approval session. Ephemeral Linux keys and fixture token policy do not establish native protected custody or production identity assurance. |
| [Historical native path-contract fix](../../experiments/launch/2026-11-18/native-path-contract.json) and [cross-host build evidence](../../experiments/launch/2026-11-18/native-cross-host-reproducibility.json) | Go 1.27.4 ran on Windows; the earlier path-error contract was fixed, full suites passed at the recorded source pins, and the older utility bundle became identical across four Linux/Windows builds at `5bee989f`. | Changed runtime/ownerclient native acceptance or signed distribution. These historical passes supersede the earlier general compiler-block assumption only for the recorded runs. |

The new runtime/client Windows tests have been cross-compiled. Their source transfer to Windows was rejected by automatic approval review, so new native execution has not been established and no alternate transfer or security bypass is authorized. The earlier certificate inventory found zero currently valid code-signing certificates with private keys in the inspected current-user store; it did not inspect every possible signing service. [Historical release validation](../release/VALIDATION_2026-11-18.md) and the [private release workflow](../release/PRIVATE_WINDOWS_CANDIDATES.md) retain their own exact source/build pins. Current commands, source pins and results belong in the [private-runtime validation](../release/PRIVATE_RUNTIME_VALIDATION_2026-11-18.md) and its [machine-readable receipt](../../experiments/launch/2026-11-18/private-runtime-verification.json); do not substitute an old checksum or component pass for current acceptance.

The relevant decisions are [live provider verification (ADR-0015)](../adr/0015-live-provider-verification.md), [durable outcomes (ADR-0016)](../adr/0016-durable-operations.md), [authenticated MCP (ADR-0017)](../adr/0017-authenticated-device-mcp.md), [Windows key custody (ADR-0018)](../adr/0018-windows-key-custody.md), [TLS transport (ADR-0019)](../adr/0019-loopback-enrolled-device-tls.md) and [private composition (ADR-0020)](../adr/0020-private-runtime-composition.md).

## Earlier baseline and independent reference assets

At development `432d1abd98d3b0781602dcb5d4535048f5dca97c`, the enrolled fixture read used a fake account-verifier seam while the signed-JWT HTTP guard exposed a separate status MCP lab. That is historical, not the current runtime. The [baseline/focused-fix report](../../benchmarks/reports/verification-2026-11-18.md) and [Go 1.25.14 provider result with a plaintext device leg](../../experiments/identity/oidc-provider/result-go1.25.14-ws.json) retain their exact limits; newer provider/TLS evidence uses Go 1.27.4.

The Python/SQLite credit ledger and operation fingerprints are independently tested reference assets. They are not connected to payment collection, production quotas or the Go journal. The illustrative 4,000-credit monthly allowance cannot be promised by a journal that retains at most 1,024 identities without eviction. See [finance evidence and assumptions](../../finance/README.md). Legacy Go/Rust gateways remain synthetic parity/benchmark targets; no current Rust parity claim covers the new provider, custody, runtime or owner-client path.

## Language and reuse decision

| Candidate | Evidence in hand | Cost or missing evidence | Current decision |
| --- | --- | --- | --- |
| Continue existing Go components | Composed private TLS/MCP/WSS runtime, owner-local consent/delivery, mandatory journal and protected-key APIs exist; Linux behavior is exercised. | Changed-source Windows acceptance, production provider/client policy, signed lifecycle and representative workload costs remain. | **KEEP provisionally** for focused acceptance and measurement; no permanent Go-first mandate. |
| Rust-first | Legacy synthetic gateway/broker and historical parity tests exist. | Equivalent modern identity/device/owner-client behavior and migration effort are unmeasured. | **DEFER replacement**; no equal-workload evidence justifies rewriting. |
| Hybrid | Could retain tested components and replace a measured bottleneck. | Adds interfaces, release combinations and duplicated security/contract work. | **DEFER** until a measured bottleneck outweighs integration/maintenance cost. |
| Adapt competing implementation | Pinned Desktop Commander, DeskMCP and WinReach source, targeted prior tests and parser probes. | Hosted source gaps, coupling, semantics, licensing and permission mismatch require case-specific review. | **ADAPT selected behavior/tests**, not wholesale import. See [reuse decisions](../competitive/DECISION_REVIEW_2026-11-18.md). |

No representative fleet-capacity or production-cost measurement selects a language today. Local sequential fixtures, short handshakes and old synthetic RPS results do not establish SLO-rated capacity, provider bills or operating margin.

## Permission modes: compare before choosing product policy

These are product alternatives, not permissions enabled by this document.

| Mode | User value | Principal cost/risk | Evidence needed before adoption |
| --- | --- | --- | --- |
| Broad authority as the consenting OS user | Existing programs, credentials and workflows remain usable with little per-action friction. | Mistaken or prompt-injected actions can affect everything that user can reach. | Informed consent, session identity, stop/revoke behavior, dangerous-action tests and recovery boundaries. |
| Project-scoped files/operations | Limits accidental effects and makes a repeatable task easier to define. | App policy alone is not OS containment; arbitrary shells may escape a path policy. | Descriptor-safe paths, command/child-process boundaries and tests of actual permitted behavior. |
| Dedicated OS account, container or VM | Reduces exposure of unrelated host resources. | Can lose existing apps/credentials and adds operating cost. | Native Windows compatibility and actual boundary tests; no protection bypass. |
| Per-operation owner approval | Owner can review exact scope; current grants bind that scope cryptographically. | Interruption, expiry and signing UX can hinder automation. | Workflow usability plus replay, expiry and revocation behavior. Current rules require this. |
| Trusted bounded session | Multiple operations under explicit time/scope limits. | A mistaken scope affects many operations; revocation/lifetime races matter. | Reviewed policy change, exact scope checks and prompt-injection/revocation tests. |
| Configurable modes | Different needs can use a justified trust model. | More combinations to support/test and unsafe downgrade risk. | Clear semantics, permission-preserving changes, a test matrix and a concrete reason for complexity. |

A convenient approval setting is not an OS security boundary. Broad access is neither prohibited forever nor authorized now. Read/list is the current engineering milestone, not a permanent product limit; GUI remains after the initial release. Commercial hypotheses and any future buyer validation belong in the [deferred review](../commercial/DEFERRED_COMMERCIAL_REVIEW.md), not as prerequisites for independent engineering.

## Dated Agent37 hosting comparison

The comparison inspected [official pricing](https://www.agent37.com/pricing) on **18 November 2026** and recorded standard shared compute at $0.80/vCPU, $0.70/GB RAM and $0.09/GB retained disk per 730-hour month. For 2 vCPU, 4 GB RAM and 4 GB disk always retained/running, that arithmetic was **$4.76**, before additional services/taxes and unverified obligations. This is a dated published-price scenario, not a measured bill, current quote or completed-operation cost. Standard and VM offerings have different runtime/cost characteristics.

The [terms inspected then](https://www.agent37.com/terms) described prepaid metering and automatic top-ups after the first top-up. No account, payment, deployment or load test was performed. WebSocket density, applicable egress terms, sustained performance, support and suitability as a device relay remain unverified. Agent37 is a candidate, not a chosen architecture or a ready-made account/device broker. Any paid infrastructure/high-load qualification still needs its required authority and cost cap.

## Remaining engineering dependencies

Keep the composed private path and its negative tests as the acceptance target. Qualify changed-source native key/file/lifecycle behavior through an authorized route; establish actual provider issuance, credential/MFA/tenant policies and the intended AI-client linking; verify signed installation/update/rollback and privacy-safe diagnostics; and measure representative traffic, retained-state behavior and recovery effort before making production claims. Public topology, retention/migration and broader operations require explicit design and acceptance beyond this literal-loopback fixture.

Those are engineering and external acceptance dependencies, not a claim that missing customers, prices, seller details or revenue stop the work. Continue independently executable fixes, local measurements and release preparation through issue #62. No additional broker, GUI engine or language migration is justified merely by an available code example.
