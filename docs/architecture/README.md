# Architecture: current assets and open choices

Updated 18 November 2026 (Asia/Kolkata). [Founder intent](../product/FOUNDER_INTENT.md) distinguishes confirmed goals from historical implementation choices. Existing `AGENTS.md` remains the execution authority. This record changes no permissions or release approval.

## What is connected today

The integrated candidate connects a maintained authorization provider to the shared HTTP access-token guard, official Go MCP SDK, enrolled-device WSS relay and independently approved file operations in a **marked disposable fixture**. The provider experiment performs authorization code, S256 PKCE, resource selection, development-login consent and live opaque-token introspection. HTTPS protects the identity/MCP leg; certificate-verified WSS protects the device leg. A fresh device-key proof on that connection and a separate one-use owner-signed grant remain required. The [provider experiment](../../experiments/identity/oidc-provider/README.md) records the executed 23-check result and its limits.

Optional durable operation records are also implemented and exercised by the MCP/relay suites. Tracked requests retain bounded outcome metadata, reject conflicting identifier reuse and do not reexecute duplicates; an uncertain result stays `unknown`. They store no replayable file content and are not a long-running job scheduler or an exactly-once-effects guarantee. The maintained-provider helper does **not** configure the optional journal, so its 23-check run is not evidence that the provider and durability cases ran in one experiment. The diagram shows the integrated components and the optional recovery branch.

```mermaid
flowchart TD
    A["Maintained provider"] --> B["Shared HTTP token guard"]
    C["Official MCP test client"] --> B
    B --> D["Request-scoped MCP tools"]
    D --> E["Enrolled WSS relay"]
    D -.->|Tracked operations| J["Durable outcome metadata"]
    E --> F["Disposable device executor"]
    O["Separate one-use owner grant"] --> F
    F --> W["Marked fixture files"]
```

The provider's built-in development login is not proof of real credentials, MFA or production tenant policy. The test passes the provider-issued token into the official MCP client's bearer transport; real ChatGPT/Claude account linking is unproven. All device execution remains loopback/fixture scoped. The Windows protected-handle enrollment/WSS/permission test has cross-compiled but has not run natively. Public service operation, an installed remote-agent lifecycle and customer acceptance remain open.

The relevant decisions are [live provider verification (ADR-0015)](../adr/0015-live-provider-verification.md), [durable outcomes (ADR-0016)](../adr/0016-durable-operations.md), [authenticated MCP (ADR-0017)](../adr/0017-authenticated-device-mcp.md), [Windows key custody (ADR-0018)](../adr/0018-windows-key-custody.md) and [enrolled-device TLS and legacy transport closure (ADR-0019)](../adr/0019-loopback-enrolled-device-tls.md). The [final integration validation record](../release/VALIDATION_2026-11-18.md) is the designated record for the combined source, exact commands and outcomes; individual component results must not be relabeled as that final gate.

## Packaged commands and the missing remote runtime

The [private Windows candidate](../release/PRIVATE_WINDOWS_CANDIDATES.md) packages two local utilities. It does not package a composed authenticated remote service.

| Executable | Actual behavior | Boundary |
| --- | --- | --- |
| `device-agent.exe` | Opens an operator-supplied local root and performs one bounded read or non-recursive listing. | No network connection, account login, device enrollment, background executor or remote-grant consumption. It is a local preview. |
| `devicectl.exe` | Initializes/opens purpose-bound protected keys, reports public identity, runs local diagnostics or writes a deliberately approved fixture grant. | No account/enrollment verification, service contact, WSS runner, grant delivery into MCP or file-operation execution. Its output identifies checks that were not performed. |

A supported runtime must still compose provider/account configuration, trusted key pins and physical-device enrollment, owner approval delivery, device execution, lifecycle/recovery and the intended AI client. A compiled local utility, a working internal handler and an unsigned private bundle do not substitute for that integration. Native Windows policy-approved execution, real signed installation/update/rollback and the [launch acceptance gates](../commercial/LAUNCH_ACCEPTANCE_2026-11-18.md) remain required.

## Earlier baseline and retained evidence

At development `432d1abd98d3b0781602dcb5d4535048f5dca97c`, the enrolled fixture read used a fake account-verifier seam, while the signed-JWT HTTP guard exposed only a separate status MCP lab. That was the earlier baseline, not the current integration described above. The [18 November baseline/focused-fix report](../../benchmarks/reports/verification-2026-11-18.md) retains its exact test counts and limitations. The earlier [Go 1.25.14 provider result with a plaintext device leg](../../experiments/identity/oidc-provider/result-go1.25.14-ws.json) is also preserved; the newer provider/TLS evidence records Go 1.27.4.

The Python/SQLite credit ledger and operation fingerprints remain independently tested reference assets. They are not connected to payment collection, production quotas or the Go durable outcome journal. Legacy Go/Rust gateways and brokers remain synthetic parity/benchmark targets; no current Rust parity claim is made for the new provider, key-custody or WSS fixture integration.

## Language and reuse decision

The earlier baseline comparison listed real-provider integration and durable outcomes as missing components. Those now have bounded fixture implementations and evidence. The production and native acceptance gaps below remain; no representative workload establishes a permanent language choice.

| Candidate | Evidence in hand | Cost or missing evidence | Current decision |
| --- | --- | --- | --- |
| Continue existing Go components | Maintained-provider protocol, shared auth/MCP path, enrolled WSS fixture, one-use permissions, durable metadata and protected-key APIs exist | Production identity policy, native Windows behavior, signed delivery, supported runtime and actual AI-client linking remain | **KEEP provisionally** for focused integration and acceptance work; no permanent Go-first mandate. |
| Rust-first | Legacy synthetic gateway/broker and historical parity tests exist | Equivalent modern identity/device/file/workflow behavior and migration effort are unmeasured | **DEFER replacement**; no equal-workload evidence justifies rewriting. |
| Hybrid | Could retain tested components and replace a measured bottleneck | Adds interfaces, release combinations and duplicated security/contract work | **DEFER** until a measured bottleneck outweighs integration/maintenance cost. |
| Adapt competing implementation | Pinned Desktop Commander, DeskMCP and WinReach source; targeted prior tests and new parser probe | Hosted source gaps, backend coupling, semantics, licensing and permission-model mismatch must be resolved | **ADAPT selected behavior/tests**, not wholesale import. See [reuse decisions](../competitive/DECISION_REVIEW_2026-11-18.md). |

No representative remote end-to-end capacity or production cost measurement selects a language today. Short local handshakes and historical synthetic RPS results cannot answer that question. The new fixture tests establish specific behavior, not comparative fleet capacity or operating margin.

## Permission modes: compare before choosing product policy

These are product alternatives, not permissions enabled by this document.

| Mode | User value | Principal cost/risk | Evidence needed before adoption |
| --- | --- | --- | --- |
| Broad authority as the consenting OS user | Existing programs, credentials and workflows remain usable with little per-action friction | Prompt-injected or mistaken actions can affect everything that user can reach | Explicit informed consent, session identity, stop/revoke behavior, representative dangerous-action tests and recovery boundaries. |
| Project-scoped files/operations | Limits accidental effects and makes a repeatable task easier to define | App policy alone is not OS containment; arbitrary shells may escape a path policy | Descriptor-safe path handling, command/child-process boundaries and tests of actual permitted behavior. |
| Dedicated OS account, container or VM | Reduces exposure of unrelated host resources | May lose access to existing apps/credentials; adds install and operating cost | Native Windows compatibility and actual boundary tests; no protection bypass. |
| Per-operation owner approval | Owner can review exact scope before each operation; current synthetic grants bind it cryptographically | Approval interruption, expiry and signing UX can hinder useful automation | Measured workflow usability plus replay, expiry and revocation behavior. Current rules continue to require this. |
| Trusted bounded session | Supports multiple operations under explicit time/scope limits | A mistaken session scope affects many operations; revocation/lifetime races matter | Reviewed policy change, exact lifetime/scope checks and prompt-injection/revocation tests. |
| Configurable modes | Different buyers can choose a justified trust model | More combinations to understand, support and test; unsafe downgrade risk | Clear mode semantics, permission-preserving changes, test matrix and a buyer reason for added complexity. |

A convenient approval setting is not an OS security boundary. Broad access is neither prohibited forever nor authorized now. The initial sellable scope must follow the demonstrated buyer job and a reviewed policy decision. GUI remains after the initial release.

## Dated Agent37 hosting comparison

The earlier comparison inspected [official pricing](https://www.agent37.com/pricing) on **18 November 2026** and recorded standard shared compute at $0.80/vCPU, $0.70/GB RAM and $0.09/GB retained disk per 730-hour month. Its arithmetic for 2 vCPU, 4 GB RAM and 4 GB disk always retained/running was **$4.76**, before additional services/taxes and unverified operating obligations. This is retained as a dated published-price scenario, not a measured bill, current quote or completed-operation cost. Standard and VM offerings have different runtime/cost characteristics.

The [terms inspected for that comparison](https://www.agent37.com/terms) described prepaid metering and automatic top-ups after the first top-up. No account, payment, deployment or load test was performed. WebSocket density, egress terms for this workload, sustained performance, operational support and suitability as a real device relay remain unverified. Recheck prices/terms when qualifying a concrete workload, with an explicit spending cap and required authorization. Agent37 remains a hosting candidate, not a chosen architecture or a ready-made DeviceBridge account/device broker.

## Next consequential engineering choice

Retain the corrected authentication, storage, cancellation and transport regressions while composing the supported runtime around one real acceptance task. Close actual identity/client linking, native protected custody and execution, signed delivery/lifecycle, grant handoff and recovery behavior for that task. Validate its customer value and measured cost/support obligation before charging. These are concrete implementation and acceptance gates; the completed fixture integrations do not establish a public or production-ready offer. No additional broker, GUI engine or language migration is justified merely by an available code example.
