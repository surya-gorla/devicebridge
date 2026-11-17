# Architecture: current assets and open choices

Updated 18 November 2026 (Asia/Kolkata). [Founder intent](../product/FOUNDER_INTENT.md) distinguishes confirmed goals from historical implementation choices. Existing `AGENTS.md` remains the execution authority. This record changes no permissions or release approval.

## What is connected today

At development `432d1abd98d3b0781602dcb5d4535048f5dca97c`, the official Go MCP SDK can reach an enrolled **synthetic** device through a loopback relay and owner-signed one-use permissions. The account seam is a fake verifier in that integration. A separate test proves the shared JWT HTTP guard and modern MCP over loopback TLS, exposing only status. They are not a real OAuth-to-customer-device product.

```mermaid
flowchart TD
    A["Official MCP test client"] --> B["Loopback developer-token wrapper"]
    B --> C["Paired synthetic relay"]
    F["Fake account verifier"] --> C
    C --> D["Enrolled fixture device"]
    O["Separate owner-signed permission"] --> D
    D --> E["Disposable files"]
    J["Synthetic signed JWT"] --> G["One HTTP guard"]
    G --> H["Separate status-only MCP lab"]
```

The Python/SQLite credit ledger and operation fingerprints are independently tested reference assets. They are not connected to payments or a durable execution service. Legacy Go/Rust gateways and brokers remain synthetic parity/benchmark targets. See [current verification](../../benchmarks/reports/verification-2026-11-18.md).

## Language and reuse decision

| Candidate | Evidence in hand | Cost or missing evidence | Current decision |
| --- | --- | --- | --- |
| Continue existing Go components | Official SDK, enrollment, permissions, paired fixture workflow, auth guard and current regression tests exist | Real IdP, Windows delivery, durable outcomes and actual client integration remain | **KEEP provisionally** for small verified fixes; no permanent Go-first mandate. |
| Rust-first | Legacy synthetic gateway/broker and historical parity tests exist | Equivalent modern identity/device/file/workflow behavior and migration effort are unmeasured | **DEFER replacement**; no equal-workload evidence justifies rewriting. |
| Hybrid | Could retain tested components and replace a measured bottleneck | Adds interfaces, release combinations and duplicated security/contract work | **DEFER** until a measured bottleneck outweighs integration/maintenance cost. |
| Adapt competing implementation | Pinned Desktop Commander, DeskMCP and WinReach source; targeted prior tests and new parser probe | Hosted source gaps, backend coupling, semantics, licensing and permission-model mismatch must be resolved | **ADAPT selected behavior/tests**, not wholesale import. See [reuse decisions](../competitive/DECISION_REVIEW_2026-11-18.md). |

No representative remote end-to-end capacity or production cost measurement selects a language today. Short local handshakes and old synthetic RPS results cannot answer that question. A new language benchmark would not presently remove the buyer/readiness bottleneck, so this session did not run one.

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

## Agent37 is a hosting candidate, not the architecture

Current [official pricing](https://www.agent37.com/pricing), inspected 18 November, lists standard shared compute at $0.80/vCPU, $0.70/GB RAM and $0.09/GB retained disk per 730-hour month. The arithmetic for 2 vCPU, 4 GB RAM and 4 GB disk always retained/running is **$4.76**, before additional services/taxes and unverified operating obligations. The price is a published scenario, not our measured bill or completed-operation cost. Standard and VM offerings have different runtime/cost characteristics.

The [current terms](https://www.agent37.com/terms) describe prepaid metering and automatic top-ups after the first top-up. No account, payment, deployment or load test was performed. WebSocket density, egress terms for this workload, sustained performance, operational support and suitability as a real device relay remain unverified. Keep provider qualification behind a concrete workload, an explicit spending cap and required authorization. Do not mistake Agent37's LLM gateway for a ready-made DeviceBridge account/device broker.

## Next consequential engineering choice

Review the two focused correctness fixes and retain their regressions. Then use one real buyer acceptance task to choose the smallest capability that closes an observed gap. Real identity/client integration, Windows signing/key custody/update/revocation, durable outcomes and permission UX must be validated for that capability. No further generic broker, GUI engine or language migration is justified merely by an available code example.
