# DeviceBridge — native-platform falsification review

Research date: **18 November 2026, Asia/Kolkata**. Independent agent review of official platform sources; this is evidence for decisions, not an approved product pivot.

## Executive finding

**A generic paid bridge that lets an AI assistant work on a remote PC has a weak differentiation claim.** OpenAI and Anthropic already document substantial native versions of this workflow. That does not prove DeviceBridge has no market. It means a payment hypothesis must name a remaining job, demonstrate why the buyer's existing native or third-party option fails, and price the improvement rather than merely list remote-access features.

The strongest surviving hypothesis from this review is a **small, repeatable Windows workflow with measured recovery behavior**. Consistency across two buyer-chosen AI clients is an optional hypothesis only when that buyer values switching. Examples to investigate include a bounded build/test/artifact job or a reusable data-processing job. This is not a decision to build either example, not an approved privilege model, and not evidence of willingness to pay. The [current handoff](../handoff/SESSION_STATE.md) and [commercial packet](../commercial/FIRST_PAYMENT.md) reconcile this hypothesis with code readiness and buyer evidence.

**Do not call these moats:** remote shell access, file access, outbound-only transport, device pairing, approval modes, reconnect, task polling, basic audit logs, or GUI control. They can be necessary product capabilities without being reasons to pay DeviceBridge.

## Evidence classification and limits

- **CONFIRMED:** DeviceBridge-only income mission; broader-than-read-only product intent; GUI after the first release; broad host access remains a product option; no autonomous outreach, customer deployment, payment, or changes to host privilege.
- **EVIDENCE:** Official documentation and pricing pages were searched and opened during this session. Source-specific publication/update dates appear below when provided.
- **HYPOTHESIS:** Cross-client portability, workflow recovery, setup help, or operating simplicity can attract a paying buyer.
- **UNKNOWN:** Demand, actual buyer setup, native feature availability on a specific account, head-to-head reliability, DeviceBridge readiness, legal revenue recipient, and personal payout route.
- **Not performed:** Native product testing, user-machine inspection, Windows changes, account setup, interviews, outreach, negotiation, payment, or deployment. A workspace search found no relevant local OpenAI source/configuration to establish native product behavior, so official documentation was used.

Documentation establishes stated behavior, not an independent production reliability measurement. Search snippets were followed by opening the relevant primary pages. Undated living documentation is labeled observed on the research date, not given an invented release date.

## 1. Current platform evidence

| ID | Source and date | Grounded finding | Consequence for DeviceBridge |
| --- | --- | --- | --- |
| P1 | [OpenAI Remote connections](https://learn.chatgpt.com/docs/remote-connections), living documentation observed 2026-11-18 | Native access to connected Mac/Windows hosts includes local projects, files, commands, MCP tools and configured computer/browser use. Supported phone/desktop clients can control hosts; availability varies with rollout. Hosts must remain online with the app running. Windows GUI work uses the foreground desktop. SSH projects are supported. | Remote access and device switching are already competing features. Test the exact buyer's account before assuming a gap. GUI remains outside DeviceBridge v1 regardless of competitive availability. |
| P2 | [OpenAI local computer access for Work Cloud and dots](https://learn.chatgpt.com/docs/enterprise/cloud-local-access), observed 2026-11-18 | Work Cloud can coordinate tasks using approved local resources. The document requires desktop app 26.929+ and workspace opt-in. Coordination and local execution have distinct policy scopes; offline execution cannot continue on the unavailable host. Local task state does not automatically migrate to the cloud. Hook/audit coverage needs verification. | The proposition “web/cloud ChatGPT cannot reach a local machine” is now overbroad. Conditional opportunities concern actual policy/integration/recovery gaps, not access alone. |
| P3 | [OpenAI MCP configuration](https://learn.chatgpt.com/docs/extend/mcp), observed 2026-11-18 | Desktop, CLI and IDE share MCP configuration. The page documents STDIO and Streamable HTTP setup, OAuth, tool allow/deny lists, and per-server/per-tool approval settings. | Approval convenience and setup consolidation can disappear through configuration or a client update. These are not independent security boundaries. |
| P4 | [OpenAI pricing](https://learn.chatgpt.com/docs/pricing), observed 2026-11-18 | The page lists Plus at US$20/month, Pro from US$100/month, and Business at US$20/user/month annually or US$25 monthly. Work and Codex share usage. Plan, rollout, workspace controls and usage limits remain relevant. | Buyers already paying for native tools may assess a bridge as an incremental expense. These amounts are subscription comparators, not a verified price for every remote feature or an Indian tax-inclusive quote. |
| P5 | [Claude Code Remote Control](https://code.claude.com/docs/en/remote-control), observed 2026-11-18 | Local execution can be steered from web/mobile on eligible subscriptions. Server mode supports concurrent sessions; reconnect and restoration are documented. API keys, third-party providers and custom API gateways are excluded. Interactive and server-mode outage behavior differs; server mode can exit after roughly ten minutes without network. Trusted Devices is beta. | Cross-provider operation may be a real technical gap. It is not proof that anyone wants to purchase it. A simple reconnect feature alone is insufficient differentiation. |
| P6 | [Claude Cowork across surfaces](https://support.claude.com/en/articles/15520349-use-claude-cowork-on-web-desktop-and-mobile), page said “Updated today” on 2026-11-18 | Paid-plan Cowork runs across desktop/web/mobile. Connected local folders can be read/written through an open desktop app, with stated task-origin restrictions. Local connectors and computer/browser access depend on desktop availability. | Plain local-file or remote-desktop access is increasingly included in an assistant workflow. An app-availability restriction is a possible temporary pain, not a durable business premise. |
| P7 | [Claude pricing](https://claude.com/pricing), observed 2026-11-18 | Pro is US$20 monthly or US$200 billed annually; Max US$100/month; Ultra US$200/month. The page lists usage conditions and excludes applicable tax. | Do not compare a bridge fee with the whole AI subscription as though both purchase the same service. Existing subscriptions can reduce incremental native-access cost. |
| P8 | [Claude Code cloud sessions](https://code.claude.com/docs/en/claude-code-on-the-web), observed 2026-11-18 | Cloud VMs have no separate VM charge in the documented plan workflow and share usage limits. Environment expiry can lose running/pending background work even while conversation history is restored. Native Windows bundle handling has documented differences. | Cloud execution is an alternative to keeping a physical PC online. Recovery semantics must distinguish history restoration from work completion. Do not offer to solve a local-machine need by silently moving data to a cloud VM. |
| P9 | [Claude Chrome integration](https://code.claude.com/docs/en/chrome), observed 2026-11-18 | The docs identify an explicit small fix: before v2.1.290, the reconnect action opened a page without restarting the failed connection; current versions restart it. | Concrete evidence that a minor upstream patch can erase an apparent integration business opportunity. Do not build a product around a stale bug report without reproducing on current versions. |
| P10 | [MCP on Windows](https://learn.microsoft.com/en-us/windows/ai/mcp/overview), updated 2026-06-04 | Microsoft documents an on-device agent registry, connectors, management and audit facilities. The page retains a prerelease warning. | Treat this as documented preview capability, not universal Windows availability. Installation/discovery advantages are vulnerable to OS integration. |
| P11 | [Windows MCP containment](https://learn.microsoft.com/en-us/windows/ai/mcp/servers/mcp-containment), updated 2025-11-18; [server registration](https://learn.microsoft.com/en-us/windows/ai/mcp/servers/mcp-server-overview), same update date | Preview containment uses a separate session/account and requires an executable with package identity/manifest. Directly installed MCP bundles cannot use this containment path. File access grants are host-wide within that session rather than per server. | Packaging choice affects isolation and installation. The correct result is a native Windows experiment later, not a claim that an advisory path allowlist provides equivalent OS isolation. Do not weaken Windows protection to test it. |
| P12 | [Windows 365 for Agents MCP reference](https://learn.microsoft.com/en-us/microsoft-copilot-studio/mcp-windows-365-agents), updated 2026-08-04 | Microsoft documents Windows Cloud PC session allocation, desktop/screen/browser automation and command execution through MCP. | An adjacent managed Windows substitute exists for work that can move off the user's actual device. It is not equivalent to access to the user's existing logged-in applications or files. |
| P13 | [Windows 365 for Agents pricing](https://www.microsoft.com/en-in/windows-365/agents/compare-plans-pricing) and [billing mechanics](https://learn.microsoft.com/en-us/windows-365/agents/pricing-paygo-always-available), latter updated 2026-06-03 | India/Asia Cloud PC usage is listed at US$0.56/VM/hour, plus US$7/VM/month for always-available mode. Agent functionality/compute is billed separately. The US billing article describes rounding total runtime within an hourly window up to the full hour. | This is a workload-specific hosting comparator, not DeviceBridge's gateway cost or total end-customer price. No paid service was provisioned. |
| P14 | [MCP Tasks extension](https://tasks.extensions.modelcontextprotocol.io/specification/2026-07-28/tasks), specification 2026-07-28 | Negotiated clients can receive asynchronous task handles and poll state/result. Cancellation is cooperative and an acknowledgement does not guarantee execution stops. Client support is required; specification publication is not proof that every client implements it. | Task handles are standardized plumbing. Actual durable execution, deduplication, recovery, cancellation outcome and cross-client compatibility still need implementation and measurement. |
| P15 | [MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization), specification 2026-07-28 | Current HTTP authorization describes OAuth resource metadata, discovery and client registration; dynamic registration is deprecated in favor of client ID metadata where supported. | Pin the protocol/SDK/client version in compatibility evidence. A working older OAuth demo does not prove compatibility with current clients. |

## 2. Competing offer hypotheses

These are deliberately unapproved and conditional. Source references explain substitute pressure; the judgments are this reviewer's inferences.

| Candidate | Best case | Strongest rejection case | What would have to be demonstrated | Provisional judgment |
| --- | --- | --- | --- | --- |
| Cheap generic remote-AI gateway | Buyers want a simpler bill or an unsupported client | Native features or a direct competitor already satisfy the job, while a new bridge adds trust and maintenance burden | A specific current workflow where the cheaper total cost survives setup, support, host costs and AI-provider charges | **DEFER** major platform build and generic subscription promise |
| Paid DeviceBridge installation/integration | A buyer values setup help and a reusable integration template | It becomes ordinary technical support for competing products, violates the DeviceBridge-native income objective, or cannot be repeated profitably | DeviceBridge supplies a necessary reusable component; fixed deliverable, supported configuration, acceptance test and bounded support hours | **NARROW** to a repeatable product-tied service if there is a real buyer |
| One remote command/write workflow | A recurring job is painful enough to pay for | The buyer can use native remote execution, CI, SSH, a script or existing MCP server | Demonstrated job completion and recoverable outputs under the buyer's constraints; proof the cheaper substitute is inadequate | **CONTINUE validation**, no claim it is sellable today |
| Cross-client job recovery | Different assistants can operate the same job without accidentally rerunning it | Cross-client portability has little practical value, protocol standardization closes the gap, or switching conversational context is the real hard part | Two actual intended clients, explicit identity/authority model, persistent operation IDs, no false success, controlled retries, honest unknown outcomes | **CONTINUE a bounded experiment** only if it changes a customer decision |
| GUI automation | Opens workflows beyond files/commands | Heavy competition plus substantial OS and safety work | Not relevant to the initial release under confirmed founder intent | **DEFER** implementation until after first release |

The proposed first-payment argument must survive this question: **“Why should I pay for this after trying the relevant built-in option?”** A truthful answer may be a narrow result, installation help or support commitment; it cannot be “those products have no remote access.”

## 3. Small changes that can erase or create value

| Potential advantage | Component controlling the pain | Small adverse change | Evidence category | Residual value that might survive |
| --- | --- | --- | --- | --- |
| Fewer approval interruptions | AI client approval policy and tool metadata | A new remembered-approval default or per-tool configuration | **EVIDENCE-SUPPORTED**: configurable native approval controls already exist (P3); future UX change is **SCENARIO** | Consistent enforceable policy across clients, if buyers actually require it |
| Easier remote pairing | First-party desktop/mobile apps | Wider rollout, one simpler pairing screen, clearer permissions | Existing native pairing is **EVIDENCE** (P1); broadening is **SCENARIO** | Support for a client/provider not served by native products |
| Better reconnect | Client, relay and local process supervisor | Upstream restarts a failed connection correctly | **EVIDENCE**: concrete reconnect fix (P9) | Verified outcome recovery across process/network failures, not just a reconnect icon |
| Long-running calls | MCP client and server SDK | Built-in Tasks adoption and improved tool waiting | Published extension is **EVIDENCE** (P14); widespread client adoption is **SCENARIO** | Correct execution journal, deduplication and observability for a particular job |
| Installability or isolation | Microsoft/Windows and package tooling | Broader registry/packaging support or changed trust policy | Documented preview is **EVIDENCE** (P10–P11); future defaults are **SCENARIO** | A maintained, signed, supported integration rather than an OS bypass |
| Lower cost | Direct competitors, model/hosting providers | A larger free tier, lower bundle price or included bridge | **SCENARIO**, not a forecast | Support, ownership or workload-specific economics with measured costs |
| Fewer agent mistakes | Model/tool implementation | Better tool selection and state reasoning | **SCENARIO** | Correct authority, deterministic job identity and recovery remain necessary but can be copied |
| Security/privacy | Client, device OS, identity provider and customer controls | Native controls become sufficient for a buyer | **SCENARIO** informed by P2/P5/P11 | A required audit/integration outcome; must be verified, never claimed from a checklist |

## 4. 3/6/12/24-month scenarios

Time horizons run from the research date. These are planning scenarios, not product-roadmap predictions or revenue forecasts.

| Horizon | Adverse scenario | Surviving strategy | Trigger to reduce investment |
| --- | --- | --- | --- |
| 3 months | Existing native remote capabilities reach more users and remove a setup/reconnect complaint | Deliver a small, reusable DeviceBridge workflow for a buyer with an unresolved requirement | The intended buyer completes the acceptance task with an existing product and sees no meaningful improvement |
| 6 months | Tasks/auth/permission conventions become more consistent across clients | Adapt protocol boundaries; keep job execution and recovery logic separate from a specific client's transport | Support work is mostly chasing client changes and consumes the offer's contribution margin |
| 12 months | AI platforms bundle stronger device management, recovery and Windows access | Compete only on a measured industry/workflow integration, support or ownership requirement | Paid users mostly use a native replacement; few recurring DeviceBridge-dependent jobs remain |
| 24 months | Generic remote computer plumbing is commoditized | Maintain reusable capability where customers still pay for verified outcomes; stop generic platform expansion | No repeated paying job exists despite real discovery and properly delivered narrow pilots |

No claim of an announced future product is made in this table. Existing documented features are evidence; horizon outcomes are scenarios. There is no sound basis here for assigning scenario probabilities.

## 5. Falsification experiment and observable gates

### A. Before a paid promise

1. Ask a real prospect to name one last-week task they attempted, the exact assistant/client and host OS, their current workaround, and the concrete consequence of failure. Obtain consent for any later test. Do not count a general interest answer as validation.
2. Run or observe the current native/closest substitute on that same acceptance task. Record versions, plan/rollout, configuration, elapsed setup time, manual interventions and outcome. This review did not perform that test.
3. Only if a meaningful gap remains, prepare a bounded DeviceBridge demonstration against the same task and failure conditions. The implementation cannot broaden host authority without its separate decision and authorization.
4. Ask for a price-bearing next step with truthful readiness, deliverable, support and refund terms. A buyer willing to talk is not a buyer willing to pay.

### B. Minimal technical discriminator

Use a scratch job with a non-sensitive fixture and deterministic output; no production/customer data. Decide the acceptance criteria before running it. Candidate checks: start once, retrieve result after a tool wait expires, interrupt the link, retry the same operation ID, restart the responsible process, revoke authority, and request cancellation while running. Record each reachable outcome as **not started / running / completed / failed / cancellation requested / cancelled / unknown** as appropriate. A cancellation acknowledgement must not be represented as proof that execution stopped. A retry must not falsely establish exactly-once execution.

Two-client support is only verified after real compatible clients exercise the same service. A synthetic MCP request test can validate a layer but cannot validate native app behavior. If the real client is unavailable, mark that gate blocked and keep useful isolated engineering separate.

### C. Continue/change/stop rules

| Decision | Proposed observable criterion |
| --- | --- |
| **CONTINUE** | At least one real buyer has an unresolved recurring job, the nearest substitute was tested fairly, and the buyer accepts a concrete priced next step after seeing the gap. This is a practical first-signal threshold, not statistical market validation. |
| **NARROW** | The useful part is one integration/workflow and broader features do not affect willingness to pay. Offer only that bounded result. |
| **CHANGE** | Buyers pay for a different DeviceBridge-native job or support form than the initial hypothesis, with repeatable delivery evidence. Preserve confirmed mission and seek review for a material pivot. |
| **DEFER** | There is a plausible buyer need but identity, revocation, native Windows, recovery or legal/payment prerequisites cannot yet be met. Complete only independent, useful work. |
| **STOP a candidate offer** | The intended buyer's tested substitute is sufficient; no price-bearing interest appears after a bounded real outreach/discovery effort; delivery costs exceed the acceptable price; or sale requires misleading readiness/security claims. This does not prove the entire DeviceBridge project impossible. |

Suggested 30-day question: **Did an actual person pay for, or concretely agree to pay for, a repeatable DeviceBridge-dependent outcome that existing tools did not already satisfy?** Count refund and fulfillment obligations separately. If the answer is no, identify whether the failure was access to buyers, weak pain, adequate substitutes, price, or unsafe/incomplete delivery before choosing one further test or stopping that offer.

## 6. Cash and timing critique

- This review contacted **zero customers** and verified **zero receipts**. It identified no paid order.
- A 0–7-day payment is conceivable only when a real buyer is already reachable, the narrow deliverable is demonstrably ready, terms/recipient are settled and no security or deployment gate remains. The present research does not establish those conditions.
- An 8–30-day paid pilot remains a hypothesis contingent on buyer evidence and actual readiness. It is not an engineering timeline promise.
- Beyond 30 days may be necessary for a generalized remote service or Windows installation/identity/support obligations. More engineering does not resolve lack of demand evidence.
- Low infrastructure cost cannot rescue support-heavy pricing. Separate AI subscription costs, host electricity/availability, gateway bandwidth/compute, onboarding time, support time, refunds, taxes and payment fees.
- Personal cash remains **UNKNOWN** until the legal recipient, applicable taxes, obligations and valid compensation/distribution route are identified. A setup fee is neither immediate personal income nor evidence of sustainable subscription economics.

## 7. Review disposition

**Recommended:** Keep the initial commercial hypothesis narrow and falsifiable. Treat generic access, low request pricing and protocol feature counts as unvalidated. Independently fix a real reachable reliability/security defect when justified by source and reproduction, because that work can improve safe delivery across several offers. Do not prematurely migrate language/architecture based on this market review.

**Rejected:** An unsupported “native platforms cannot do this” claim; a speculative moat; inferring willingness to pay from docs/issues; pretending a new task protocol guarantees durable host execution; treating preview Windows integration as universally deployed; advertising GUI in v1; using a security/approval bypass as differentiation.

**Unresolved:** Actual buyer workflow, willingness to pay, DeviceBridge-versus-substitute measurements, target-client support, native Windows evidence, support economics and legal payout route.

Three bounded review passes completed on this investigation:

1. **Intent/authority:** Preserved DeviceBridge-native mission, post-release GUI, access-model neutrality and external-action boundaries. No customer or machine action taken.
2. **Evidence/engineering:** Separated official documented capability from independent testing; dated sources where available; marked rollout, preview and client-support uncertainty. No benchmark or product-readiness claim fabricated.
3. **Commercial/execution:** Replaced generic product optimism with a concrete substitute test and payment-bearing next step. Identified useful isolated reliability work without pretending it validates demand. No further material gap was found within this review's source-research scope.
