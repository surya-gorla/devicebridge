# First-release decision v1 — approved project-evidence handoff

**Decision date:** 19 November 2026. **Status:** provisional scope lock for reversible engineering; commercial and full product acceptance pending. **Canonical execution queue:** [issue #62](https://github.com/surya-gorla/devicebridge/issues/62). This is a decision record, not a second queue or a launch announcement.

## 1. Founder amendment and disposition

This record supplements [FOUNDER_INTENT.md](FOUNDER_INTENT.md) with the founder's 19 November **ASTRA — DeviceBridge: Decide, Validate, Then Build, revised execution order v2**. It preserves the original CEO, CTO, CFO, product, architecture, security, research, licensing, performance, QA, DevOps and skeptical-review responsibilities. The revised order requires current evidence, three development strategies, three commercial opportunities, six bounded challenges, a provisional scope lock and useful implementation during the same execution when justified.

The objective remains the shortest credible path to legitimate DeviceBridge income and an enduring reusable product. Customer contact, interviews, sales, contracts, invoices and payments remain excluded. Deferred human commercial decisions stay in [DEFERRED_COMMERCIAL_REVIEW.md](../commercial/DEFERRED_COMMERCIAL_REVIEW.md). No spending, public deployment, privilege expansion, security bypass or Mac access is authorized. Applicable [AGENTS.md](../../AGENTS.md) controls remain mandatory.

**PROCEED:** implement the owner-local retained-request workflow and a synthetic compatibility experiment around the existing authenticated runtime. These are useful, reversible prerequisites.

**INVESTIGATE:** actual ChatGPT private custom MCP access using maintained Secure MCP Tunnel. The existing private profile rejects remote forwarding and binds its resource/audience to numeric loopback. A tunnel cannot simply be attached while retaining the current identity contract. No tunnel deployment or authentication weakening follows from this decision.

**Selected opportunity:** a reusable DeviceBridge-specific approved project-evidence handoff. **Fallback:** a narrow owner-defined remote job workflow, conditional on new evidence, scope review and appropriate execution authority. Neither is a permanent read-only limit. GUI remains deferred until after the initial release.

## 2. Starting truth and execution capabilities

The restored decision baseline is commit `f7c9495230093cbb305abc5ad3917ff16331ccef`, tree `c19c2438c7549ea9a1ef196e2bf6ba5249df9c0d`. Historical aggregate [PR #61](https://github.com/surya-gorla/devicebridge/pull/61) and focused PRs [#64–#71](https://github.com/surya-gorla/devicebridge/pulls) remain review/integration records, not permission to treat their changes as released. The live branch/PR inventory and subsequent implementation commits belong in issue #62; a restored aggregate checkout is not `main` or an accepted release.

Existing code composes account verification, owner-bound enrollment, device-key proof, TLS/WSS transport, separate one-use permissions, bounded read/list and durable outcome metadata. The private profile requires a marked disposable workspace. [ADR-0020](../adr/0020-private-runtime-composition.md), [runtime documentation](../runtime/PRIVATE_RUNTIME.md) and [owner-client evidence](../../internal/ownerclient/README.md) describe the actual boundaries. The earlier validation source `617fb7590860be58b5379ae099a33609830655b0` and historical native component passes must not be relabeled as tests of today's changes.

| Classification | Established fact and practical consequence |
| --- | --- |
| OFFICIALLY DOCUMENTED | OpenAI documents separate Codex Cloud task workspaces and published environment state; an existing task can retain files, but source control remains necessary [S14]. This does not identify this session as that product or guarantee persistence here. Session tool contracts expose terminal/filesystem execution, restricted networking, GitHub operations and genuine subagents. Secure MCP Tunnel [S8] supplies no deployment authority or proof of account access. |
| ACTUALLY AVAILABLE | Isolated Linux (`6.18.57`, x86_64), file editing, command execution and GitHub connector reads work. Official Go 1.27.4 was downloaded to an isolated directory after SHA-256/size verification; `/usr/bin/go` was not the Go compiler. Python 3.12.14, Node 24.22.3 and codex-cli 0.167.0-alpha.4 are available. CLI presence does not prove authenticated API/environment access. Three real subagents supplied independent research/technical challenge. |
| ACTUALLY LIMITED | Scratch was absent on reentry. Ordinary Git clone lacked authentication; connector-based source restoration worked. Preserve consequential work in GitHub through the authorized branch/PR process. No indefinite background execution or persistence is assumed. |
| COMMUNITY-REPORTED | Recent first-person accounts describe overengineering, repeated review/validation and premature stopping [S12–S13]. They inform safeguards, not universal reliability claims. |
| UNKNOWN / BLOCKED | Real intended-client linking, provider entitlement/policy, changed-source Windows acceptance and signing remain unverified. The prior native-transfer approval rejection persists; no alternate transfer bypass is authorized. ChatGPT Work/Codex Cloud product documentation does not establish additional hidden execution mechanisms here. |

Long commands can yield a session ID and be polled during this turn. No fixed total task lifetime, persistent unattended worker or indefinite continuation mechanism was verified. Rust/Cargo and Docker were not found in this restored environment. Public Go toolchain/module downloads succeeded through ordinary allowed requests; that is not unrestricted-network proof. No approval policy or network restriction was modified.

## 3. Opportunity evidence and comparison

Current Desktop Commander pricing advertises 10,000 free monthly calls and $20/month plus tax for unlimited Pro; local MCP is free without that monthly limit [S1]. Its existing files, terminal, search and multiple-client capabilities strongly substitute for a general connector. Official filesystem MCP now supports global and per-directory read-only modes [S4]. Low price, basic read/list, account pairing and reconnect are insufficient differentiation by themselves.

Three current reports support investigating narrower problems: missing returned results despite completed Windows calls (#1054, 11 November), download abandonment after a Windows warning (#1068, 18 November), and demand for a custom backend within ordinary ChatGPT usage (#714, September, updated November) [S2]. These are distinct public accounts, not independently reproduced failures, representative demand, customers or purchase commitments. Conversely, old reconnect issue #652 is closed and recovery PR #752 merged; stale search snippets must not become current competitive claims [S3].

| Opportunity | Intended user, result and reason to choose | Delivery, reuse and principal weakness |
| --- | --- | --- |
| Reusable paid integration — leader | Technical owner/operator needs an AI assistant to inspect deliberately exported project evidence from an existing PC. The deliverable is a working bounded workflow, installation/authority configuration and verifiable recovery, not merely installing a free connector. | Reuse DeviceBridge identity, grants, journal, read/list and release assets. Add retained request preparation, compatible client delivery and acceptance packaging. One client/Windows/workspace bounds support. Manual upload, local filesystem MCP and Desktop Commander may already suffice. |
| Narrow remote workflow — fallback | Developer/operator submits one owner-defined diagnostic/build job and receives a traceable bounded result with cancellation/recovery. The useful result is the completed repeatable job. | Reuse identity/transport/journal; add job profiles, process lifecycle, output handling and native cancellation. SSH, CI and existing agent terminal tools compete. New execution authority, environmental differences and bespoke support make this more expensive. |
| General self-service connector | Broad AI users connect their own computers for multiple operations. Selection would depend on genuinely better setup, trust, breadth or economics. | Reuses the core but adds account lifecycle, onboarding, broad client/platform support and operated-service obligations. Free alternatives and uncertain acquisition/support costs undermine the first-income case. |

The integration can plausibly reach a founder-led paid delivery before general self-service because fewer environments and obligations need support. No date-to-payment estimate is credible while indispensable client/native gates remain unresolved. A useful engineering slice does not establish a sellable offer; the chosen diagnostic-export workflow and real client must both pass acceptance.

### Weighted judgment

Scores: 0 no credible path; 1 weak; 2 plausible with major gaps; 3 workable but materially uncertain; 4 comparatively strong; 5 strongest credible position for that criterion. They are judgments, not probabilities. Security, consent and authority are non-tradable constraints.

| Criterion | Weight | Integration | Narrow job | General connector |
| --- | ---: | ---: | ---: | ---: |
| Meaningful unsolved problem | 20 | 3 | 3 | 2 |
| Plausible first-income speed | 20 | 3 | 2 | 1 |
| Differentiation | 15 | 2 | 2 | 1 |
| Engineering feasibility/risk | 15 | 3 | 2 | 2 |
| Existing-work reuse | 10 | 4 | 4 | 4 |
| Operating/support economics | 10 | 3 | 3 | 2 |
| Long-term reusable value | 10 | 4 | 5 | 5 |
| **Weighted total /100** | **100** | **61** | **56** | **43** |

The five-point lead is fragile: changing a problem or income score by one changes four weighted points. Willingness to pay is unknown for every option; no score compensates for that missing evidence.

## 4. Development strategies and chosen mechanisms

**A — founder approach:** define the product, maximize Linux implementation/testing, leave genuinely native checks to authorized local agents. **B — independent alternative:** integration-first delivery; choose workflow and client together and test discovery, resource audience, forwarded identity, grant delivery and native custody before broad feature construction. **C — selected hybrid:** A's efficient portable work, B's early invalidation gates, and only useful mechanisms from Shape Up, Lean Startup and opportunity-solution trees [S9–S11].

| Criterion | A: Linux-first maximum build | B: integration-first | C: selected combination |
| --- | --- | --- | --- |
| Useful-product speed | Fast portable progress; end-to-end risk late | Fast first proof, slower broad polish | One retained-request slice plus early client probe |
| Plausible first payment | Depends on final integration | Potentially earlier bounded delivery | Bounded integration before self-service |
| Long-term value | Coherent reusable core | Reusable adapters; bespoke risk | Keep core and outcome-specific adapters |
| Security/reliability | Strong fixtures; native gaps possible | Authority boundaries challenged early | Mandatory negatives plus native release gates |
| Platform incompatibility | May surface after substantial work | Highest-risk contracts checked first | Audience/forwarding conflict investigated now |
| Existing implementation | High reuse, possible sunk-cost bias | Reuse challenged against actual integration | Retain working assets conditionally |
| Resource cost | Efficient Linux; wasted breadth possible | Less initial code; manual support risk | Limited streams and decisive experiments |
| Planning/testing overhead | Component-test accumulation risk | Repeated setup experiments risk | Each rerun needs changed code or hypothesis |
| Unfinished native work | Significant late handoff risk | Earlier visibility, still unavoidable | Prepared scripts; native acceptance never assumed |
| Drift | Feature backlog can expand | Bespoke client work can dominate | Versioned scope and one canonical queue |

The hybrid resolves late discovery of fundamental client incompatibility and speculative gateway work. It leaves the Windows transfer restriction, real IdP/client entitlements, signing, support economics and purchase intent unresolved. Shape Up supplies a bounded appetite; Lean supplies decisive hypothesis tests; opportunity-solution trees separate income objective, user need, proposed solution and experiment. No six-week ritual or new process platform is adopted.

## 5. Six bounded decision loops

| Loop and meaningful passes | Conclusion and implementation consequence |
| --- | --- |
| 1 — problem evidence: two | Pass 1 found broad existing substitutes. Pass 2 found current result-delivery/setup/control-plane reports but no purchase proof. Uncertainty decreased about technical pain, not demand. Narrow to a deliberate evidence handoff; more broad searching is unlikely to change today's build decision. |
| 2 — competitive falsification: two | Independent source/technical review challenged generic access and a new gateway. Current read-only filesystem support and closed reconnect fixes weakened those differentiators. Maintained Secure MCP Tunnel became a compatibility candidate, not proof of product advantage. Stop until an actual experiment supplies new evidence. |
| 3 — scope reduction: one | One owner, enrolled Windows device, marked workspace, exported UTF-8 evidence file or bounded listing. Separate exact one-use permission; retained identity; bounded result/status. Remove shell, writes, GUI, fleet and billing breadth. |
| 4 — early feasibility: two | Pass 1 identified literal loopback resource/audience, Host checks and remote-forwarding rejection as a conflict with tunnel metadata rewriting. Pass 2 executed `TestPrivateRuntimeTunnelResourceContract`: forwarded headers cannot change the advertised resource; external audience, Host and Origin fail closed while the original authenticated SDK path still works. This decreased uncertainty about the current contract and confirmed that the tunnel is not a drop-in integration. Native custody, real provider/client policy and separate grant delivery remain gates; another synthetic pass would not establish them. |
| 5 — autonomy/drift: one | Choose one principal retained-request stream and independent compatibility/verification. Public accounts of endless review and repeated validation motivate source-pinned checkpoints and hypothesis-driven reruns [S12–S13]. A completed document or PR does not end the authorized execution. |
| 6 — cross-functional consistency: one | Product needs a usable real-client outcome; architecture currently supplies a private profile; finance has conditional arithmetic; security requires separate permissions; performance samples are synthetic. Resolve by separating portable PROCEED from remote/native/commercial acceptance. Agent agreement adds no empirical proof. |

Another pass needs new evidence, a materially different experiment or a consequential correctness/security finding. Serious findings remain actionable regardless of the normal two-pass limit.

## 6. Scope lock and first user journey

**User/problem:** a technical owner/operator wants a chosen AI client to inspect one deliberately exported project diagnostic file, or a bounded list of available evidence, on an existing consenting Windows PC. They need to know what was authorized, whether it ran and how to recover without accidental repeat execution.

**Outcome:** authenticated request to the intended device, separately permitted exact operation, bounded result or explicit failure/unknown state, retained operation identity and meaningful revocation. Successful login, enrollment and connection confer no blanket operation authority.

1. The owner prepares a new marked disposable workspace and deliberately places an exported UTF-8 diagnostic file there. DeviceBridge does not discover or copy personal project data automatically.
2. Through approved identity policy and protected keys, the owner explicitly enrolls the particular device and checks its identity. The executor becomes ready only after local authority state is usable.
3. The owner selects read or non-recursive list and the relative path. Preparation reconciles the existing device receipt against the authenticated service, then exclusively saves the exact request and a random recovery ID in a protected file **before approval**. This file contains no grant or grant digest and is not cryptographically tamper-evident authority.
4. A separate local owner key signs one-use permission after explicit review of the retained account/device/workspace/operation/path. The journal binds the ID to the request/grant digest at submission; the grant itself does not sign the operation ID. Keep the original request unchanged when recovering an uncertain result.
5. The authenticated client submits that prepared request. Result limits remain 64 KiB for UTF-8 regular-file reads and 100 entries for listings. Credentials, grants, paths and result contents stay out of logs.
6. After interruption, the owner queries status using the retained identity. Duplicate submission yields metadata without reexecution or stored-content replay; a changed request under the same ID is denied. Unknown remains unknown until supported evidence resolves it.
7. Revocation disconnects the device and denies subsequent operations; missing or corrupt authority state fails closed. Revocation does not retrospectively erase an already observed result.

**Excluded now:** arbitrary shell, command profiles, file modification/upload, recursive/general personal-file browsing, GUI, unattended service/autostart, fleet management, public listeners, public tunnel provisioning, billing/charges and account-policy shortcuts. **Deferred:** broader consenting-user access, reviewed job capabilities, additional clients/platforms and self-service distribution. Material expansion needs evidence, costs/benefits, a documented decision and applicable authorization.

## 7. Acceptance contract

These are required results, not a claim they have all passed. Exact commands, revisions and receipts belong in issue #62 and linked validation artifacts.

| Test | Positive acceptance | Negative/failure acceptance | Required environment |
| --- | --- | --- | --- |
| Client discovery/authentication | Intended client discovers typed tools under exact approved resource identity | Wrong issuer/audience/expiry/scope, tenant and forwarding context rejected | Linux fixture, then real client/IdP |
| Enrollment/readiness | Explicit consent plus individual device-key proof; executor ready | Pairing code/login alone, wrong device key, stale/nonready connection denied | Linux integration, native protected keys |
| Prepared request | Protected artifact exists before approval/dispatch; ID/request association retained | Existing output, malformed packet, or request inconsistent with configured resource, verified account or signed grant denied; no silent regeneration. Valid owner edits are not independently detected as tampering. | Portable injected-I/O tests plus Windows handles |
| Useful evidence | Actual enrolled executor returns chosen UTF-8 file/list within bounds | Traversal, outside-root/reparse escape, binary/oversized file, excess listing and unsupported tool denied | Linux actual file fixture; native path checks |
| One-use permission | Exactly one admitted execution consumes the permitted operation | Missing, expired, revoked, replayed or mismatched permission denied | Linux integration and required native cases |
| Recovery/concurrency | Status preserves stable identity across restart and concurrent duplicate requests | Lost response never causes automatic fresh ID/grant/reexecution; conflicts denied | Linux fault/concurrency fixtures |
| Storage/revocation | Existing durable authorization and outcome state remain authoritative | Missing/corrupt/locked/replaced state denies; capacity fails closed without eviction; revoked device cannot resume | Linux faults plus native ACL/custody |
| Privacy/supportability | Redacted metadata identifies revision, operation and failure class | Tokens, keys, grants, personal paths and evidence contents absent from logs | Portable checks and native receipt inspection |
| Distribution | Reproducible hashes and verified install/update/rollback of intended build | Tampered package, wrong publisher/artifact or unsafe rollback denied | Linux packaging plus actual Windows/signing |
| Product acceptance | Real ChatGPT-to-enrolled-Windows journey completes the chosen handoff and recovery | Fixture token, synthetic consent or cross-compilation cannot satisfy this gate | Authorized client/provider/native environment |

Current evidence is portable/synthetic or historical. This decision supplies no new native, real-client, signed-release or full commercial acceptance.

## 8. Reuse and compatibility decision

**KEEP** official MCP Go SDK `v1.8.0`, shared `resourceauth`, `pairing`, `pairedlink`, `opauth`, `operationlog` and `keycustody`. Pins are in [go.mod](../../go.mod); [ADR-0004](../adr/0004-official-go-mcp-sdk.md) records the SDK's mixed MIT/Apache transition notices. Do not build another JWT verifier or broker.

**ADAPT / INVESTIGATE** `openai/tunnel-client` at `cdb97579b5515ef975b57e6811c4def71b1471df`, tree `07f19489e222bfbdefd280220d34c2f460466948`, Apache-2.0 [S8]. Reviewed configuration rewrites protected-resource `resource` and `WWW-Authenticate` resource metadata to tunnel URLs. Its round-tripper scopes forwarded headers to the configured origin; static headers preserve same-origin constraints, with forwarded values taking precedence; discovery uses explicit trusted origins. These are transport behaviors, not DeviceBridge authorization guarantees.

The synthetic experiment compared that contract with literal `config.ResourceID`, exact Host/audience checks and `devicemcp.NewLocalHandler` remote-forwarding denial. The original private profile passed and the changed audience/Host/Origin were denied; no tunnel or real account was used. An eventual remote profile needs an explicit provider/resource mapping and a usable separate-grant delivery path. Reject any experiment result that works only by disabling checks or treating AI login as owner permission. Implementing a speculative remote authority profile before the target account, issuer/resource contract and approval-delivery mechanism are established would add security-sensitive surface without resolving the decisive integration uncertainty.

**BUILD** only the missing owner-local retained-request seam; **REJECT unchanged reuse** of broad/default-allow execution or fail-open claims. Desktop Commander local source is MIT; its hosted backend is proprietary [S5]. The [19 November source evidence](../competitive/EVIDENCE_2026-11-19.md) refreshes the teardown at Desktop Commander `9a101b17e44577f0baefa4c7120f087881c5cc56` and official filesystem `c799c8552b0f27b7a33a7b9233773da144dddcf5`. The [pinned dependency audit](../legal/PINNED_DEPENDENCIES_2026-11-19.md) verifies the exact SDK notices. Earlier probes remain historical, not new test runs.

## 9. Economics, dependencies and reversal

A $149–$299 fixed integration range is an unvalidated planning hypothesis, not an approved price or offer. At illustrative price $199, $20 other direct costs and founder labor valued at $40/hour, two delivery/support hours leave $99 economic contribution (49.7%); four hours leave $19 (9.5%). Count labor once; cash reserves are not automatically expenses. No buyers, conversion rate, revenue forecast, seller/payout arrangement or profitable operation is established.

Recurring contribution equals price minus allocated infrastructure, usage, support and fees/refunds. At hypothetical $12/month, 15 minutes of $40/hour support consumes $10 before other costs. Agent37's published allocation rates imply $4.76 for continuously allocated 2 vCPU/4 GB RAM/4 GB disk per 730-hour month [S6]; that is neither measured DeviceBridge capacity nor a complete service bill. Connection lifetime, provider requests, storage, egress, signing, support and acquisition remain material unknowns. Existing synthetic finance code and the runtime's 1–1,024 retained operation identities are separate concepts; journal capacity is not monthly billing.

Reverse or narrow the opportunity if manual upload/free tools adequately satisfy the selected need, no repeatable valuable workflow emerges, setup/support cannot be bounded, or a minor upstream change removes the advantage. Reject the proposed integration path if correct client/provider mapping is impossible, native confinement fails, or operation requires unauthorized privileges. Reuse may change if an inspected maintained implementation demonstrates better relevant correctness and cost.

Native handoff must carry exact commit/artifact hashes, OS/software/permission prerequisites, bounded script/commands, positive and negative expectations, redacted evidence and rollback instructions. Receipts need `source_revision`, `artifact_hash`, `environment`, `test_id`, `command`, `result`, `observed_at`, `evidence_path`, `blocker`. Use PASS/FAIL/BLOCKED; unresolved native/client/signing gates cannot become complete through compilation. Continue worthwhile Linux work without retrying the denied transfer or accessing the unavailable Mac.

## Sources

All external sources were inspected on 19 November 2026 unless explicitly labeled historical; vendor statements and user reports retain their respective limitations.

- **S1:** Desktop Commander [pricing](https://desktopcommander.app/pricing/) and [call-accounting terms](https://desktopcommander.app/help/account-billing/plans-and-tool-call-limits).
- **S2:** Public reports [#1054](https://github.com/wonderwhy-er/DesktopCommanderMCP/issues/1054), [#1068](https://github.com/wonderwhy-er/DesktopCommanderMCP/issues/1068), [#714](https://github.com/wonderwhy-er/DesktopCommanderMCP/issues/714); checked open, not independently reproduced or purchase evidence.
- **S3:** Historical [#652](https://github.com/wonderwhy-er/DesktopCommanderMCP/issues/652), closed 18 September; [PR #752](https://github.com/wonderwhy-er/DesktopCommanderMCP/pull/752), merged 23 September; state checked through live GitHub API.
- **S4:** Official [filesystem MCP README](https://github.com/modelcontextprotocol/servers/blob/main/src/filesystem/README.md); competing [Desktop Commander access-limit guidance](https://desktopcommander.app/help/security-privacy/use-safely-limit-access).
- **S5:** [Desktop Commander local MIT license](https://github.com/wonderwhy-er/DesktopCommanderMCP/blob/main/LICENSE), [hosted-service repository boundary](https://github.com/desktop-commander/remote-desktop-commander), [Go SDK current license notice](https://github.com/modelcontextprotocol/go-sdk/blob/main/LICENSE). Packaging must retain exact-version obligations.
- **S6:** [Agent37 cloud pricing](https://www.agent37.com/pricing), shared allocation rates, not throughput guarantees.
- **S7:** [Client safety-block guidance](https://desktopcommander.app/help/troubleshooting/tool-call-blocked-by-safety-checks); DeviceBridge cannot promise removal of external approval controls.
- **S8:** OpenAI [Secure MCP Tunnel documentation](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels.md), [pinned source](https://github.com/openai/tunnel-client/tree/cdb97579b5515ef975b57e6811c4def71b1471df): `docs/configuration.md`, `pkg/mcpclient/internal/roundtripper.go`, `static_headers.go`, `pkg/oauth/discovery_origin.go`.
- **S9:** Ryan Singer/Basecamp, [Shape Up: Set Boundaries](https://basecamp.com/shapeup/1.2-chapter-03), primary methodology; page undated.
- **S10:** Eric Ries, [Lean Startup methodology](https://theleanstartup.com/principles), primary methodology; page undated.
- **S11:** Teresa Torres, [Opportunity Solution Trees](https://www.producttalk.org/opportunity-solution-trees/), 6 December 2023, primary methodology.
- **S12:** Robert Mao, [Coding Agent Degradation: Cross-Vendor Field Notes](https://arcblock.afsd.io/en/articles/when-coding-agents-stop-finishing/), 29 October 2026; first-person, uncontrolled observations of excess investigation/review and incomplete latest-build acceptance.
- **S13:** Codex [#43103](https://github.com/openai/codex/issues/43103), 5 September, updated 7 October, and [#60674](https://github.com/openai/codex/issues/60674), 10 November; open first-person reports of repeated validation/compaction or premature stopping, not measured prevalence or established causes.
- **S14:** OpenAI [Cloud environments](https://learn.chatgpt.com/docs/environments/cloud-environments.md) and [remote connections](https://learn.chatgpt.com/docs/remote-connections.md), current official product documentation. Documented products and account-specific capabilities are distinct from tools actually exercised in this run.
