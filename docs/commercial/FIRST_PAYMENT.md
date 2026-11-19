# DeviceBridge: first-payment evidence and founder actions

> **Historical research — action instructions superseded on 18 November 2026.** The Autonomous Execution Amendment removes active customer engagement, sales/payment work and mandatory customer-action packets. Do not execute this document's outreach scripts, interview sequence, proposal/payment steps or 7-day/30-day schedules as current instructions. Retain its dated sources and conditional financial calculations as historical evidence; use [DEFERRED_COMMERCIAL_REVIEW.md](DEFERRED_COMMERCIAL_REVIEW.md) for current commercial questions and [issue #62](https://github.com/surya-gorla/devicebridge/issues/62) for engineering. Missing customer or payment evidence does not block independently executable engineering.

**Research date:** 18 November 2026, Asia/Kolkata.

**Verified development baseline:** `432d1abd98d3b0781602dcb5d4535048f5dca97c`.

**Status:** commercial proposals for review on `docs/first-payment-evidence-2026-11-18`; no approved paid availability, product pivot, permission expansion or customer rollout.

## Founder actions: start here

**The next commercial action is three short conversations about a current, costly workflow.** Start with relevant people you can reach. The public research leads below are alternatives, not qualified buyers or permission to advertise in their issue threads.

1. Ask what task last failed, what recovery required, what it cost, and whether the current native assistant or an existing connector now solves it. Ask before suggesting features.
2. If someone has an unresolved, valuable problem, agree one acceptance task: exact outcome, host/client, data, permissions and recovery expectations.
3. Ask engineering to demonstrate that task against the closest current substitute. Keep synthetic tests, actual integration and unresolved gaps distinct.
4. Only when demand and delivery readiness coexist, discuss a fixed-scope DeviceBridge pilot with a price, acceptance conditions and support cap. The discussion range below is a hypothesis, not a published offer.
5. Before invoicing, identify the legal seller, authorized payment recipient, applicable tax treatment and valid route for compensation to the founder. Personal cash remains **UNKNOWN** until those facts exist.

The strongest candidate to investigate is **one repeatable DeviceBridge workflow on one authorized machine**, with clear execution/result records and documented recovery. This is not ready for sale today. Two-client support is optional only if that buyer values it. Graphical desktop control remains after the initial release.

**This session:** customers contacted = 0; genuine buyer replies = 0; proposals requested = 0; accepted terms = 0; invoices = 0; verified payments = 0. These are observed session results, not a claim about every possible historical business transaction.

## 1. Ground truth and authority

The baseline contains local and synthetic MCP, permission, device-enrollment, paired-read and authentication/protocol work. Its demonstrated file workflow is restricted to disposable fixtures. These are engineering assets, not proof of a customer-ready remote product. See the [baseline README](https://github.com/surya-gorla/devicebridge/blob/432d1abd98d3b0781602dcb5d4535048f5dca97c/README.md), [enrolled-device read decision](https://github.com/surya-gorla/devicebridge/blob/432d1abd98d3b0781602dcb5d4535048f5dca97c/docs/adr/0009-enrolled-device-mcp-synthetic-read.md) and [loopback OAuth lab decision](https://github.com/surya-gorla/devicebridge/blob/432d1abd98d3b0781602dcb5d4535048f5dca97c/docs/adr/0014-loopback-oauth-mcp-jwt-lab.md).

Real identity-provider/account integration, signed Windows installation/update/rollback, durable job behavior and real authenticated MCP-client-to-Windows-device evidence remain release blockers. [The baseline AGENTS rules](https://github.com/surya-gorla/devicebridge/blob/432d1abd98d3b0781602dcb5d4535048f5dca97c/AGENTS.md) require those gates and other security, privacy, cost and authorized-pilot evidence before public or customer rollout. Passing component tests does not remove them.

| Classification | Statement |
| --- | --- |
| **CONFIRMED** | Near-term income must come from DeviceBridge. A product-tied setup/integration can qualify only when it is reusable as a DeviceBridge offering. |
| **CONFIRMED** | Read-only work is a milestone, not a permanent product limit. Broad host access remains an open product choice; researching it does not authorize enabling it. GUI is after the initial release. |
| **OPERATIONAL RESTRICTION** | Existing repository rules prohibit arbitrary shell execution in early milestones and require denied-by-default permissions. Follow them until a reviewed change is approved. |
| **HYPOTHESIS** | Buyers may pay for a particular workflow, recoverability, setup or support. Neither buyer segment, price nor exact sellable scope is confirmed. |
| **PROPOSED DECISION** | Validate a bounded workflow before building a generic paid gateway or committing to a larger architecture. |
| **UNKNOWN** | Current buyer urgency, willingness to pay, comparative reliability, delivery/support cost, legal revenue recipient and personal payout route. |

This document does not authorize outreach, payment collection, public deployment, paid infrastructure, customer-device use or broader host privileges. No such actions were performed by this commercial investigation.

## 2. Alternatives already available

Sources were inspected on 18 November 2026. Capabilities are public vendor claims, not hands-on validation. Advertised prices are category signals, not evidence of sales volume or willingness to pay DeviceBridge.

| Substitute | Current public offer | Decision implication | Primary source |
| --- | --- | --- | --- |
| Desktop Commander Remote | 10,000 calls/month free; $20/month plus applicable tax for unlimited calls and priority support. The local MCP server remains free and unlimited. | The old 4,000-free-calls hypothesis offers no evident advantage. A cheaper generic connector needs stronger support and cost evidence. | [Pricing](https://desktopcommander.app/pricing/), [plan details](https://desktopcommander.app/help/account-billing/plans-and-tool-call-limits) |
| EXZA Remote | 10,000 free calls/month; Premium advertises unlimited use subject to fair use. Its live paid price did not render and is UNKNOWN. | A second direct alternative competes on free access, pairing and permissions. | [Product](https://remote.exza.de/), [help](https://remote.exza.de/help) |
| MCP DeskManager | €9.99/30 days/1 PC; €24.99/90 days/2 PCs; €79.99/365 days/3 PCs; seven-day trial. Markets persistent terminals, previous file versions and background jobs. | Persistence and background execution are not unique features. | [Product and prices](https://protime.it/en/deskmanager/) |
| DeskMCP | Free open-source Windows policy gateway with a chosen workspace, permission profiles and OpenAI Tunnel setup. | A self-managed alternative merits technical inspection before rebuilding equivalent components. | [Repository](https://github.com/edmen12/deskmcp) |
| WinReach MCP | Public remote Windows PowerShell/file/desktop server; markets tokens, roles, command policies and HTTP transport. No paid service price verified here. | Another implementation to inspect before building a broad command surface. | [Repository](https://github.com/GhouI/winreach-mcp) |

Native OpenAI/Claude workflows and MCP Tasks create additional substitution pressure; see the [dated platform review](../competitive/PLATFORM_THREATS_2026-11-18.md). Feature availability depends on account, client, rollout and configuration.

### Closed issues must not become current competitive claims

- [DesktopCommanderMCP #811](https://github.com/wonderwhy-er/DesktopCommanderMCP/issues/811), opened 5 October, was closed 14 October. The maintainer reported stabilization of the October upstream incident and 0.3.0 reconnect/backoff improvements. Historical outages do not establish current reliability.
- [#715](https://github.com/wonderwhy-er/DesktopCommanderMCP/issues/715), opened 17 September, was closed 14 October. The maintainer says lazy-loading fixes shipped in 0.3.0. Earlier startup delays cannot be presented as a current benchmark.
- [#682](https://github.com/wonderwhy-er/DesktopCommanderMCP/issues/682), opened 6 September, was closed 6 November following tool-description cleanup. A minor upstream change can erase an apparent compatibility advantage.

The current connected Remote Desktop Commander tool surface also exposes background-call retrieval. Therefore “supports asynchronous work” is not a sufficient differentiation claim. The comparison must concern a useful completed job and measured failure/recovery behavior.

## 3. Candidate offers and rejection cases

All prices are **discovery hypotheses**, not quotes, commitments or advertised availability. None of these proposals determines the permanent permission model or initial-release scope.

| Candidate | Buyer/job and honest deliverable | Missing work and objections | Price/cost hypothesis | Disposition |
| --- | --- | --- | --- | --- |
| General low-price remote connector | Individual wanting file/command access through an AI client | Full release gates, validated differentiation and measured heavy-use/support costs. Generous free alternatives already exist. | ₹500–₹1,000/month to test only if a specific unmet job emerges; no supported margin estimate. | **DEFER.** Weak current case. |
| Fixed-scope DeviceBridge workflow pilot | Solo developer or small team losing time on one repeated task. One agreed non-GUI workflow, one authorized machine, setup/runbook, operation records, acceptance session and support cap. | Buyer must value the task; code must safely implement it; real integration/install/identity/recovery gates must pass. Existing native tools, CI, SSH or scripts may be adequate. | ₹7,500–₹15,000 once, discussed after understanding value; prefer payment after agreed acceptance. Custom work/support can erase contribution. | **VALIDATE FIRST; NOT READY.** Strongest current question to ask. |
| Reusable DeviceBridge setup/integration kit | Small technical team wanting a controlled installation and repeatable workflow. Versioned DeviceBridge configuration/component, install/rollback/revocation steps and handover. | Same readiness gates; repeatable support required. Selling generic help with a competitor does not qualify. “Setup” is not a shortcut around unsafe installation. | ₹5,000–₹10,000 once; optional support pricing only after measuring actual burden. | **SECONDARY HYPOTHESIS; NOT READY.** |
| Founding-customer commitment | Buyer naming a future workflow and acceptable wait. Accurate pre-release specification and milestones; nonbinding interest first. | Demonstrable delivery path, truthful status, clear refund/delivery terms and authorized recipient. A refundable deposit remains subject to obligations. | ₹1,000–₹3,000 hypothetical deposit; not personal cash or proof of sustainable economics. | **DEFER COLLECTION.** Nonbinding interest can inform work. |

An offline DeviceBridge compatibility/recovery test pack could be technically easier to deliver than remote access, but would likely target connector builders rather than the observed end-user leads. No buyer evidence supports that segment yet. Do not build or relabel generic consulting as that product merely to claim a faster revenue path.

### What would reject the pilot hypothesis?

Reject or narrow it if the buyer's current substitute completes the same acceptance task adequately; the problem is only an outdated version; switching adds more friction than it removes; cross-client portability has no practical value; the useful work becomes bespoke development; or acceptable pricing cannot cover delivery and support. Reject any promise of universally known outcomes or exactly-once arbitrary-command effects. A crash can leave an unknown outcome that must be represented honestly.

## 4. Public research leads, pain and draft contact

**No messages were sent.** Each handle identifies public evidence of a possible problem, not verified identity, purchase authority or demand. Several reports were drafted through AI connectors; they are not customer interviews. Use appropriate voluntary contact channels rather than unsolicited pitches in another project's bug tracker. First check whether the problem survives current updates.

No population failure rate, market size, conversion rate or willingness-to-pay estimate can be inferred from this self-selected sample.

### MounesHudifa — execution outcome unclear

[Remote issue #72](https://github.com/desktop-commander/remote-desktop-commander/issues/72), 24 October 2026, reports an internal-error response without an attributable process ID, call ID or result receipt. The exact failure boundary is unproven. Hosted dispatch, local execution and logging can each matter. This supports investigating operation identity and honest terminal/unknown states, not claiming a reproduced competitor defect.

Draft: “I'm researching DeviceBridge, a pre-release remote-computer tool. Your report about an operation with no attributable receipt raises the question we're testing: how do you decide whether to continue when execution is uncertain? If this still costs you time, would you be open to a short discussion? We don't yet have a production fix to offer.”

### SL-Bora — long-run recovery observations

The 23 October follow-up in [Remote issue #24](https://github.com/desktop-commander/remote-desktop-commander/issues/24) reports 60 offline/online cycles over 90.73 hours on 0.3.0. This is log-derived state, not an independently measured failure rate for actual commands. The same thread contains differing earlier results. Root cause and current severity remain unproven. This person may prefer contributing to the existing tool over switching.

Draft: “Your long-run report separates reconnect events from actual command failures, which is the distinction we're trying to measure. Did interruptions still block a valuable task after later updates, and what recovery effort remained? DeviceBridge is pre-release; I'd value a short workflow interview, with no request to install anything.”

### rhodusjim-gif — Windows reconnection and protection

[Local issue #959](https://github.com/wonderwhy-er/DesktopCommanderMCP/issues/959), 28 October, asks about reconnection while keeping Smart App Control enabled and about signed installation. Windows policy and publisher packaging both affect this. DeviceBridge also lacks signed distribution, and a competitor packaging improvement could remove the opening.

Draft: “I saw your question about reconnecting while keeping Smart App Control enabled. Did you find a supported solution, and what work was blocked? We're evaluating that setup problem for a pre-release DeviceBridge offering; we're not asking you to disable protection or test an unsigned agent.”

### DarthToe — device status versus actual execution

The 2 November 0.3.1 comment in [local issue #798](https://github.com/wonderwhy-er/DesktopCommanderMCP/issues/798) distinguishes status-write failures from commands that sometimes still succeed. It explicitly notes that its cause may differ from the original report. Useful measurement would distinguish pairing, connectivity, executable readiness and completed work; a confusing label alone may not justify payment.

Draft: “Your November report distinguishes stale device status from commands that still work. Does that mismatch cause lost work or mainly confusing status? I'm researching a pre-release DeviceBridge workflow and would like to understand the human recovery steps before proposing a feature.”

### JesperLive — long-job timeout and handle recovery

[Local issue #447](https://github.com/wonderwhy-er/DesktopCommanderMCP/issues/447), opened 27 April, and later September comments concern timeout, handle and output recovery on older versions. Caller/transport deadlines, process lifetime and output retention are distinct. Current background-call tools may already resolve much of the problem; early handles and retained results are existing approaches to compare.

Draft: “You reported the difference between a requested timeout and the outer transport limit. Has current background-call handling solved your workflow, or do you still lose track of a running job? We're testing whether any meaningful gap remains before building a DeviceBridge pilot.”

### iwallplace — predictable startup

[Local issue #655](https://github.com/wonderwhy-er/DesktopCommanderMCP/issues/655), 25 August, describes package launch/install delays and links a proposed pinning fix. Packaging, dependency loading and client startup policies can contribute. This technically capable author is a weak paid-onboarding hypothesis unless an unresolved, recurring need remains.

Draft: “Your launch-version issue has a concrete proposed fix. Is startup resolved for your current setup? We're evaluating a repeatable DeviceBridge onboarding package, and an answer that existing tools already solve this would be just as useful as another failure report.”

## 5. Discovery, acceptance and proposed terms

### Discovery questions

1. What task were you actually trying to finish, on which machine and AI client? When did it last fail on the current version?
2. Walk through the incident. What was lost: time, a deadline, output, or confidence about whether a command executed?
3. How often did it occur within a stated observation window? Can you show a harmless example or redacted evidence?
4. What workaround do you use now, and what does it cost? Have you tried the current nearest alternatives?
5. Is browser/phone access essential, or would a local assistant, CI, SSH or a script suffice? Does switching AI clients actually matter?
6. What authority does the task require? Would a dedicated machine or selected project work, and what would make you refuse installation?
7. What demonstrated result would justify switching? Who approves spending? After a successful demonstration, would you request a written pilot proposal at ₹7,500–₹15,000 or an equivalent locally agreed price, and what must that price cover?
8. May we follow up with an accurate demo and limitations? This interview needs no tokens, device access or installation.

A stated budget is a preference signal, not an order. Do not infer permission to access a device from agreement to an interview.

### Acceptance specification to agree with a buyer

- Define one task, one machine, client/OS versions, exact data/paths, result artifact and permission mode. Two-client operation is optional only when the buyer values it.
- Demonstrate the actual promised operation through the intended client and enrolled device. Fixture reads cannot substitute for executing or writing when that is the promised outcome.
- Demonstrate pairing, owner consent, revocation, supported installation and recovery without weakening OS protection. Existing release gates still apply.
- Agree a bounded normal-operation sample and interruption drill in a disposable project. Record success, failure, cancellation requested, actual cancellation and unknown outcomes separately. Never silently replay potentially executed work.
- State retention/output limits, host sleep/offline behavior, manual recovery steps and support cap. Do not promise zero failures, exactly-once arbitrary side effects or security certification.

### Conditional proposal draft

> DeviceBridge is pre-release. We propose to evaluate [one workflow] on [one authorized machine/client/OS], with [defined data and permissions]. Before a paid commitment, we will demonstrate the named acceptance steps and disclose unresolved limitations. The proposed fee is [agreed price], covering setup, the agreed result, written recovery/revocation instructions and [support cap]. It excludes other workflows and graphical desktop control. No production or customer data is needed for the initial acceptance exercise. Delivery starts only after the agreed safety and compatibility gates pass. If they do not pass, we do not present the offering as available or collect a nonrefundable fee. The final agreement must identify seller, taxes, payment timing, acceptance, refund/cancellation conditions and support responsibilities.

This is negotiation preparation, not legally approved terms. Recommend payment after agreed acceptance for the first narrow pilot. Any later deposit needs accurate delivery/refund conditions and cash held against remaining obligations. Neither an invoice nor a deposit is evidence of completed fulfillment or money personally available to the founder.

## 6. First-payment dependencies and timing

| Dependency | Current status | Next observable evidence |
| --- | --- | --- |
| DeviceBridge-native income mission and later GUI | **VERIFIED** founder intent | Preserve them in product decisions. |
| Users report recoverability/setup friction | **VERIFIED as public reports** | A prospect confirms a current repeated loss; reproduce the relevant technical condition where permitted. |
| Someone will pay for this outcome | **HYPOTHESIS** | Buyer explains workaround cost, budget/authority and requests a scoped proposal. |
| DeviceBridge improves the outcome | **HYPOTHESIS** | Fair comparison on the same task against the current nearest substitute. |
| Code safely fulfills the workflow | **NOT READY** | Actual client/device acceptance plus the repository's required release evidence. |
| Windows distribution works with protection intact | **NOT READY** | Signed installation/update/rollback and supported-machine evidence. |
| Founder reaches interview participants | **HUMAN-ONLY** | Actual replies/interviews logged. |
| Seller, payment recipient and founder payout route | **UNKNOWN; HUMAN-ONLY** | Confirmed seller/recipient and valid compensation/distribution route before invoicing. |
| Buyer accepts and pays | **HUMAN-ONLY** | Accepted written scope and verified settlement through the authorized recipient. |

The commercial bottleneck is real buyer evidence. The delivery bottleneck is actual readiness. Small, reusable safety/correctness fixes can progress independently; unavailable interviews do not justify building an unvalidated general platform.

The clock starts at the founder's first real commercial action:

- **0–7 days:** seek 3–5 genuine conversations, a ranked workflow and possibly a nonbinding request. A paid working remote-access pilot is not presently substantiated.
- **8–30 days:** payment is plausible only if a buyer requests the scoped result, the technical gates pass, acceptance succeeds and seller/terms are settled. This is not an engineering timeline or conversion forecast.
- **Beyond 30 days:** plausible if identity, Windows distribution, reliable execution or buyer access takes longer. More code alone does not establish demand.

**A first-payment forecast within 30 days is not currently justified.** This is an evidence limit, not proof that DeviceBridge cannot earn money.

## 7. Cash, economic contribution and founder income

Actual settled receipts were not verified. For a future offer, distinguish gross customer payment, collected tax, refunds/chargebacks, cash expenses, reserves, founder effort and the legal right to receive the remainder. Business tax and founder tax are separate unknowns. Do not assume VantageWave owns DeviceBridge or that a stake in another company grants rights here.

The following are illustrative budgets, not quoted processor fees, statutory reserves or measured margins. Prices exclude any collected tax **T**, whose applicability/rate is UNKNOWN. If a customer pays price + T, separate T before analyzing service contribution. Actual processing fees may depend on the gross amount, country, currency and payment method; use the real fee when known.

| Scenario | ₹7,500 workflow pilot | ₹10,000 setup |
| --- | ---: | ---: |
| Service payment, excluding collected tax | ₹7,500 | ₹10,000 |
| Assumed processing expense | −₹225 | −₹300 |
| Assumed infrastructure expense | −₹300 | −₹500 |
| Assumed actual external delivery/support expense, excluding founder labor | −₹750 | −₹1,000 |
| **Operating contribution before founder labor, business tax and other costs** | **₹6,225** | **₹8,200** |
| Reserve against unresolved obligations | −₹1,500 | −₹2,000 |
| **Cash after reserve, still before business tax, other obligations and payout** | **₹4,725** | **₹6,200** |
| Founder effort at assumed ₹500/hour: 6h pilot / 8h setup | −₹3,000 | −₹4,000 |
| **Economic contribution before tax/other costs, using operating contribution above** | **₹3,225** | **₹4,200** |
| Heavier effort: 14h pilot / 16h setup | −₹7,000 | −₹8,000 |
| **Economic contribution in heavier case** | **−₹775** | **₹200** |
| **Founder personal cash** | **UNKNOWN** | **UNKNOWN** |

Rows for labor sensitivity start from operating contribution, not reserve-adjusted cash. A reserve restricts liquidity; it is not automatically an expense. If support money is an unspent budget, treat it as another reserve until an expense occurs. If founder compensation is already included as a cash expense, do not subtract the same labor again. Acquisition effort, unexpected costs and taxes are still omitted here. Releasing a reserve later is conditional, not guaranteed income.

The cash waterfall is: **verified buyer settlement → refunds/chargebacks and required reserves → collected taxes → payment fees and delivery/operating obligations → legal seller's remainder → valid compensation/distribution route and timing → founder cash, if supported**. In calculations, avoid deducting the same expense or reserve twice. The founder must identify the legal seller and authorized recipient before invoicing; no invented tax rate or distribution entitlement fills that gap.

## 8. Seven-day founder sequence and 30-day checkpoint

These are suggested founder actions after the first real contact, not scheduled autonomous work or a delivery promise.

| Day | Action | Observable pass/fail signal |
| --- | --- | --- |
| 1 | Send up to five individualized interview invitations through appropriate channels. | Actual sends/replies recorded; no assumed conversion. |
| 2 | Hold initial conversations; establish current versions and existing workaround before suggesting features. | A recent, specific problem with a meaningful consequence, or evidence it is resolved. |
| 3 | Aim for roughly three conversations if people respond; compare substitutes. | Repeated unmet job across separate people, or adequate existing solutions. |
| 4 | With an interested person, define at most one acceptance task. | They agree the exact result would be useful; compliments alone do not count. |
| 5 | Review actual engineering readiness; show a disposable-environment demo only if ready. | Honest distinction between synthetic tests, real integration and gaps. |
| 6 | If demand and readiness coexist, send a scoped proposal with price and support limit. Otherwise update honestly. | A genuine proposal request, explicit objection or no interest. |
| 7 | Review response evidence, delivery estimate and support exposure. | Choose CONTINUE, NARROW, CHANGE or DEFER with a named next decision. Collect payment only under agreed gates/acceptance and authorized terms. |

No reply can reflect a poor contact channel or sample. It neither proves no market nor justifies unlimited engineering.

### Day 30: continue, change or stop this offer

These are proposed operating thresholds, not statistical market proof:

- **CONTINUE** with an actual accepted/paid pilot or specific scoped proposal requests, credible readiness and delivery/support records supporting positive contribution. A proposal request remains weaker evidence than payment and fulfillment.
- **NARROW** when one repeated job has urgency and broader features do not affect value. Propose material scope/permission changes for review rather than silently revising founder intent.
- **CHANGE OFFER** when credible interviews show value but a repeated price, trust, setup or ownership objection blocks it. Identify the objection and test the smallest change.
- **DEFER/STOP THIS OFFER** when 8–10 relevant conversations show no meaningful urgency or budget, current substitutes suffice, readiness work is disproportionate, or support makes contribution negative. This does not establish that the entire DeviceBridge mission is impossible.
- If the conversations never occurred, demand is **UNKNOWN**. Decide whether one small access-to-buyers experiment is worth doing; do not describe missing evidence as rejection or substitute more engineering for customer contact.

## 9. Residual uncertainty and review disposition

The strongest evidence supports asking about specific recovery/setup problems. It does not support a generic “cheaper and more reliable” claim. Existing competitors have shipped fixes; protocols and native platforms can reduce friction further. The first useful comparison concerns an actual buyer's outcome, not a list of tools.

This record preserves DeviceBridge-native income, broader product options, post-release GUI and current operational restrictions. It proposes no outreach or rollout authority. The decisive unknowns remain a buyer's current valuable task, a demonstrated advantage, safe delivery, support economics and the founder's valid cash route. The next decision should use those facts, not another round of broad market searching.
