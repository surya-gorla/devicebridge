# DeviceBridge — current handoff

**Updated:** 18 November 2026 (Asia/Kolkata). **Status:** verified research and draft fixes; no customer-ready remote product or revenue claim.

## Start here

Read [founder intent](../product/FOUNDER_INTENT.md), the root `AGENTS.md` on the live `development` branch, and [the founder action packet](../commercial/FIRST_PAYMENT.md). Near-term income must come from DeviceBridge. Read-only tests are milestones; initial paid scope, architecture and pricing are unconfirmed. Broad host access is a product option to assess, not permission to enable it. GUI is after the initial release. The Mac remains forbidden.

**Best current commercial hypothesis:** one useful repeatable workflow, on one consenting machine, with accurate execution/result records, setup and recovery instructions, and bounded support. It is **NOT READY** and not validated demand. Generic cheap access faces 10,000-free-call competitors and native-platform substitutes. Three actual workflow conversations are the highest-value missing commercial action; code work cannot supply buyer replies.

This session contacted **0** customers, received **0** replies and verified **0** payments. No invoice, payment, deployment, paid infrastructure or personal-device access occurred. Legal seller, payment recipient, taxes and founder payout route are **UNKNOWN**. A first-payment forecast within 30 days is not justified by current evidence.

## Exact repository state

At verification, `development` is `432d1abd98d3b0781602dcb5d4535048f5dca97c`; `main` is `7964fe041da3add616138ef42e13c88fb47b3be7`. Both remain unchanged. #48 and #51 are merged. No PR was open when this session began.

| Work | Durable branch / commit | Review status |
| --- | --- | --- |
| Queued-cancellation fix | `fix/pairedlink-cancelled-writer` / `064b70e138aa4631e2f8ecded69f7c8ded7de275` | [PR #52](https://github.com/surya-gorla/devicebridge/pull/52), DRAFT, not merged |
| Linux FIFO rejection | `fix/linux-workspace-fifo` / `d3566d89523ca3b5562964bd1eb0a4f91d87eadb` | [PR #53](https://github.com/surya-gorla/devicebridge/pull/53), DRAFT, not merged |
| Intent, commercial packet, current competition/platform evidence and reproducible session record | `docs/first-payment-evidence-2026-11-18` | This review branch; proposed decisions, not approved product changes |

The two code worktrees were synchronized to their exact GitHub commits and are clean. A disposable combined worktree contains both patches for integration testing, not a release branch. External competitor checkouts/compiler caches are disposable and are not vendored. No real credentials or personal computer paths were committed.

## What is actually implemented

- Official Go MCP SDK local file workflow with a developer token, scoped to a chosen test workspace.
- Enrolled-device key proof, durable revocation and separate one-use owner-signed permission checks in local/synthetic integrations.
- A full official-MCP-to-enrolled-synthetic-device read in disposable fixtures, using a fake account-verifier seam.
- A separate single HTTP JWT guard and modern MCP status handshake over loopback TLS using synthetic signed tokens. It is not the real OAuth-to-file-operation path.
- Python/SQLite reference credit reservations, dispatch/unknown/settlement rules and canonical operation fingerprints, not integrated billing or durable device jobs.
- Legacy Go/Rust synthetic gateway/broker assets and historical performance reports. Their microbenchmarks do not decide the final language or hosting fleet.

[Architecture and permission alternatives](../architecture/README.md) make the remaining choices explicit. No arbitrary shell or GUI capability was enabled in this session.

## What changed and what passed

Two missing negative cases were reproduced before fixes. PR #52 makes waiting for a device writer cancellable while preserving expiry/revocation checks. PR #53 rejects direct/symlinked Linux FIFOs without waiting for a writer, preserving `os.Root` containment. They do not solve durable job outcomes or prove production readiness.

Fresh baseline and combined-candidate Go race suites passed: **18 tested packages**, with nine more packages containing no tests. Vet and module verification passed. **48 Python tests** passed. The historical evidence archive verified **113 artifacts / 80,883 bytes**. Windows agent tests **cross-compiled only**; Rust and native Windows tests were not run this session. All detailed commands, failed probes, manifests and limits are in [the verification report](../../benchmarks/reports/verification-2026-11-18.md).

The portable WinReach probe reproduced two source behaviors with a mocked child transport: per-call output bound lost, and a fragmented exit-7 marker reported as zero. No PowerShell/Windows product was run. Existing Nov17 Desktop Commander/DeskMCP tests were not rebranded as new executions. [Current reuse decisions](../competitive/DECISION_REVIEW_2026-11-18.md).

## Decisions, disagreements and corrections

- **KEEP** tested existing assets provisionally; no equivalent-workload case for a Rust/Go rewrite or new broker.
- **ADAPT** selected competitor readiness/reconnect and failure-state tests. **REJECT** importing WinReach's parser unchanged or assuming public client code includes a proprietary hosted broker.
- **DEFER** general subscription launch, deposits, GUI implementation and provider deployment.
- Corrected Desktop Commander logging criticism: console payloads and sanitized persisted remote logs are separate paths.
- Rejected the stronger hypothesis that every cancelled queued request disconnects the socket. Only the demonstrated queue/error behavior is claimed.
- Corrected financial reporting: an unspent reserve limits cash; it is not automatically an expense. Cross-client support is optional when a buyer values it.

## Exact next actions

1. Review the focused draft PRs against their recorded test evidence. Merge only through the project's review workflow; a merge would accept component fixes, not launch a product. The branches touch distinct implementation paths and were tested together.
2. Founder: seek three current workflow conversations using the individualized drafts and discovery script. Record actual responses, existing substitutes, budget/authority and the acceptance task. No interview grants device access.
3. If a meaningful unmet task emerges, compare it fairly against current native/third-party alternatives. Choose the smallest DeviceBridge capability that changes that buyer's result, and document any necessary permission-policy change for review.
4. Close the applicable real-identity, signed Windows delivery, key custody/revocation, durable outcome, diagnostic/support and client interoperability gates for that task. Use the authorized Windows device only when native behavior needs testing; do not weaken protection.
5. Before invoicing, resolve the legal seller, recipient, tax/terms and valid compensation route. Follow the seven-day sequence and day-30 continue/narrow/change/defer/stop criteria in the commercial packet. No future actions were scheduled or executed.

The current human bottleneck is buyer evidence. The separate technical bottleneck is real safe delivery. Further generic benchmarking or speculative architecture expansion would not presently resolve either.

## Historical record

The prior Mac-to-Windows handoff remains available in [the baseline version of this file](https://github.com/surya-gorla/devicebridge/blob/432d1abd98d3b0781602dcb5d4535048f5dca97c/docs/handoff/SESSION_STATE.md). Historical raw evidence remains under `benchmarks/evidence/mac-2026-11-14/`; this session verified its stored hashes without accessing the Mac. Older issues/benchmark documents with Mac instructions, fixed free-tier assumptions or missing-primitives statements must be read with their date and the current founder intent.
