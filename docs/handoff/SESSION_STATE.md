# DeviceBridge — current handoff

**Updated:** 19 November 2026, Asia/Calcutta, for the founder's Decide, Validate, Then Build v2 execution. **Execution rule:** continue the highest-value unblocked engineering/research task; active customer engagement, sales and payments are excluded. Technical release readiness and commercial claims remain separate from component progress.

## Start here

Read [founder intent and full responsibilities](../product/FOUNDER_INTENT.md), live `development` [AGENTS.md](https://github.com/surya-gorla/devicebridge/blob/development/AGENTS.md), and the canonical [engineering queue, issue #62](https://github.com/surya-gorla/devicebridge/issues/62), including its linked issues/PRs and latest evidence. Reconcile current source and queue state before execution. Reuse valid prior evidence; do not restart discovery or create a second queue file.

The CEO/CTO/CFO, competitor/source-reuse, security, distributed-systems, performance, QA, release, platform/licensing and skeptical-review responsibilities remain active. The DeviceBridge-native income objective, open permission/language choices and post-initial-release GUI timing remain intact. Current read/list behavior is a milestone, not the permanent product. No Mac access or OS-security weakening is permitted.

Commercial questions now belong in [DEFERRED_COMMERCIAL_REVIEW.md](../commercial/DEFERRED_COMMERCIAL_REVIEW.md). Its eight-field records preserve dated research, alternatives, economics and reversal criteria. No customer interview, buyer reply or payment is a prerequisite for independently executable engineering. The old [FIRST_PAYMENT.md](../commercial/FIRST_PAYMENT.md) is historical research; its action packet, scripts and payment/discovery schedules are superseded.

## Current v2 decision and continuation

The [provisional first-release decision](../product/FIRST_RELEASE_DECISION_V1_2026-11-19.md) selects a reusable approved project-evidence handoff, with a narrow remote job workflow as a conditional fallback. The [retained-request guide](../runtime/RETAINED_REQUEST_WORKFLOW.md) documents the implemented prepare → separate owner approval → submit → status journey. The [19 November validation record](../release/RETAINED_REQUEST_VALIDATION_2026-11-19.md) and its machine-readable receipt are authoritative for this run's exact source, artifacts, executed checks, corrected failures and pending gates. [The native acceptance contract](RETAINED_REQUEST_ACCEPTANCE_2026-11-19.md) supplies the bounded source-bound commands and expected positive/negative results.

The current private profile is not an implemented remote ChatGPT integration. The tunnel-contract experiment preserved its exact resource/audience and forwarding checks; real provider/account policy, separate approval delivery, changed-source Windows execution and signing remain acceptance gates. The previous source-transfer rejection has not been bypassed and the Mac remains unavailable. Read issue #62 before selecting the next task; no separate queue is created here.

Scratch content from the previous execution was absent. This run restored all 467 source blobs with Git-object checks through the authorized GitHub connector; ordinary authenticated clone was unavailable. Consequential source and evidence are preserved in the existing aggregate draft PR #61. There is no verified indefinite background worker.

The sections below retain **18 November historical observations**. Their source pins, native passes and missing-component descriptions must not be treated as current results or used to overwrite the v2 receipt.

## Published repository snapshot and persistence

These are observations fetched/read during the 18 November documentation reconciliation, not permanent branch states.

| Item | Recorded source/state |
| --- | --- |
| Live development | `7ac4162c10e2437f12b811835cd4b5ffeef26531`, tree `6e1c8d71454d5e97a0d7545f0bc29fd7c72926e2`; latest focused merge is [#60](https://github.com/surya-gorla/devicebridge/pull/60). |
| Live instructions | `AGENTS.md` blob `7c90cf5349383515217cb6e0da27227bf4a705c0`; no nested `AGENTS.md` exists in the inspected local snapshot. [Narrow proposed clarifications](../product/FOUNDER_INTENT.md#proposed-narrow-agents-clarifications--review-required-not-applied-here) are documentation proposals, not silent rules edits. |
| Published private-candidate head | [#61](https://github.com/surya-gorla/devicebridge/pull/61) was open/draft at `5b9db926bbe71f3c28b4b79f3ca2bb11992e70e1`; its recorded tree `3218ceb4c1c9464958ffa958a938efd0cf9b16ed` matches local snapshot `5900acd4a014f2f2899f4bb96d8d30a4af28d290`. |
| Historical build/native source | `cfe257da471136b29a2dce10ee5d05f5d79b4f3c`, tree `3d38d319d0409c668a6ff8fae5e56e7d5ec663bd`. Later documentation and evidence do not change that artifact/test pin. Reverify changed code and environment rather than treating this as the current production baseline. |
| Protected-key review | [#56](https://github.com/surya-gorla/devicebridge/pull/56) was open/draft at `ebe7fdd622dcde8c5a8de95cd745abf03d04c4d2`. Its earlier compiler-block observation is distinct from later native passes at the integrated source. |
| Authoritative engineering state | [Issue #62](https://github.com/surya-gorla/devicebridge/issues/62) and linked existing issues/PRs hold dependencies, states, acceptance, verification and next actions. This handoff is a navigation/evidence record, not a parallel task queue. |

The [earlier validation record](../release/VALIDATION_2026-11-18.md) preserves exact Linux commands, published/local source mapping, test counts, scan qualifications and unsigned artifact hashes. Its original native-block language is historical and must be read with the later issue evidence below; it cannot justify saying the compiler is still unavailable.

## Later native evidence — reported source-specific results

The [native update in issue #62](https://github.com/surya-gorla/devicebridge/issues/62#issuecomment-6963304234), posted `2026-11-17T22:50:36Z` (18 November IST), records an isolated Windows checkout at `cfe257da...`, Go 1.27.4 and disposable fixtures. This documentation pass read that record; it did **not** execute or independently repeat native tests.

| Observation in that report | Correct interpretation |
| --- | --- |
| `go tool compile -V=full` passed; prior compiler block was no longer observed | Native Go execution was available for that run. The validation agent reported no security-policy change. Recheck the actual environment when native work is needed. |
| 7 keycustody + 4 owner-CLI + 1 protected-handle/WSS top-level Windows tests passed | Native component fixture evidence at the stated source, including DPAPI, ACL/hardlink/junction, binding/pin, owner-grant and protected TLS cases. It is not production account linking or an installed remote service. |
| Full Windows Go suite: 21 tested packages passed, 1 failed; 10 had no tests | `internal/agent` failed `TestReadAndTraverseProtection`: a slash-rooted input was denied by `os.Root`, but the returned error did not satisfy `errors.Is(err, ErrUnsafePath)`. This is a cross-platform error-contract failure, not a demonstrated path-escape read. The full suite was not green. |
| Native vet/module verification and 10 release safety tests passed | Preserve these scoped outcomes; they do not erase the failing Go package or establish signed release acceptance. |
| Two Windows builds produced identical ZIPs within Windows; both PE hashes matched Linux-built PE hashes | Cross-host package reproducibility remained incomplete: ZIP and manifest digests differed. The report traced differences to Git archive line endings and platform-dependent path ordering. Treat the proposed corrections as hypotheses until reviewed fixes and new cross-host evidence exist. |
| `candidate.py verify` passed 23 files; both executables returned `NotSigned` | Native integrity checking was exercised, but actual publisher-signature acceptance, signed installation/update/rollback and customer release were not established. |

The first engineering work indicated by this evidence is the unsafe-path error contract and release normalization, followed by supported runtime/lifecycle integration and release work. Their live order, owners, acceptance and state belong in issue #62; critical new findings can change the order. No customer conversation or commercial artifact is required to begin those tasks.

## Existing component evidence and unfinished technical outcome

- The maintained-provider experiment passed **23 checks** on Go 1.27.4 in Linux with verified loopback HTTPS/WSS, code/S256 PKCE, resource/consent checks, opaque introspection/revocation, enrolled-device proof and separate owner permission. The provider development login still selects a fixture identity and the token is handed manually to the official MCP test client. Real credentials/MFA/tenant policy and intended-client account linking remain separate. [Method/results](../../experiments/identity/oidc-provider/README.md).
- Account/device/operation authority, retained replay/revocation history and bounded durable metadata are separate barriers. Original-expiry/device-revocation checks remain necessary; provider introspection is per incoming request and does not continuously cancel already executing work. Unknown outcomes remain unknown; duplicate metadata does not authorize content replay. Old valid database rollback and arbitrary in-place tampering are not proven defenses. [MCP boundary](../adr/0017-authenticated-device-mcp.md), [operation semantics](../adr/0016-durable-operations.md).
- Protected owner/device handles and deliberate fixture approval exist. Current-user DPAPI is not TPM custody or protection from same-user malware/administrators. The owner signing key stays outside the broker. [Custody](../adr/0018-windows-key-custody.md), [CLI](../mvp/windows-protected-owner-cli.md).
- The private bundle contains a local `device-agent` read/list preview and `devicectl`. Neither composes production login, network enrollment, authenticated broker/WSS execution, approval delivery and a supported installed service. Verified literal-loopback WSS does not implement public certificate lifecycle, reconnect/backoff or complete process/session recovery. [TLS](../adr/0019-loopback-enrolled-device-tls.md), [candidate workflow](../release/PRIVATE_WINDOWS_CANDIDATES.md).
- The existing scan and benchmark records retain their original source/database/profile/environment limits. Zero known scan findings is not proof of custom authorization correctness; synthetic throughput is not remote capacity or unit economics. [Supply-chain report](../release/SUPPLY_CHAIN_2026-11-18.md).

[Technical acceptance](../commercial/LAUNCH_ACCEPTANCE_2026-11-18.md) defines evidence needed for the actual supported client → authenticated account → enrolled Windows device → explicit permission → bounded operation → verified result/durable-outcome flow. A signing credential or production account can block its specific acceptance step while configuration, installer/recovery, tests, secure lifecycle and bounded performance work continue independently. No public/customer deployment or new paid service is authorized by these documents.

## Commercial boundary and continuation

Do not contact prospects/customers, hold interviews/meetings/sales calls, negotiate, commit sales/contracts, invoice, handle payments/financial transactions, manage customer relationships or advertise unfinished availability. Do not regenerate a mandatory customer-action packet. Continue public competitor/pricing/platform research, source/licensing work, differentiation analysis, conditional financial models and synthetic metering when they can change a material decision. Founder personal cash remains **UNKNOWN**; this limits income claims, not the engineering queue.

After a task completes or reaches a genuine specific blocker, select the next valuable unblocked task. Classify failures and change method after repeated identical unsuccessful attempts without new evidence; do not disable security, weaken assertions or repeat low-value reviews. Record source, tests/failures and next executable action in the existing queue. Stop only for genuine authority/resource/tool/session limits, unacceptable risk or negligible remaining expected value after considering alternatives. Do not claim background continuation without a supported execution mechanism.

## Historical authority records

An earlier private Git-bundle transfer was rejected by automatic approval review; its exact partial file was removed without decoding/importing or pushing that bundle. Source persistence used the authorized GitHub repository. The later native report separately records a fresh isolated checkout; the earlier rejection must not be turned into a permanent claim that all authorized native work is impossible. [Original sanitized record](../../experiments/launch/2026-11-18/native-windows.json).

The former [first-payment research](../commercial/FIRST_PAYMENT.md), original `432d1abd...` baseline and stored Mac evidence remain dated historical records. Their customer-action instructions and obsolete missing-component/native-block assumptions do not control this execution. The current amendment preserves the original engineering/research mission and security boundaries; it excludes active commercial work and directs autonomous continuation.
