# Verified baseline, fixes and limitations — 18 November 2026

Date is Asia/Kolkata. This report records source inspection, executed tests and draft changes. It is not production, native Windows, payment or customer acceptance.

## Baseline and access

- Live private repository: `surya-gorla/devicebridge`; `development` was `432d1abd98d3b0781602dcb5d4535048f5dca97c`. `main` was `7964fe041da3add616138ef42e13c88fb47b3be7`. Neither branch was changed by this session.
- GitHub read/write capability was verified. The initial direct private Git fetch lacked credentials; the connected GitHub interface supplied all 264 blobs. Every blob hash, the complete tree `39cb0473b51f5af1a7a0f43e78a9f2165fd2f10d`, and the reconstructed original commit were verified before testing. The resulting baseline checkout was clean.
- Root `AGENTS.md` was read on development; no nested AGENTS files were present in its complete tree. Recent merged PRs through #51 were inspected; #48 and #51 are merged, and there were no open PRs at session start. Open issues #2, #3, #4, #5, #8, #9, #17 and #18 were inspected as historical tasks, not assumed current facts.
- Sandbox: Linux amd64, kernel `6.18.57-x86_64`, Python 3.12.14, Node v24.22.1. No usable Go/Rust compiler initially. Official Go 1.25.14 was downloaded into the sandbox and verified against official SHA-256 `a21ae5633a269bcd7e90cf767e48225633795e99d831742cbf3397064fee7712` before use. [Official download metadata](https://go.dev/dl/?mode=json&include=all).
- `GOMAXPROCS=2`, `GOTOOLCHAIN=local`; root runs used `GOMEMLIMIT=512MiB`, a **soft** runtime setting. These are bounded correctness tests, not cgroup-limited capacity benchmarks. Dependencies remained pinned and `go mod verify` succeeded.
- Remote Desktop Commander actions were available in the tool inventory but were not invoked. No Mac or Windows device, real user files, credentials, customer accounts, paid infrastructure or public service was used.

## Executed checks

| Source / check | Result | Interpretation |
| --- | --- | --- |
| Original baseline: `go test -race -count=1 -p=2 ./...` | PASS; 18 tested packages, 9 packages without tests | Existing tests passed despite the subsequently reproduced missing cases. 96.279 s wall time included dependency download/build; not a performance result. |
| Baseline `go vet ./...`; `go mod verify` | PASS | Static checks and pinned module integrity only. |
| New diagnostic against exact baseline | Expected FAIL for queued cancellation and four FIFO cases | The diagnostic exits 0 only when both documented failures are observed. [Source and commands](../../experiments/regressions/2026-11-18/README.md). |
| Queued-cancellation candidate: focused race regressions, five repetitions | PASS | Cancel/deadline, expiry-before-dispatch, malformed heartbeat and permission denial/replay. |
| Independent cancellation review: targeted race regressions, three repetitions | PASS | Includes delayed-result expiry, revocation and heartbeat/later-read cases. Agent review, not human security certification. |
| FIFO candidate: `go test -race -p=2 ./internal/agent ./internal/demodevice ./internal/pairedlink ./internal/mcplocal -count=1 -timeout=90s` | PASS | Existing confinement/read behavior plus direct/symlink FIFO regressions. |
| FIFO candidate: matching `go vet`; Windows amd64 agent-test cross-compilation | PASS | Windows **compilation only**. No Windows executable ran. |
| Combined exact candidate source: `go test -race -count=1 -p=2 -timeout=120s ./...` | PASS; 18 tested packages, 9 without tests | Both fixes in an isolated worktree; 41.403 s wall time. The file manifest identifies every changed tested blob. |
| Combined `go vet ./...`; `go mod verify` | PASS | No new dependency version; x/sync becomes a direct dependency at the existing pin. |
| Python finance/fingerprint tests | 28 PASS | Reference scenarios/ledger, not real payments. |
| Python conformance helper tests | 16 PASS | Includes mocked HTTP cases; this is **not** a new live Go/Rust gateway comparison. |
| Python handoff negative tests | 4 PASS | Checks evidence-integrity verifier behavior. |
| Archived historical evidence verification | 113 artifacts, 80,883 bytes PASS | File integrity of archived evidence; historical runs were not rerun on their old host. |
| Portable WinReach parser probe | Four behavioral assertions reproduced; normal exit-7 control included | Confirms two problematic source behaviors with a mocked child transport. No PowerShell or native Windows execution. |

Raw Go results, Python output, exact source manifest, toolchain metadata and baseline reproduction output are in [session evidence](../evidence/session-2026-11-18). Some conformance unit-test output prints a synthetic "equivalent Go/Rust" line; the command and test context above prevent mistaking that for a live cross-language run.

## Fix 1: queued cancellation

**Draft [PR #52](https://github.com/surya-gorla/devicebridge/pull/52)**; branch `fix/pairedlink-cancelled-writer`; commit `064b70e138aa4631e2f8ecded69f7c8ded7de275`; tree `a5570920609c05e05ef538562ecc782aef8bf919`.

The old mutex wait ignored cancellation. After the writer became available, a cancelled socket write could be translated into "device offline". The definitive common reproduction is a caller that remains queued after cancellation. An early hypothesis of universal socket disconnection was rejected: one run could still ping, another saw an unexpected protocol reply. Neither establishes universal disconnect, an authorization bypass or actual execution.

The patch reuses `golang.org/x/sync/semaphore` v0.20.0 with capacity one. Its source, cancellation tests and BSD-style license were inspected. The request deadline now covers writer acquisition. Existing ownership, token-expiry and revocation checks remain inside the writer boundary and at result delivery. No private signing key enters the broker.

New tests use a genuine synthetic one-use grant. With the writer held, cancellation or deadline returns, removes the pending entry and consumes no grant. After releasing the writer, the same grant completes a read and is consumed exactly once. This is more meaningful than testing only an error string.

**Limit:** cancellation after acquisition or during transmission can still leave uncertainty. This patch supplies neither durable jobs nor exactly-once arbitrary effects. It does not change the permanent permission model.

## Fix 2: Linux named pipes

**Draft [PR #53](https://github.com/surya-gorla/devicebridge/pull/53)**; branch `fix/linux-workspace-fifo`; commit `d3566d89523ca3b5562964bd1eb0a4f91d87eadb`; tree `71ba6ac39e1c71fc8ed5b351d3da850e13467288`.

`ReadFile` and `ListDir` opened an entry before inspecting its descriptor type. On Linux, opening a FIFO waits for a writer, so the intended rejection happened too late. The final regression failed in all four combinations: read/list of a direct FIFO or a link inside the workspace to it. Cleanup releases each blocked reader.

Linux now opens read-only with `O_NONBLOCK` through `os.Root`, then uses the original descriptor checks and bounds. A pre-open `Stat` alone was rejected because a replacement race could still block the later open. Other operating systems retain their prior implementation. Root confinement, no-write authority and existing normal-file/directory behavior remain. A separate agent inspected the actual standard-library containment path and found no blocking issue.

**Limit:** this fixes Linux FIFO opening, not every blocking filesystem condition. Windows cross-compilation does not establish native Windows behavior. Rust has no equivalent file executor in this baseline, so no corresponding Rust path was left inconsistent.

## Findings that did not become fixes

- No new normal-API credit-ledger failure was reproduced. Artificial direct deletion of arbitrary SQLite rows was not mislabeled as a reachable remote exploit. The ledger remains a trusted-caller reference without payment integration.
- An initial isolated probe with `GOPROXY=off` and an empty default module cache failed before tests. It is an environment/setup failure; subsequent runs used the verified populated cache.
- No language rewrite, broad-privilege mode, GUI feature, new identity provider or provider deployment was selected merely to create activity.
- WinReach's output-limit and fragmented-exit defects informed **REJECT unchanged / ADAPT tests**, not a claim DeviceBridge has a permanent competitive advantage. [Pinned source findings](../../docs/competitive/DECISION_REVIEW_2026-11-18.md).

## Readiness and review conclusion

Current readiness remains **SYNTHETIC** for authenticated remote-device workflows and **LOCAL ALPHA** for the separate scoped local file experiment. No CONTROLLED AUTHORIZED PILOT, HONEST PAID OFFERING or PRODUCTION evidence was established.

Still missing: actual IdP/client linking and consent, production token lifecycle, signed Windows agent/install/update/rollback and protected keys, real client-to-device operation, durable outcome reconciliation, practical permission UX, diagnostics/support/data terms, measured real traffic cost and an authorized pilot. Existing component tests do not replace those gates.

Three bounded final passes were applied: intent/authority; evidence/engineering; commercial/execution. They corrected a reserve-versus-expense error, removed unsupported blanket logging/disconnection claims and made two-client scope conditional on buyer value. No further material issue was found within this session's reviewed changes. Buyer demand and real deployment behavior remain open uncertainties. Neither code PR was merged.
