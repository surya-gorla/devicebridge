# Competitor reuse — executed proof, adversarial review, and build/adapt decisions

**Verified date:** 2026-11-17. **Status:** isolated upstream tests + source review, **NOT** full security certification or production readiness.
**Development base:** 82e97088334cda77a80a24fc157dc95625e0d3a1.
**Machine:** owner-approved Windows 11 Home, Docker Desktop WSL 2 Linux containers. Owner's Mac not used.

This file strengthens the previous source inventory at docs/competitive/oss-competitor-reuse-inventory-2026-11-17.md. Reuse decisions MUST be backed by executed evidence where reasonably possible, instead of equating public GitHub code, README claims, tests passing, popularity, or permissive licenses with production suitability.

## Subsequent qualification — 18 November 2026

The [current source review](DECISION_REVIEW_2026-11-18.md) confirmed the same Desktop Commander and DeskMCP pins. It found that Desktop Commander's raw console output and persisted remote diagnostics are separate: `device.ts` prints arguments/results, but `diagnostics/device-log.ts` strips them before persistence. The console behavior remains relevant; this report must not be read as proof that raw payloads enter every persisted diagnostic log. The current review also adds an executed WinReach parser probe.

Broad host access and initial sellable scope remain open product choices. Historical early-stage restrictions are not permanent founder requirements; [founder intent](../product/FOUNDER_INTENT.md) records the distinction. This clarification does not change `AGENTS.md` enforcement.

## What actually ran

All competitor checkouts were cloned separately, shallow and pinned, into a disposable TEMP directory; DeviceBridge's existing dirty local feature branch was not touched. We did not install competitor agents or run remote-control executables on Windows. Dependency downloads were permitted only in restricted setup containers; the source build/tests below ran without container network access and with CPU/RAM/process/capability limits. No real personal files, proprietary endpoints, customer credentials or macOS machine were used.

| Candidate | Exact upstream commit | Environment and test run | Executed result | Caveat |
|---|---|---|---|---|
| DesktopCommanderMCP | bce370e9395f5bc74eda34913e5ae1dee48df8f8 | Official Node 22 Linux; npm ci with --ignore-scripts; npm run build; six individually executed remote-device test scripts, offline | Build PASS; 6/6 scripts returned exit 0 | Selected scripts, NOT entire upstream CI. It depends on its vendor's proprietary hosted service for its normal remote workflow. |
| OpenDesk | b7e564952dc77795cdb1741940354c351e9e6370 | Official Python 3.12 Linux; isolated package+remote extra, pytest; five targeted auth, protocol, fake-remote, reconnect, disconnect/unpair modules, offline | 17 + 16 + 19 + 5 + 7 = **64/64 tests PASS** | Its Python dependencies are ranges, resolved at test time, NOT a pinned upstream lock; source's real remote product is LAN/single-user. |
| DeskMCP | ee228a439b5468ce62f289b609bcc4ea34e6ec8d | Official Node 24 Linux (required by package engine); npm ci --ignore-scripts; npm run build; policy/audit/update-policy test files, offline | Build PASS; **22/22 tests PASS** | Narrow unit selection, not Windows installed client/DPAPI or entire CI. |

**DesktopCommanderMCP selected scripts (all exit 0):**
- test/test-remote-device-auth-poll.js — terminal login rejection, retryable failures.
- test/test-remote-backend-trust.js — saved session/backend origin binding.
- test/test-mqtt-input-validation.js — malformed, foreign-device and retained MQTT messages rejected.
- test/test-remote-transport.js — dual delivery, call claiming, result order, presence.
- test/test-remote-channel-reconnect.js — half-open link and retry with jitter.
- test/test-remote-device-readiness.js — local child process readiness, failed startup and recovery.

**OpenDesk selected test modules (all pass):**
- python/tests/test_auth.py (17), test_protocol.py (16), test_remote.py (19), test_reconnect.py (5), test_disconnect_unpair.py (7).
- These use fake computers or local test ports. Even when cryptographic tests pass, no external security review of its custom pairing protocol was performed.

**DeskMCP selected test modules (22 total passed):**
- dist/tests/policy.test.js, audit.test.js, update-policy.test.js. Tests cover allowed-root behavior, sensitive file opt-in, metadata-only audit records and installer-integrity decision logic.
- The package expressly depends on @wonderwhy-er/desktop-commander version 0.2.47; upstream DesktopCommanderMCP is currently 0.3.3. This is a dependency fact, not proof of a bug.

**Measured installation footprint, NOT runtime benchmarking:**
- DesktopCommanderMCP installed node_modules: **769 MiB**; generated dist approximately 5 MiB; 1,049 installed NPM packages including development dependencies.
- DeskMCP installed node_modules: **295 MiB**; dist approximately 2 MiB; 548 installed NPM packages including development dependencies.
- OpenDesk isolated Python environment: **102 MiB**; not a packaged Windows binary.
- DeviceBridge Go demo-device built from clean development, Go 1.25.14 Linux, without linker stripping: **approximately 12 MiB**.
- These figures are **not** comparable production release sizes, network costs, per-connection memory, throughput or total ownership cost. NPM dev dependencies inflate the first two results; production installation sizes must be measured separately.

## Adversarial findings that change the reuse decision

### DesktopCommanderMCP: accept its proven reconnect and readiness tests; reject wholesale backend coupling and fail-open semantics

**Verified source:** src/remote-device/remote-channel.ts near line 1398 returns true (allow execution) if recording a tool-call claim in its remote database fails; the source documents the behavior as preserving legacy execution. src/remote-device/device.ts near line 749 logs the serialized tool arguments and metadata. The local in-process recently-seen IDs help suppress two deliveries in one process but are not a durable one-use execution boundary across storage loss or process restart.

These are source-level behaviors, **not** an asserted exploit of Desktop Commander's service. They are nonetheless incompatible with DeviceBridge's existing requirements: no sensitive file paths/tool arguments in logs, no execution when durable authorization state is unavailable, and no arbitrary remote shell in early milestones under current repository rules. Do not copy these behaviors or call them secure simply because upstream tests pass.

**Worth adapting into Go tests/design:** "online" requires local tool executor ready, not merely socket connected; local child crash detection; bounded exponential+jitter reconnect; half-open connection recovery; broker/backend origin pinning; safe logout vs saved-session races; source and structured telemetry scrubbing.

**Do not import wholesale:** vendor-specific Supabase account/session APIs, MQTT service endpoints/cert enrollment, vendor-hosted cloud assumptions, broad file/shell authority. Their public local agent cannot operate independently without replacing the proprietary hosted service and its credentials.

### OpenDesk: retain retry and pairing test scenarios; do not adopt LAN-only remote protocol

**Verified source:** docs/remote/security.md explicitly says LAN-only and no multi-tenant accounts. python/opendesk/remote/server.py near line 245 selects AllowAllPolicy if no policy is supplied. Its custom X25519 pairing and encrypted protocol tests passed in isolation but have no independent cryptography review in this work.

**Worth adapting into clean-room test cases:** authenticated peer removal kicks live sessions; passive read may be safe to retry if separately reauthorized, while side-effect operations whose result is unknown must not be automatically repeated; disconnect/eviction and reconnection under real local socket failure; binary response size limits and cancellation.

**Do not copy:** AllowAllPolicy as a DeviceBridge default, shared-code pairing as sole device enrollment, homegrown encrypted session as a replacement for vetted TLS and externally verified OAuth, or LAN discovery as an internet-facing relay.

### DeskMCP: adopt policy/update tests as reference; avoid replacing our full backend with its Node service

**Verified source:** src/desktop-policy.ts resolves and checks allowed roots and sensitive paths; src/audit.ts has metadata-only records and bounded rotation; src/update-policy.ts checks digest, version, architecture, signer/publisher criteria and persisted-permission invariants. Actual corresponding upstream focused tests passed. Its package requires Node >=24 <25 and reuses Desktop Commander 0.2.47.

**Worth adapting:** test cases for canonical path handling/symlink traps, separate read/write profiles, no sensitive data in audit logs, updates that cannot silently widen a device's permissions, rollback of a failed update, user-attended Windows installer/integrity checks.

**Do not equate:** a valid file hash with production code-signing or a user's informed installation approval; a local read-only profile with a signed per-operation permission; vendor package scripts with a self-contained, secured Windows DeviceBridge agent.

## Decision — keep, adapt, or reject

| System or module | Decision for Windows read-only v1 | Reason, burden, and exit condition |
|---|---|---|
| DeviceBridge official Go MCP SDK + pairedlink broker | **KEEP** | Already passes full Go race/vet and offline synthetic owner/device checks. No competitor demonstrated that wholesale replacement reduces risk or operational cost. |
| Go os.Root bounded read/list and bbolt durable one-use permissions | **KEEP** | Strict file boundaries, default-deny approvals and durable replay behavior are stronger aligned with our requirements than broad remote-tool products. |
| DesktopCommanderMCP complete Node remote device | **REJECT wholesale for v1; ADAPT test cases** | Tied to proprietary Supabase/MQTT service; broad shell and incompatible fail-open/logging behavior; big dependency footprint. Optional future tool subprocess adapter only behind independent per-operation permission and a narrow allowlist, and only if verified lower build effort. |
| OpenDesk complete protocol | **REJECT for internet v1; ADAPT scenarios** | LAN/single-user, AllowAll default and unreviewed custom crypto; our signed owner/device and external IdP paths already exist. |
| DeskMCP complete gateway | **REJECT wholesale for v1; ADAPT Windows policy/update tests** | Local gateway policy and installer practices useful, but Node 24 runtime and Desktop Commander transitive coupling increase maintenance; it does not independently solve our server-side OAuth/device approvals. |
| Windows-MCP / QuickDesk GUI control | **DEFER** | Large incremental authority (screen/input/shell), OS permissions and latency/egress costs. First make real signed, user-approved **read-only Windows file** journey safe. Reopen when GUI is a product requirement and host sandbox is validated. |
| Rust broker/gateway | **RETAIN as independent measured alternative** | Tests and parity proven for limited synthetic paths. No measured real-workload savings yet justify implementing two complete production authentication and agent stacks. Recompare after realistic workload benchmarks. |

No upstream source was copied into the DeviceBridge product; no upstream PR was opened. These are the decisions of internal engineering/security/test/reliability/product/cost/licensing review passes, **not separate independently hired human specialists or external audits**. No final commercial legal opinion is implied.

## Hard production acceptance gates — no fabricated percentages

**Gate 1 — one authentication source of truth (local-only):**
- Resolve the current uncommitted local HTTP-guard work with draft PR #48's modern MCP handshake. Do not merge duplicated bearer/header verification. Use the official MCP SDK.
- Tests: wrong issuer, audience, scope, principal, tenant, device, expired/rotated/revoked credentials, Origin and Host ambiguity, repeated Authorization and unauthorized tools. Confirm all errors fail closed and logs contain no secrets.
- Outcome: modern SDK client authenticates **only** against synthetic identities in an isolated lab. A green test is not real OAuth.

**Gate 2 — physical Windows device identity and consent (owner-attended):**
- Build an installer/agent path with Windows-current-user protected keys, explicit device enrollment, confirm/deny UI, signed one-use per-operation grant and revocation. Store durable permission state; never fall back to memory or reset silently.
- Test: wrong Windows user/profile, tampered device key, deleted/replaced DB, denied UI consent, duplicate requests, restart, sleep and lost connectivity. The first real owner approval and local installer run require legitimate human participation.
- Outcome: a real permitted read from a disposable owner-chosen test directory, never automatic access to Documents or customer files.

**Gate 3 — independent account-to-device bridge:**
- Select an IdP only after verifying actual OAuth code+PKCE, RFC 9728 resource discovery, correct aud/resource/scopes, client interoperability and true costs. Establish HTTPS/TLS and broker accountability before public access.
- Integration must prove authenticated client -> verified user/tenant -> exact enrolled device -> independently approved read -> returned MCP result; cross-tenant, revoked, expired and wrong-device attempts must all deny.
- No real paid infra, public broker or account integration without owner-approved provider and cost cap.

**Gate 4 — durable operations and supportability:**
- One durable job ID and outcome per requested action. Explicit pending/claimed/completed/failed/unknown state. No re-execution of side-effect requests on lost response. Bounded queue, cancellation, wake/sleep/restart reconciliation, data minimization, no file contents/tool arguments in logs.
- Reproduce faults: broker crash between claim and dispatch, device crash before/after execution, double delivery, database unavailable, host shut down, version mismatch, auth revocation during queue wait; verify credit charging happens once or holds unknown outcome, never creates duplicate charges.

**Gate 5 — realistic cost, performance, packaging and pilot:**
- Use real workload shapes: authenticated multi-tenant requests, actual file sizes, connection idle/sleep, reconnection, not synthetic ping or tools/list alone. Report p50/p95, failed and denied counts, CPU/RAM per connections, egress bytes, server cost per 1k **successful** operations and per-month idle connected devices.
- Reproducible Windows build, installer provenance, least privilege, signed release/update process, rollback, support triage and privacy controls. Check licenses and third-party notices on distributed components.
- Controlled opt-in real-client pilot with explicit approvals and measured operating costs. Owner approves paid infrastructure, billing terms and launch after evidence. Do not prematurely promise 4,000 free requests or $2 top-ups.

**Release decision:** if any required safety/account/device/operations gate fails, DO NOT LAUNCH; do not replace evidence with star counts, synthetic throughput, feature demos, or "100%" claims. Next focused implementation work is **Gate 1**, then Gate 2; avoid unrelated GUI and monetization work until the product path is demonstrably safe.
