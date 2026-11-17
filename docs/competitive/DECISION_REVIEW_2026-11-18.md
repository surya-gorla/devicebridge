# DeviceBridge competitor investigation — 18 November 2026

Status: fresh public-source inspection and one isolated behavior probe. Not a hosted-service security audit, native Windows certification, performance comparison, or evidence of purchase intent. No competitor service was installed or connected to a real device. No customer contact or upstream issue/PR was made.

## Findings that change decisions

1. **Generic cheap remote file/shell access is already strongly substituted.** Desktop Commander currently advertises 10,000 free monthly tool calls and $20/month plus tax for unlimited Pro. EXZA also advertises 10,000 free calls and a fair-use unlimited paid plan. A proposed 4,000-call free tier is not an advantage against these current offers. Exact EXZA premium EUR pricing was not retrievable from its dynamically loaded official page; do not quote a directory's price as verified.
2. **The earlier competitor study remains useful.** DeviceBridge's 17 November inventory and executed-test report pin Desktop Commander and DeskMCP to the same commits now returned by GitHub. Their historical tests were not rerun just to increase a count. This session extends WinReach, previously a source-inventory candidate.
3. **WinReach's persistent-session parser should not be imported unchanged.** A deterministic probe of pinned source reproduced a per-request output cap being lost and a split exit marker being reported as success. The probe executes upstream TypeScript after type erasure, with a fake child transport; it does not run PowerShell or prove a live Windows exploit.
4. **Qualify previous logging criticism.** Desktop Commander's console calls contain arguments/results, but its persisted remote diagnostic log strips those fields. Its console output and diagnostic-log persistence are separate paths. The repo's broad statement about logging should be narrowed accordingly.
5. **Broad access is a product choice, not an automatic rejection reason.** Some competitors deliberately trust the connected AI account and run as its OS user. That can be useful for consenting power users. For DeviceBridge, adopting that mode would require a reviewed permission-policy change; current repo rules still govern execution. GUI remains after initial release.

## Current source pins and provenance

| System | Fresh verified revision | What was inspected | What was executed now |
|---|---|---|---|
| DesktopCommanderMCP | `bce370e9395f5bc74eda34913e5ae1dee48df8f8`, release v0.3.3, 12 November | GitHub metadata/tree; isolated shallow clone at exact HEAD; remote device/auth/channel/MQTT/integration/diagnostics; package and MIT license | No agent, installer, cloud login or repeated test suite. Source clone stayed clean. |
| DeskMCP | `ee228a439b5468ce62f289b609bcc4ea34e6ec8d`, 24 September | Current commit/tree; Apache-2.0 license; process registry, audit and update policy; current README | No repeated tests. Nov17's 22-test report is historical evidence, not a new run. |
| WinReach MCP | `304a8adca23d32f2878f796def9996eb7cb55ac4`, 17 July | Auth, principal/policy, MCP assembly, shell/session/output, tool handlers, existing PowerShell tests; MIT license | New dependency-free mocked-child session probe; four assertions and one normal-completion control. |
| EXZA Remote | `6b642996032f90421186e2a5d83e4fd5112ea142`, 16 November | Official README/current official website/help | None; private application implementation unavailable. |

Exact source links:

- [Desktop Commander pin](https://github.com/wonderwhy-er/DesktopCommanderMCP/tree/bce370e9395f5bc74eda34913e5ae1dee48df8f8)
- [DeskMCP pin](https://github.com/edmen12/deskmcp/tree/ee228a439b5468ce62f289b609bcc4ea34e6ec8d)
- [WinReach pin](https://github.com/GhouI/winreach-mcp/tree/304a8adca23d32f2878f796def9996eb7cb55ac4)
- [EXZA pin](https://github.com/exzade/EXZA-Remote/tree/6b642996032f90421186e2a5d83e4fd5112ea142)

## Tiered landscape

| Category | Relevant systems | Decision-relevant observation | Investigation depth |
|---|---|---|---|
| Direct hosted AI-to-own-computer | Desktop Commander Remote, EXZA Remote | Account/device pairing plus remote file/terminal workflows already offered. Both currently advertise 10,000 free calls. Hosted implementations are proprietary. | Current official product docs; Desktop Commander local-agent source teardown. |
| Direct local gateway / remote Windows MCP | DeskMCP, WinReach | Existing policy/installation or PowerShell/session implementations reduce the case for inventing every subsystem. Neither automatically supplies DeviceBridge's complete multi-tenant account/device/permission contract. | Current pinned source; new WinReach probe. |
| Adjacent computer-use engines | vitalops/OpenDesk, CursorTouch/Windows-MCP, Munim Computer Use, barry-ran/QuickDesk | Useful post-release GUI or peer-control references; they are not automatically hosted multi-user MCP businesses. | Current primary README discovery plus prior Nov17 source inventory. No new deep teardown or execution of these four. |
| Traditional infrastructure | RustDesk, MeshCentral, Apache Guacamole | Remote desktop/fleet/protocol infrastructure; different task and licensing/integration burden. | Retained from Nov17 inventory, not refreshed claim-by-claim this session. |
| First-party substitutes | OpenAI/ChatGPT/Codex, Anthropic/Claude, Windows/Microsoft | Ability to remove setup, approval or remote-workflow pain with a small product/default change is a commercial risk. | Assigned to a separate specialist; no platform feature forecast claimed here. |

Name ambiguity matters: `edmen12/deskmcp` is the relevant Windows/local gateway; unrelated DeskMCP brands exist. The relevant OpenDesk computer-use project is `vitalops/opendesk`; similarly named collaboration suites are not this competitor.

Official current product sources:

- [Desktop Commander prices and call counting](https://desktopcommander.app/help/account-billing/plans-and-tool-call-limits): free 10,000; Pro $20/month plus tax. Failed connection/timeouts do not count according to the documented policy; a reached-and-completed operation can count even when its command fails. This is the vendor's stated policy, not our billing-system test.
- [Desktop Commander hosted public repository](https://github.com/desktop-commander/remote-desktop-commander): documents/manifests/issues only; service implementation explicitly proprietary.
- [EXZA official plans](https://remote.exza.de/) and [help](https://remote.exza.de/help): 10,000 successful/accepted calls per UTC month; unlimited Premium subject to fair use; exact live premium amount unknown. Public wording differs slightly between pages; do not infer metering internals.
- [EXZA official repository](https://github.com/exzade/EXZA-Remote): explicit proprietary-service notice. Third-party directories calling it an open-source npm package are inaccurate. The README currently mentions both 84 and 59 tools, so exact catalog breadth needs direct reconciliation before making a comparison.
- [OpenDesk](https://github.com/vitalops/opendesk), [Windows-MCP](https://github.com/CursorTouch/Windows-MCP), [Munim](https://github.com/munimtechnologies/munim-computer-use), [QuickDesk](https://github.com/barry-ran/QuickDesk): current primary discovery references for the deferred GUI tier.

## Desktop Commander: representative remote request

Public boundary: the hosted MCP OAuth/account broker is not published. Its docs describe AI client -> hosted service -> paired local agent. The following stages are directly visible in the local source; do not attribute unseen server enforcement to them.

1. `device-authenticator.ts: DeviceAuthenticator.authenticate()` generates a PKCE verifier/challenge, posts `/device/start`, displays the verification URL/code, then polls `/device/poll`. Terminal denial/expiry is distinct from network/server errors. This does not independently certify the private server's OAuth implementation.
2. `remote-utils.ts` validates the configured hosted origin and approved Supabase origins before tokens are sent. Saved sessions are tied to that context. `device.ts` reads/writes device session data with a file lock and serialized persistence. Platform docs say POSIX mode 0600; Windows custom owner-only ACLs are not set by this path.
3. `remote-channel.ts` registers the device, establishes Supabase Realtime and optionally MQTT. `mqtt-enrollment.ts` creates/caches a device private key and certificate, verifies key/certificate/identity/broker consistency, and requests enrollment from the proprietary service. Service-side certificate policy and tenant enforcement remain outside the source visibility.
4. MQTT/Broadcast doorbells carry IDs. `onDoorbell()` validates device routing, conditionally changes a live database row from pending to executing, then forwards it to `device.ts`. It retries transient claim errors and avoids guessing that an ambiguous executing row belongs to this process. This is useful explicit treatment of a lost claim response.
5. `Device.handleNewToolCall()` has an in-process seen-ID guard. The legacy `markCallExecuting()` path still returns true on a database write error. Consequently, in-process deduplication is not a durable cross-process execution guarantee under storage failure. This is source behavior, not a demonstrated attack on the hosted system.
6. `desktop-commander-integration.ts: callClientTool()` first ensures its local MCP child is ready, then calls the tool through the MCP SDK. Its restart/readiness logic is a concrete reference for avoiding a socket-connected-but-unusable device. Same tool name does not guarantee equivalent permissions or fulfillment semantics.
7. `updateCallResult()` writes result/status, strips NULs before database writes, and has a failure fallback if result storage fails. A tool that ran but whose result could not be saved can end as failed. Do not equate that with proof no effect occurred or automatically repeat side effects. Hosted durable-job sweeping and full cancellation semantics were not independently verified.
8. Reconnect uses bounded backoff/jitter and explicit half-open-socket recovery. Presence and executor readiness are treated separately. No comparative throughput, memory, connection cost or real-world uptime was measured here.

Pinned source entry points:

- [device authenticator](https://github.com/wonderwhy-er/DesktopCommanderMCP/blob/bce370e9395f5bc74eda34913e5ae1dee48df8f8/src/remote-device/device-authenticator.ts)
- [request/claim/result/reconnect channel](https://github.com/wonderwhy-er/DesktopCommanderMCP/blob/bce370e9395f5bc74eda34913e5ae1dee48df8f8/src/remote-device/remote-channel.ts)
- [device dispatch](https://github.com/wonderwhy-er/DesktopCommanderMCP/blob/bce370e9395f5bc74eda34913e5ae1dee48df8f8/src/remote-device/device.ts)
- [local child integration](https://github.com/wonderwhy-er/DesktopCommanderMCP/blob/bce370e9395f5bc74eda34913e5ae1dee48df8f8/src/remote-device/desktop-commander-integration.ts)
- [MQTT transport](https://github.com/wonderwhy-er/DesktopCommanderMCP/blob/bce370e9395f5bc74eda34913e5ae1dee48df8f8/src/remote-device/mqtt/mqtt-transport.ts)
- [MQTT enrollment](https://github.com/wonderwhy-er/DesktopCommanderMCP/blob/bce370e9395f5bc74eda34913e5ae1dee48df8f8/src/remote-device/mqtt/mqtt-enrollment.ts)
- [trust model](https://github.com/wonderwhy-er/DesktopCommanderMCP/blob/bce370e9395f5bc74eda34913e5ae1dee48df8f8/SECURITY.md)

### Logging correction

`device.ts` prints tool arguments, metadata and results to console. However, [`diagnostics/device-log.ts`](https://github.com/wonderwhy-er/DesktopCommanderMCP/blob/bce370e9395f5bc74eda34913e5ae1dee48df8f8/src/remote-device/diagnostics/device-log.ts) strips tool payloads from the persisted remote log; `startDeviceLog()` calls the original console first and then the cleaning persistence path. [`diagnostics/redact.ts`](https://github.com/wonderwhy-er/DesktopCommanderMCP/blob/bce370e9395f5bc74eda34913e5ae1dee48df8f8/src/remote-device/diagnostics/redact.ts) also masks specified secrets/identifiers. Therefore raw console output is a legitimate incompatibility to review against DeviceBridge logging requirements; claiming that all persisted diagnostic logs contain raw payloads is unsupported.

## WinReach: new executed evidence

Exact source: [`src/powershell/session.ts`](https://github.com/GhouI/winreach-mcp/blob/304a8adca23d32f2878f796def9996eb7cb55ac4/src/powershell/session.ts), especially `handleStdout()` and `finishPending()`. The final portable harness uses a separately supplied upstream checkout and copies no implementation into the DeviceBridge repository.

Environment: Linux x64; Node v24.22.1. Only Node built-ins used. Four upstream modules were transformed through Node's `stripTypeScriptTypes` to executable JS. `spawn` was replaced by an in-memory EventEmitter fixture, so no operating-system shell, agent, public listener or personal file was used. Exact Git blob SHA-1 checks succeeded for all nine downloaded inspection files; the manifest also records SHA-256. The MIT license is retained alongside the snapshot.

Executed command, from the DeviceBridge repository with a separate pinned checkout:

```sh
timeout 10s node experiments/competitors/winreach-session/probe.mjs /tmp/winreach-probe-source
```

The lead agent independently reran the same portable harness and reproduced both observations. The harness verifies the upstream commit and SHA-256 of four modules plus the license. See [reproduction instructions](../../experiments/competitors/winreach-session/README.md).

Exit status 0. Four assertions passed; these assertions **confirm the observed defects**, rather than certifying WinReach passes an acceptance suite. Node emitted its expected experimental TypeScript-erasure warning. No dependency install was needed.

| Probe | Expected contract | Observed pinned-source behavior | Root cause |
|---|---|---|---|
| Per-call output bound | `maxOutputBytes=4` should preserve that cap | 10 bytes returned, `truncated=false` | On completion, line 135 replaces the bounded buffer with a new buffer using the global runtime cap. |
| Complete marker control | A combined marker plus `:exit=7` reports 7 | Reports 7 | Confirms the fixture feeds the normal framing path correctly. |
| Fragmented completion marker | The same exit=7 frame split after marker should still report 7 | Reports 0 | Lines 134–137 parse an incomplete suffix and default to zero before the next chunk arrives. |

These are deterministic parser-level observations. Native Windows frequency and real HTTP client impact remain unmeasured. They are sufficient to reject importing this parser unchanged and to add chunk-boundary/output-cap acceptance cases if DeviceBridge later builds or adapts persistent commands.

Additional source-only boundaries: [`mcpServer.ts`](https://github.com/GhouI/winreach-mcp/blob/304a8adca23d32f2878f796def9996eb7cb55ac4/src/mcpServer.ts) creates one session manager for the app. [`tools/powershell.ts`](https://github.com/GhouI/winreach-mcp/blob/304a8adca23d32f2878f796def9996eb7cb55ac4/src/tools/powershell.ts) lists/sends/closes sessions without session-owner checks beyond tool eligibility. [`policy.ts`](https://github.com/GhouI/winreach-mcp/blob/304a8adca23d32f2878f796def9996eb7cb55ac4/src/policy.ts) applies regex command policies. This is not OS isolation or a demonstrated multi-tenant process boundary. No live multi-principal attack test was performed; the design may intentionally share one trusted OS account.

## Reuse decisions

| Component | Decision | Why / what would change it |
|---|---|---|
| Current DeviceBridge tested primitives | KEEP provisionally | No equivalent-workload evidence supports a wholesale rewrite. Not a permanent Go-first conclusion or production claim. Root technical review owns detailed code status. |
| Desktop Commander remote agent | ADAPT readiness/reconnect/claim uncertainty test ideas; REJECT wholesale backend import for now | Published implementation is useful but strongly tied to its proprietary broker. Fail-open legacy claiming and console payloads need separate treatment. Broad authority itself is not the decisive rejection reason. |
| DeskMCP session registry/policy/update patterns | ADAPT after local negative tests | Opaque session IDs, capacity reservations and permission-preserving update checks are concrete references. `update-policy.ts` treats Authenticode absence differently from invalid signatures; it is not proof of DeviceBridge's signed-release requirement. |
| WinReach persistent command executor | REJECT unchanged; ADAPT framing/output/ownership tests | Two behavior defects reproduced; ownership and bounded resource/lifecycle behavior need deeper verification. Simpler API does not imply safe drop-in reuse. |
| EXZA implementation | REJECT as source-reuse candidate | Proprietary source unavailable; official docs remain product comparison evidence. |
| OpenDesk/Windows-MCP/Munim/QuickDesk GUI pieces | DEFER implementation | GUI is confirmed after initial release. Preserve their role as later candidates without buying or building GUI infrastructure now. |
| Rust/Go replacement or gateway architecture | DEFER irreversible choice | No representative end-to-end performance/cost comparison was executed. Existing prior synthetic numbers do not select a commercial architecture. |

Permissive licensing enables consideration, not automatic suitability. MIT redistribution must retain notice/license; Apache-2.0 redistribution has notice/change requirements. The probe's local snapshot is not product code. No proprietary EXZA code, AGPL/GPL code, or restricted FSL code was copied.

## Commercial implication and falsification

**HYPOTHESIS:** A buyer might pay for a tightly defined, reliable workflow and accountable setup/support when free/general connectors fail that workflow. **UNKNOWN:** how many buyers have that problem, how urgently, whether they pay, and whether DeviceBridge can fulfill it better. The two WinReach defects do not prove buyers need DeviceBridge; they could be cheaply fixed upstream.

Before investing in a reliability-specific offering, compare the buyer's exact job with current Desktop Commander/DeskMCP/WinReach and native tools. Record first useful result time, recovery after disconnect, accurate failed/unknown outcomes, founder support minutes, and installation friction. A competitor configuration or small upstream fix that meets the job cheaply kills the proposed advantage. No permanent moat is claimed.

## Handoff

The portable original harness, source hashes, actual output and run instructions are in [experiments/competitors/winreach-session](../../experiments/competitors/winreach-session/README.md). No upstream implementation is vendored. External checkouts and generated JavaScript remain disposable. No upstream contact was made.

The [platform review](PLATFORM_THREATS_2026-11-18.md) covers native substitutes and small-change threats. The [first-payment packet](../commercial/FIRST_PAYMENT.md) contains qualified uncertainties, research leads and founder-only actions. The next consequential commercial evidence is an actual buyer workflow tested against a current substitute.
