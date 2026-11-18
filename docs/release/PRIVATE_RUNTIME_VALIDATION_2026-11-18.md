# Private runtime verification — 18 November 2026

**Result:** DeviceBridge now has a composed, tested private runtime and a reproducible unsigned three-executable Windows candidate. It is **not technically release ready or commercially launch ready**. New native Windows execution, actual AI-client/provider integration, trusted publisher signing and release authority remain unverified. The single live engineering queue is [issue #62](https://github.com/surya-gorla/devicebridge/issues/62).

## Exact source and artifact

| Item | Pin or result |
| --- | --- |
| Build and combined-test source | `617fb7590860be58b5379ae099a33609830655b0` |
| Source tree | `d35afd85d4fb1de8f674d50e116d700fc5417906` |
| Matching local integration source | `0ab6b3295904153a749a391932aa474b2f3f6142` |
| Private candidate | Windows/amd64, version **0.0.3**, sequence **3**, Go **1.27.4**, CGO disabled |
| Executables | `devicebridge.exe`, `device-agent.exe`, `devicectl.exe` |
| ZIP bytes | **45,156,139** |
| ZIP SHA-256 | `b51dcdd6d1f798cc5ee8ccc960f1d81c7ca03fa2ff888728c7e978f652f2bf5b` |
| Manifest SHA-256 | `5f25382161eb49618bb639c3747d2a4ef6c826cec9413353396378446def6f4f` |
| Archive verification | 452 source files checked against their pinned Git blobs; 29 declared candidate artifacts verified |

Two actual Linux builds, 7.439 s and 3.795 s, produced byte-identical complete ZIPs and matching manifests. These are cross-compiled Windows binaries, not executed Windows applications. The archive contains dependency/module pins, license notices and matching reviewed release helpers. It has no publisher signature or customer-release authority. Its manifest's source stays the exact source above even when later evidence commits advance the draft review.

The only subsequent executable Python change is the **non-bundled** file-stage smoke's fixed combined-input budget, plus its focused test. That follow-up does not change compiled Go, the build config, bundled tools, native checker or workflow. The exact input diff was checked. The [machine-readable verification](../../experiments/launch/2026-11-18/private-runtime-verification.json) includes commands, raw-log hashes, all executable hashes, complete latency samples and scope flags.

## What now works in the supported private profile

The service composes externally configured token verification, account-bound enrollment, certificate-verified TLS/WSS, ready-device dispatch, separate one-use owner approval and durable operation outcomes. The owner CLI supports account verification, deliberate enrollment/reconciliation/revocation, existing-grant submission and metadata-only status. The device runner opens existing protected identity and durable permission state. No owner private key enters the broker or runner.

Configuration is explicit and strict. Provisioning creates new state only; ordinary startup opens existing bound state. Observed authority-state loss stops service or device execution and stays failed after restoration. Each file operation requires a caller-retained operation ID. Matching duplicates return metadata without reexecution or file-content replay; changed requests under the same ID are denied. Cancellation, deadline or disconnection after dispatch can remain `unknown/outcome_unverified`; recovery does not manufacture success or silently issue another operation.

This profile is still numeric-loopback with bounded UTF-8 read and non-recursive listing in a marked disposable workspace. It does not establish public remote availability, command/write access, a production identity policy, human consent from a fixture, or an installed fleet service. The [operator guide](../runtime/PRIVATE_RUNTIME.md), [composition ADR](../adr/0020-private-runtime-composition.md), [authority-storage ADR](../adr/0021-private-authority-database-custody.md) and [packaging guide](PRIVATE_RUNTIME_PACKAGE_2026-11-18.md) define the exact boundary. Broader consenting-user access remains a product investigation; GUI remains after the initial release.

## Combined executed checks

Host: Linux 6.18.57 x86-64, Python 3.12.14, Go 1.27.4, `GOTOOLCHAIN=local`, `GOMAXPROCS=2`, `GOMEMLIMIT=512MiB`. Module network access and toolchain downloads were disabled. The exact source checkout was clean before and after execution.

| Check at the pinned source | Result |
| --- | --- |
| `go test -race -p=2 -count=1 -timeout=120s ./...` | **PASS: 26 tested packages**, 10 packages without tests; 54.227 s wall time |
| `go vet ./...` | **PASS**, 4.017 s |
| `go mod verify` | **PASS**, 1.882 s |
| Finance/fingerprint Python suite | **28 passed**, 0.992 s wall time |
| Handoff/evidence Python suite | **4 passed**, 0.116 s |
| Release Python suite | **36 discovered: 32 passed, 4 native Windows controls skipped**, 2.545 s |
| Windows/amd64 test binaries | **Six compiled**, 7.069 s; none executed |
| Two real three-executable candidate builds | **Identical ZIP bytes and manifests** |

The Python suites used `python -I -W error::ResourceWarning -m unittest discover -s <directory> -p 'test_*.py' -v`. The Windows cross-compilation covered `statefile`, `keycustody`, `runtimehost`, `ownerclient`, `devicectl` and `devicebridge`. Raw logs are in [runtime-final](../../experiments/launch/2026-11-18/runtime-final/). Skipped controls are not passes.

Composed integration tests use actual local TLS, the configured guard, official MCP SDK, WSS relay and durable stores. They exercise account/tenant boundaries, enrollment, approved read/list, consumed grants, duplicates/status, provider outage/revocation, service/device component restart within the test process, device revocation and sticky authority loss. Separate nonexecuting fault-peer tests cover dispatch interruption and late results; they are not mislabeled as normal executor runs. Windows companions select real protected handles and `RunDevice`, but they have not run at this source.

The maintained modules and included notices were checked for this candidate. The repository's older zero-finding offline vulnerability scan belongs to source `18bc2496...`; it is retained as historical evidence and is **not** a fresh scan of this changed call graph.

## Reproduced findings and corrections

1. **Authority database alias/protection gap.** At `d02b83f`, all three composed Linux negative cases completed approved operations after `pairing.db`, `operations.db` or `permissions.db` gained a hard-link alias. The [baseline receipt](../../experiments/launch/2026-11-18/authority-storage-baseline.json) pins the test blob, command and failure. Strict custody now denies the operation, stays failed after alias removal, and consumes no grant. The separate Windows source finding was that ordinary leaf creation below a non-inheriting private parent did not establish the required leaf DACL. It was not a demonstrated read by another account. The implementation reuses maintained bbolt and native keycustody, supplies protection at creation, retains handles/parents, and checks transaction boundaries without permission repair or history reset.
2. **Lifecycle and durable-outcome gaps.** Required operation IDs, executor readiness on the authenticated socket, bounded reconnect, complete upgraded-socket shutdown and sticky marker failure close earlier composition gaps. An actual fatal TLS alert wrapped by `net.OpError` reproduced an incorrect retry before the classifier was narrowed. Interrupted dispatched operations retain uncertainty and do not reexecute on duplicate delivery.
3. **Launcher identity boundaries.** Source reviews required custody of the selected verifier before invocation, rejection of drive-root spellings that could become drive-relative, and native directory-identity checks for config aliases inside the replaceable app. The launcher holds artifacts/config/state and the app lock through its owned child's lifetime. It retains a stale lock if exit is unconfirmed. These corrections are source-reviewed; native handle/process acceptance remains pending.
4. **Test-source provenance.** A real-Git regression showed ambient Git routing could let a different clean worktree vouch for dirty inputs. Tests now execute from a fresh local snapshot verified against the pinned tree and every blob. Hidden index edits, ignored files, export transformations/omissions and Windows case-colliding prefixes cannot silently change that snapshot. The prepared workflow bootstraps exact local Git blobs and has no fetch, external action or upload.
5. **Actual three-binary smoke budget.** Two validated bundles contribute **90,290,078** declared file bytes and correctly exceeded the old 64 MiB test budget before staging. The narrowly scoped follow-up sets a fixed **96 MiB** limit, retains denial at 96 MiB + 1, and leaves production verification unchanged. This was an incompatible test-harness budget, not a runtime security failure.

Independent agent source reviews examined the actual changes and closed material findings. Agreement is not independent empirical verification. Same-user or privileged changes between sampled checks and restoration of a valid old backup after restart remain limits of the storage mechanism.

## Actual-artifact staging and recovery

The [follow-up receipt](private-runtime-update-smoke-2026-11-18.json) records **14 actual Linux file-stage/recovery checks passed in 7.298 s** and **five focused smoke tests passed in 0.527 s**. It uses the unchanged 0.0.3 bundle and an explicit synthetic **0.0.4 / sequence 4** configuration variant built from the same source. All three PEs, notices and bundled tools are identical; only declared build configuration differs. The original candidate remains 0.0.3.

The smoke verifies initial/duplicate stage, expected-current and tamper denials, exact authorized rollback with retained high-water values, unknown rollback/missing/corrupt-state denials, unchanged synthetic sentinels and three real trusted Python child interruptions during copy, before pointer replacement and after pointer replacement. It never runs a PE. These are packaging state-machine results, not protected-key preservation, authorization-schema migration, installed application restart or power-loss durability. Both the native process path and real signature path remain unexecuted.

## Bounded completed-operation observation

The compiled test binary ran once without race instrumentation at the pinned source. Its opt-in workload was fixed at **16 sequential 46-byte reads**, followed by one duplicate and one status. Exactly 16 grants were consumed. All three authority stores used strict custody. Setup/enrollment/readiness are excluded from operation latency and allocation windows; no warm-up observation was discarded. Permission preparation includes operation-ID generation and signing. Linux uses ephemeral test keys and fixture introspection.

| Observation | Measured value |
| --- | --- |
| Completed operations / errors | **16 / 0** in this fixed run |
| Total-operation median / mean | **7.364 / 11.322 ms** |
| Total-operation minimum / maximum | **5.047 / 52.147 ms** |
| Nearest-rank sample p95 | **52.147 ms**; with 16 samples it equals the maximum |
| Duplicate / status latency | **5.008 / 3.546 ms** |
| Provider introspections | **32 completed + 2 duplicate + 2 status** |
| Completed-window process-wide Go allocations | **26,776,360 bytes**, 73,775 allocations |
| Whole compiled test process wall time | **0.254 s** |
| Whole process user / system CPU | **0.282 / 0.047 s** |
| Whole process peak RSS | **19,680 KiB** (19.219 MiB) |

Resource observation used Linux `wait4` for the compiled child only, excluding compilation. CPU/RSS include the provider, service, device fixture, client, setup and teardown. The visible CPU model was Intel Xeon Platinum 8573C; nine logical CPUs were visible, and Go was limited to `GOMAXPROCS=2`. The recorded cgroup quota was unavailable. Heap/allocation statistics are not RSS or retained memory. This small loopback sample does not establish p99, concurrency, idle connection cost, WAN bytes, native Windows resource use, production capacity or a monetary cost per operation.

The actionable accounting result is that provider validations are a separate unit from completed credits and transport attempts: every explicit owner-client action in this sample performed two introspections. The [finance record](../../finance/README.md) and canonical [deferred commercial review](../commercial/DEFERRED_COMMERCIAL_REVIEW.md) retain that distinction without changing unmeasured prices or calculator assumptions. No equivalent Rust workload was run; the sample supplies no rewrite justification. Maintained bbolt, the official SDK and existing authority components were retained without a new dependency or fork.

## Historical native evidence retained at its original pins

| Historical acceptance | Exact scope |
| --- | --- |
| Windows path-error contract, `fca0a53d...` | Focused native controls and full Windows suite passed; merged into development at `bbf673d...` |
| Cross-host reproducibility, `5bee989f...` | Two Windows and two Linux **older two-utility** builds matched complete ZIPs/manifests |
| Native staging/recovery, `df2b700f...` | 17 Python tests and 15 actual-bundle checks, including real unsigned-signature denial; synthetic sentinels and no PE execution |

Their exact receipts are linked from the machine-readable record. The old compiler-block assumption is obsolete for those observed native runs. None is promoted to native acceptance of the new composed runtime or launcher.

## What specifically prevents a release claim

**Automatic approval review rejected the attempted private Git fetch and bounded native test command.** Its stated reason was that trusted user-authored authorization to send potentially sensitive project contents to that specific Windows destination could not be established. No fetch or new test occurred, and no indirect transfer or security-policy workaround was attempted. Prior-context retrieval was unavailable. The next native action needs explicit destination/test-scope authorization; it is not blocked by an asserted compiler failure.

Separate unresolved acceptance remains: actual configured provider policy and AI-client linking with owner consent, new native protected-key/database/launcher execution, signed distribution with an approved publisher credential, actual same-state installed upgrade/rollback and any public/customer-release authority. The manual self-hosted workflow is **prepared, not provisioned or dispatched**. The profile's limited journal is not a monthly billing allowance, and private read/list is not the complete broader commercial product.

No customer outreach, sales, payments, public deployment, new paid infrastructure, Mac access, privilege expansion or Windows security changes were performed. Commercial analysis and synthetic accounting continued; no buyer, collected revenue, production margin or founder payout is inferred from these tests. The canonical four-question/eight-field commercial review remains intact. No unattended background continuation was started.

## Review map and continuity

Focused stacked drafts preserve the review boundaries: [#64](https://github.com/surya-gorla/devicebridge/pull/64) required durable IDs; [#65](https://github.com/surya-gorla/devicebridge/pull/65) account-bound management; [#66](https://github.com/surya-gorla/devicebridge/pull/66) private runtime files; [#67](https://github.com/surya-gorla/devicebridge/pull/67) executor lifecycle; [#68](https://github.com/surya-gorla/devicebridge/pull/68) runtime composition; [#69](https://github.com/surya-gorla/devicebridge/pull/69) owner client and composed acceptance; [#70](https://github.com/surya-gorla/devicebridge/pull/70) authority DB custody; [#71](https://github.com/surya-gorla/devicebridge/pull/71) foreground packaging, exact-source checks and this final evidence. Aggregate release review remains [#61](https://github.com/surya-gorla/devicebridge/pull/61). High-impact security changes remain unmerged, and `main` is unchanged.

Three bounded final checks covered intent/authority, evidence/engineering and commercial/execution. The material final discoveries were the authority-file guarantee, source-provenance/alias boundaries and three-binary smoke budget; each is recorded with its correction and verification scope. Further acceptance now depends on the specific native/external gates above. Live task states and the next authorized action stay in issue #62.
