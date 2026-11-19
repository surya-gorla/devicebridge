# Retained-request validation — 19 November 2026

## Disposition and exact source

The v2 execution completed a product decision and substantial portable implementation.
**Full product delivery remains interrupted at specific native, real-client and
signing gates.** This is neither a decision-only exit nor a claim that the complete
first product has shipped. No commercial-readiness percentage, customer payment,
native pass or public deployment is asserted.

The [provisional decision](../product/FIRST_RELEASE_DECISION_V1_2026-11-19.md)
selects a reusable approved project-evidence handoff. [Issue #62](https://github.com/surya-gorla/devicebridge/issues/62)
is the sole engineering queue. [PR #61](https://github.com/surya-gorla/devicebridge/pull/61)
remains the existing aggregate **draft**, with focused historical drafts #64–#71
unmerged. The [commercial record](../commercial/DEFERRED_COMMERCIAL_REVIEW.md)
retains the human-only decisions and unvalidated economics.

| Identity | Exact pin |
| --- | --- |
| Restored aggregate baseline | `f7c9495230093cbb305abc5ad3917ff16331ccef` |
| Retained-request implementation and decision | `b0b509cdb2fbf7c1774884ba46428be1c63a6718` |
| **Final tested and built source** | **`a609256e348f514f25c79fa47eff13c748ab18ff`** |
| Final tested source tree | `beb1eb3312b78fbdc6762801a77182bd2a3ebc10` |
| Go / target | `go1.27.4`; `windows/amd64`, CGO disabled for candidate and cross-compilation |
| Candidate | **0.0.4 / sequence 4**, private and unsigned |
| Prior comparison package source | `617fb7590860be58b5379ae099a33609830655b0`, version 0.0.3 |

The subsequent evidence commit changes documentation/receipts only. It must not
be substituted for the build pin above. The [machine-readable receipt](../../experiments/launch/2026-11-19/verification.json)
contains exact commands, times, output hashes, source correspondence, cross-compiled
test hashes, independent review scope and explicit BLOCKED records. The
[live starting inventory](../../experiments/launch/2026-11-19/repository-state.json)
preserves actual `development`/`main`/PR states and instruction identity.

## Implemented behavior

`devicectl prepare` reconciles the saved enrollment receipt with the authenticated
service and exclusively saves a strict, bounded request plus random 128-bit
recovery ID **before approval**. `approve-request` reuses the existing local owner
key, exact review and one-use permission. `submit-request` uses the retained
identity and an existing grant; `status-request` returns metadata only.

The request contains no token, signed grant, private key or result. It records
intent and is not independent tamper-proof authority. The existing grant binds
scope, not the operation ID; the durable journal binds the submitted ID to its
request/grant digest. Valid owner edits are not magically detected as tampering.
Recovery must preserve the original request. No new key, permission, enrollment,
automatic signing, retry or root expansion is introduced by these commands.
The [operator guide](../runtime/RETAINED_REQUEST_WORKFLOW.md) supplies complete
commands and failure behavior.

The actual Linux integration uses loopback TLS, a synthetic introspection
provider, the official MCP SDK, an enrolled WSS device and the disposable-file
executor. It reads deliberately exported synthetic diagnostic content, consumes
exactly one permission, returns metadata for duplicate/status and denies after
revocation. A separate authenticated **nonexecuting** fault peer proves unknown
outcome and no redispatch after disconnect. Neither fixture is a real ChatGPT
account or native Windows acceptance.

The tunnel-contract test confirms that forwarded headers cannot rewrite the
advertised local resource. A changed audience is denied after introspection;
external Host/Origin are denied at their appropriate boundaries. The original
SDK journey still works. No check was disabled and no tunnel was provisioned.

## Executed validation

All final checks below used source `a609256e...` on Linux. The source remained
clean through the full suite, both builds and both scans. Exact terminal outcomes
are in [go-test-results.json](../../experiments/launch/2026-11-19/go-test-results.json);
raw diagnostic output and dynamic subtest labels are omitted from that receipt.

| Gate | Actual result | Limits |
| --- | --- | --- |
| Full Go race suite | **26 tested packages passed**, 10 had no tests; **323 top-level tests / 784 total passing test cases**, 43.009 s | One opt-in measurement skipped in this suite, then separately executed below; Windows-only Go tests excluded on Linux |
| `go vet ./...` | PASS, 6.784 s | Static check, not native execution |
| `go mod verify` | PASS, 0.194 s | Existing cached module integrity; no dependency upgrade |
| Python finance | 28/28 passed | Synthetic economics/model checks, not revenue validation |
| Python handoff | 4/4 passed | Portable tooling |
| Python release | **37 passed, 4 native-only skipped**, 41 discovered | Skips are not passes; native gate remains blocked |
| Windows test cross-compilation | Six packages compiled | `cmd/devicectl`, `keycustody`, `ownerclient`, `runtimehost`, `statefile`, `pairedlink`; **no PE execution** |
| Reproducible candidate | Two builds; identical complete ZIP bytes | Linux-built Windows target; new cross-host/native comparison pending |
| Actual 0.0.3 → 0.0.4 update/recovery | **14 checks passed** | File staging, synthetic persisted sentinels and three real child-process crash boundaries; no executable launched or real protected-store migration |
| Final vulnerability scans | Linux and Windows source targets: **0 findings**, exit 0 | govulncheck v1.10.0, source/symbol analysis; tests excluded; Windows analysis ran on Linux |
| Package integrity/notices | 29 manifest files and all **17 notice files** verified | Exact runtime dependency inventory unchanged; no upstream implementation imported |

The source scans used the live `https://vuln.go.dev` service, whose reported
database timestamp was **2026-11-11T02:51:11Z**. No newer database state or complete
security audit is claimed. The final 82-file production inventory digest is
`2f16632917241ae21f4405801acfdeb34612423af6c804d803e3c4f6e3c90b27`.
The sole production change after the earlier scan was `internal/pairedlink/relay.go`,
so both targets were refreshed once. [Final scan summary](../../experiments/launch/2026-11-19/supply-chain/govulncheck-final-summary.json).

### Relevant failure and correction

The first full suite at `b0b509cd...` failed
`TestDurableUncertainDispatchNeverRetriesAfterCancelDisconnectOrStoreLoss/cancel`:
it received `ErrOffline` instead of `context.Canceled`. The durable outcome still
remained `unknown` with no content disclosed. [Initial failing receipt](../../experiments/launch/2026-11-19/initial-failing-check.json).

Independent diagnosis found a real timing window: the peer can receive request
bytes before the sender's WebSocket write returns; canceling that write can close
the connection. The old write/session error path discarded the context cause.
A test-only wrapped connection deterministically reproduced the failure on old
production code. The fix preserves an already-canceled context at those two
error paths; an uncanceled disconnect remains `ErrOffline`. The old late-result
test now waits for the writer to finish because it requires a usable connection.
All journal, no-content and no-redispatch assertions remain intact.

The new deterministic case and existing cancel/disconnect/store-close cases
passed ten race-enabled repetitions, followed by the complete final suite above.
No authorization, retry or outcome requirement was weakened. An initial isolated
Python invocation of the staging smoke also failed its sibling-module import
before staging; using the intended ordinary Python invocation resolved that
execution mistake without changing production code.

### Controlled resource observation

One explicitly selected bounded test completed **16 sequential 46-byte reads**,
consumed exactly 16 grants, then returned metadata for one duplicate and one
status. Median total operation time was **4.854 ms**, p95 **7.785 ms**. The completed
loop took 80.805 ms; the whole compiled test, including fixture setup/teardown,
took 148.849 ms with 123.790 ms user and 51.506 ms system CPU. Process-wide Go
allocation across completed reads was 26,942,640 bytes; heap allocation changed
from 2,319,808 to 2,394,704 bytes. **Heap is not RSS; RSS was not measured.**

Provider introspections were 32 for completed reads, two for the duplicate and
two for status. Those are the existing owner-client measurement path. The new
retained-request CLI composition separately observed **2 preparation / 3 submission
with account check / 3 status with account check**. Approval is local. Neither
count is a settled billing credit, measured provider price or production forecast.

This Linux control ran after this run's other validation jobs finished, with a
synthetic provider and ephemeral keys; it was not a concurrency/load test. No WAN egress, native protected-key
cost, production capacity, real-human timing or comparative language performance
was measured. [Samples](../../experiments/launch/2026-11-19/runtime-measurement.json)
and [process receipt](../../experiments/launch/2026-11-19/runtime-measurement-receipt.json).

## Reproducible artifact and exact handoff pins

The candidate is available as
[DeviceBridge-0.0.4-private-unsigned-windows-amd64-a609256e.zip](https://chatgpt.com/library?file_id=libfile_604e79a512308191aec64e7eedb3a7b6&account_id=ea24c48d-1520-4358-a819-af86508366bb).
It contains `devicebridge.exe`, `device-agent.exe`, `devicectl.exe`, pinned metadata,
notices and the existing release tools. It is **unsigned**, and its manifest
explicitly sets `customer_release_authorized: false`.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Complete 0.0.4 ZIP | 45,201,707 | `b2a7c81d107c754563d9682e4a49dce1fd90bf936a2b1279fc3bbeaffc996271` |
| 0.0.4 manifest | — | `8af2f1d63de4526a1311ddca80ecc0aec685eca011508a468990992f24541762` |
| device-agent.exe | 14,175,232 | `36a0e5d984a13a57d46db1c220a819f9e8d1bc623a7827500e7066276268615d` |
| devicebridge.exe | 16,427,520 | `54e13883014319b3b0cd8dd1c7b1ecd2fc6b018897fde6f818910b6812f00a6f` |
| devicectl.exe | 14,481,920 | `0be3b4edf2bd95adfe0966e171ec1f5b96a9e3663456fde29db80fb6812d59f3` |
| Prior 0.0.3 ZIP | 45,156,139 | `b51dcdd6d1f798cc5ee8ccc960f1d81c7ca03fa2ff888728c7e978f652f2bf5b` |
| Prior 0.0.3 manifest | — | `5f25382161eb49618bb639c3747d2a4ef6c826cec9413353396378446def6f4f` |

[Build receipt and full manifest](../../experiments/launch/2026-11-19/candidate-builds.json)
retain the complete inventory. The two final build times were 6.181 s and 3.404 s;
cache effects make those observations unsuitable as a general build-speed claim.
The prior bundle was recovered and hash-verified; no new prior native pass is
claimed. [Actual update/rollback receipt](../../experiments/launch/2026-11-19/update-smoke.json).

For a clean, already authorized checkout at the exact source pin, portable
reproduction uses the established Go 1.27.4 toolchain and cached pinned modules:

```sh
GOTOOLCHAIN=local GOWORK=off GOENV=off GOPROXY=off GOSUMDB=off GOMAXPROCS=2 GOMEMLIMIT=512MiB "$DbGo" test -race -p=2 -count=1 -timeout=120s -json ./...
"$DbGo" vet ./...
"$DbGo" mod verify
python3 -I -W error::ResourceWarning -m unittest discover -s scripts/release -p 'test_*.py' -v
python3 -I scripts/release/candidate.py build --repo "$PWD" --revision a609256e348f514f25c79fa47eff13c748ab18ff --config scripts/release/candidate.json --output "$DbNewOutput" --go "$DbGo"
```

The machine receipt includes finance/handoff commands, cross-compilation and
scan environment. Native-only checks must use the [bounded acceptance packet](../handoff/RETAINED_REQUEST_ACCEPTANCE_2026-11-19.md),
with `source_revision` set to `a609256e...` and `artifact_hash` to the full ZIP hash
above. The exact native checker SHA-256 is
`5a095769d497513764ee9093f83b4ac3b4de3b059000acaa76d795747e4eaa75`.
Its JSON gate requires actual PASS for all four named tests and their packages;
missing/skipped tests, incomplete metadata and nonzero exits fail acceptance.

## Feature acceptance matrix

| Feature or requirement | Implemented | Linux verified | Native/client verified | Remaining blocker |
| --- | --- | --- | --- | --- |
| Retain exact request before approval | Yes | Strict schema/identity and CLI fixture tests | No new native pass | Protected file/native request test |
| Explicit separate owner approval | Reuses existing signer and permission | Positive/negative injected-key and actual signature checks | No new native pass | Actual Windows owner-purpose key/file custody |
| Authenticated enrolled-device evidence read | Existing runtime plus new retained composition | Actual file executor over TLS/WSS; synthetic identity provider | No real ChatGPT or current native acceptance | Approved provider/client profile and Windows journey |
| Stable duplicate/status recovery | Yes | Completed metadata, lost-result/unknown and no redispatch | Pending | Native interruption/reconnect and intended-client recovery |
| Cancellation and ordinary disconnection | Corrected | Deterministic during-write failure plus full race suite | Pending | New native source execution |
| Device revocation and authority failure | Existing controls retained | Negative integration and full existing suites | Historical evidence only | Current native custody/state regression checks |
| Privacy-safe native receipt | Yes | Real Go JSON parsing and valid/missing/skip/malformed/failure fixtures | No native runner execution | Authorized source destination and Windows tool execution |
| Reproducible private packaging | Yes | Two identical complete builds; 29 verified files | Current native comparison pending | Cross-host comparison and approved publisher signing |
| Installed signed lifecycle | Verification/staging groundwork exists | 14 unsigned file-stage/recovery checks | No | Actual signed install, protected state preservation, update/rollback |
| Remote ChatGPT account linking and grant delivery | **No** | Contract incompatibility demonstrated; no bypass | No | Actual account/resource policy and reviewed implementation |
| Broader shell/jobs/writes/GUI/self-service billing | Excluded/deferred | Not claimed | Not claimed | New evidence, scope decision and relevant authority |

## Actual continuation boundaries and final adversarial review

Automatic approval review previously rejected private-source transfer and the
bounded native command for the Windows destination because trusted
destination-specific authorization was not established. This run did not repeat
that transfer, route around it, access the Mac or change security policy. It is
not a claim that Windows compilers are inherently unavailable. The local packet
delegates verification and unavoidable host operations, not ordinary unfinished
portable feature development.

The next decisive client work needs the intended ChatGPT/account entitlement,
issuer/resource mapping and separate owner-grant delivery contract. The official
tunnel rewrites resource metadata while this profile deliberately pins numeric
loopback. More synthetic tests cannot establish the account policy or actual
client journey, and silently broadening trust would be incorrect. After that
evidence exists, any remote profile implementation remains the principal
engineering stream's responsibility. No public remote service, paid resource,
credential issuance or account session is assumed available.

Product/economics review retained the fragile **61/56/43** opportunity scores,
strong free substitutes and unknown purchase intent. The hypothetical $199
integration leaves $99 at two hours or $19 at four hours when labor is $40/hour
and other direct costs are $20. This is arithmetic, not a profitable offer or
revenue forecast. Engineering review distinguishes portable, synthetic, native
and actual-client evidence throughout. Autonomy review found no further
high-value implementation inside this provisional scope that resolves the
remaining external/authority boundaries; speculative remote auth, unrelated
features, more dependent PRs and repeated unchanged tests were rejected.

The exact next actions, dependencies and acceptance evidence remain in issue #62.
No indefinite background execution is claimed. The next authorized execution
can resume from these pins and receipts without rediscovering the project.
