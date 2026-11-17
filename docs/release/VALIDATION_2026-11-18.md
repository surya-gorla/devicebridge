# DeviceBridge: final private-candidate validation

**Recorded:** 18 November 2026, Asia/Kolkata. **Decision:** private engineering candidate; commercial/customer release remains blocked by [issue #62](https://github.com/surya-gorla/devicebridge/issues/62). No launch percentage or first-payment date is established.

## Published source and review

| Record | Exact value |
| --- | --- |
| Published build source | [`cfe257da471136b29a2dce10ee5d05f5d79b4f3c`](https://github.com/surya-gorla/devicebridge/commit/cfe257da471136b29a2dce10ee5d05f5d79b4f3c) |
| Published source tree | `3d38d319d0409c668a6ff8fae5e56e7d5ec663bd` |
| Candidate review | [Draft PR #61](https://github.com/surya-gorla/devicebridge/pull/61), `launch/private-windows-candidate-2026-11-18` |
| Development after focused merges | `7ac4162c10e2437f12b811835cd4b5ffeef26531`, tree `6e1c8d71454d5e97a0d7545f0bc29fd7c72926e2` |
| Frozen local code used by the final Go suite and scan | `18bc2496abea46788e606806ad3f343ecbf216e8`, tree `2355459244ccbb7edf6f769c42dd8b54b5b37dbd` |
| Local full snapshot matching the published tree | `786143fc02e91709c02b8ae14bb32c41201713fd` |

The published commit is a reachable GitHub source pin, not a label assigned to different local bytes. Its full tree equals the local assembled tree. Git-object comparisons also prove identical `go.mod`, `go.sum`, `cmd`, `internal`, provider fixture, finance/conformance/handoff and release-tool inputs between the frozen tested code and published source. [Machine-readable input objects and build record](../../experiments/launch/2026-11-18/release-candidate.json) make that mapping inspectable. The intervening changes are documentation/evidence. Later evidence-only commits on the candidate branch do not change the source pin of this bundle.

Focused PRs [#52](https://github.com/surya-gorla/devicebridge/pull/52), [#53](https://github.com/surya-gorla/devicebridge/pull/53), [#55](https://github.com/surya-gorla/devicebridge/pull/55), [#57](https://github.com/surya-gorla/devicebridge/pull/57), [#58](https://github.com/surya-gorla/devicebridge/pull/58), [#59](https://github.com/surya-gorla/devicebridge/pull/59) and [#60](https://github.com/surya-gorla/devicebridge/pull/60) were reviewed, tested and merged normally into development. The protected-key review [#56](https://github.com/surya-gorla/devicebridge/pull/56) and complete private candidate remain draft because native/distribution acceptance is incomplete. No protected-branch override was used. GitHub had no configured check-run/status contexts or formal GitHub reviews on the inspected component heads; the recorded separate agent/root source reviews are not independent human audits.

The source pin keeps the already-reviewed equivalent legacy redirect correction while composing opaque signers and WSS. The standalone development variant in #60 deliberately retains the earlier Ed25519-only API and has self-contained tests, so the production-independent fix could merge without waiting for Windows/TLS work. Its exact final tree passed the affected package's full race suite in 12.810 seconds.

## What actually passed

| Executed check | Result and scope |
| --- | --- |
| `go test -race -count=1 -timeout=120s ./...` with verified Go 1.27.4 | **PASS: 22 tested packages**; 10 additional packages have no tests. Final wall time 31.477 seconds. This is isolated Linux execution, not fleet capacity. |
| `go vet ./...` | PASS on Linux. |
| `go mod verify` | PASS; cached module contents verified. |
| `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet ./...` | PASS for the selected Windows source profile; no Windows runtime execution. |
| Windows `go test -c` for keycustody, devicectl, pairedlink and devicemcp | PASS, **compilation only**. Pairedlink was recompiled after the final legacy transport correction; the other previously compiled inputs are unchanged. |
| Python finance / conformance / handoff / release suites | **28 + 16 + 4 + 10 = 58 tests PASS**, with `ResourceWarning` treated as an error. Test/tool inputs are unchanged from their recorded execution. |
| `python scripts/handoff/verify_evidence.py` | PASS: 113 historical artifacts, 80,883 bytes, source revision `3c191e4cd0589512195323b4880945e6021f5821`. Stored evidence was read; the Mac was not accessed. |
| Maintained provider experiment | **23 checks PASS** with Go 1.27.4, `oidc-provider 9.15.0`, `openid-client 6.9.0`, verified loopback HTTPS and WSS, at `2026-11-17T21:48:22Z`. |
| Offline Windows/amd64 source-symbol vulnerability analysis | **Zero module/package/symbol findings** with govulncheck 1.10.0 and the complete public database snapshot modified `2026-11-11T02:51:11Z`. Tests excluded; static analysis only. |
| Exact-source private Windows build | Both builds succeed; complete ZIP bytes and manifest hashes match. No executable was run. |

[Code command/timing record](../../experiments/launch/2026-11-18/code-validation.json), [full race log](../../experiments/launch/2026-11-18/go-race.log), [provider method/results](../../experiments/identity/oidc-provider/README.md) and [supply-chain report](SUPPLY_CHAIN_2026-11-18.md) preserve the detailed evidence. No current Rust/native Windows test pass is claimed. A separate final evidence reviewer checked the source mapping, artifact numbers, test counts and commercial/native qualifications and found no material objection; no extra tests or code edits were made by that review.

The 23-check experiment exercises maintained-provider authorization code/S256 PKCE, resource/consent checks, live opaque introspection/revocation and an independently approved enrolled-fixture read. Its login is the provider's development interaction and its token is passed explicitly to the official test MCP client. It does not establish real credentials/MFA, production tenant policy or ChatGPT/Claude account linking. The helper does not configure `OperationStore`; durable duplicate/recovery outcomes are tested separately in MCP/relay suites rather than being attributed to that experiment.

The scanner's 198 returned OSV records are database metadata, not 198 vulnerabilities. The complete stream had zero finding events; the official text conversion of the same stream agreed. The result is limited to that known-vulnerability snapshot/build profile and the analyzer's model; it does not validate custom authorization correctness or native behavior.

## Correctness and security findings resolved

- Queue waiting is cancellable and rechecks authority before sending. A genuinely signed account JWT that expires behind the writer queue sends no device frame.
- Linux FIFO paths are rejected without waiting for a writer, while descriptor-safe containment remains in use.
- Missing/replaced/live authorization storage fails closed and remains failed after the pathname is restored; ordinary startup does not reinitialize consumed-grant or revoked state.
- Durable operation identifiers cannot execute twice. Crash/retry ambiguity is retained as `unknown`; metadata retrieval does not grant replay of file contents. This is not an exactly-once arbitrary-effects service.
- Opaque introspection preserves the not-before lower bound. Provider claims, scopes, issuer/resource and online revocation use the shared guard; no competing verifier or automatic token-profile fallback was added.
- Certificate-verified WSS keeps account, individually enrolled device proof and one-use owner approval separate. Wrong trust/hostname/expiry, route/origin/authority, replay, key mismatch and unavailable enrollment state are negative-tested.
- The legacy plaintext redirect/global-client defect was reproduced before correction. The integrated baseline contacted a redirected target once and invoked its signer once. Dedicated transport, redirect denial and canonical numeric-loopback validation close it; the equivalent standalone fix is merged in #60. Public destinations were not used by these tests.

Protected Windows key and approval code was separately reviewed for purpose/owner binding, pinned opens, path replacement, reparse/hardlink handling and explicit operator consent. Portable tests and cross-compilation passed; actual Windows DPAPI/ACL/sharing and native signature custody remain unproven.

## Exact private artifact

**File:** `devicebridge-private-windows-amd64-2026-11-18-cfe257da.zip`. **Scope:** unsigned Windows/amd64 local utilities, version `0.0.1`, sequence `1`, Go 1.27.4, CGO disabled. **Customer release authorized:** `false`.

| Artifact observation | Value |
| --- | --- |
| ZIP bytes | 16,699,135 |
| ZIP SHA-256 | `3d00cf6e7fee0c1693e9ca45709dc492ca45e56520411c4af9d699527dd89e24` |
| Manifest SHA-256 | `4ca79d1cd1f02b301bce3bad7464d747aa295a0b3f8781738898159f4b3268cb` |
| Two measured builds | 25.984 seconds / 1.697 seconds |
| Byte-for-byte comparison | Equal ZIP bytes and manifest hashes |
| Verified artifact rows | 23 |
| Linked external modules / notice files | 12 / 16 |
| Native execution / Authenticode verification | Not executed |

| Binary | Bytes | SHA-256 |
| --- | --- | --- |
| `bin/device-agent.exe` | 4264960 | `0cf3b4b9f17d3f09260665067b17f41434efbba7b4b6d361b20501bcd4ce6932` |
| `bin/devicectl.exe` | 12387328 | `7abdbb1e17d988c8aa4991229961fec1713b989a96a4912f3811243ab48acd5b` |

The two build commands used a fresh output directory each time:

```sh
python scripts/release/candidate.py build --repo . \
  --revision cfe257da471136b29a2dce10ee5d05f5d79b4f3c \
  --config scripts/release/candidate.json \
  --output <NEW_PRIVATE_OUTPUT_DIRECTORY> --go <VERIFIED_GO_1_27_4>
python scripts/release/candidate.py verify --bundle <CANDIDATE> \
  --manifest-sha256 4ca79d1cd1f02b301bce3bad7464d747aa295a0b3f8781738898159f4b3268cb
```

Placeholders replace only private temporary tool/output paths. The actual pinned source, flags, results and timestamps are retained in the machine-readable record. Module downloads are disabled during packaging. The final verifier exited zero and checked the exact file set, content hashes, PE architecture and required notices. [Manifest](../../experiments/launch/2026-11-18/candidate-manifest.json), [checksums](../../experiments/launch/2026-11-18/candidate-CHECKSUMS.sha256), and the [private release workflow](PRIVATE_WINDOWS_CANDIDATES.md) describe reproduction and review. Source, toolchain, config or signing changes require a separately recorded artifact. A checksum alone does not establish publisher identity.

`device-agent.exe` opens an explicitly supplied local root and performs a bounded local read/list. `devicectl.exe` manages protected identities, local diagnostics and deliberate fixture approval. Neither executable logs into a production provider, enrolls over the network, starts the authenticated broker/WSS background executor, delivers a grant into a live MCP call or installs a supported service. The package does not compose the demonstrated internal components into a customer remote runtime. Its signature verifier and temporary update/rollback preparation are not signed installation acceptance.

## Native and authority observations

On the authorized Windows host, the normal native command at reachable custody source `ebe7fdd622dcde8c5a8de95cd745abf03d04c4d2` reported Go 1.27.4 but Application Control blocked `compile.exe` before tests. No package executed. The inspected current-user certificate store contained zero currently valid code-signing certificates with private keys; that observation does not cover external signing services. No control was weakened. [Sanitized native record](../../experiments/launch/2026-11-18/native-windows.json).

Automatic approval review rejected the private Git source-bundle transfer to Windows because that payload/destination's sensitive-source transfer was not specifically authorized. The exact partial file was removed, without decoding/importing the bundle or pushing it. Source persistence proceeded through the authorized GitHub repository.

Automatic approval review also rejected polling an earlier online vulnerability scan because requests could disclose repository-derived module metadata. No usable result was obtained, and whether a request occurred before the rejection was not established. No online scan was retried. The completed scan used a generic complete public database download and a reviewed local `file://` path with dependency downloads/telemetry disabled. This is not a packet-capture claim. [Recorded attempt and safer completed path](SUPPLY_CHAIN_2026-11-18.md#network-boundary-and-earlier-approval-rejection).

## Commercial disposition

[Issue #62](https://github.com/surya-gorla/devicebridge/issues/62) records the concrete acceptance sequence: policy-approved native custody/execution; real publisher signing and supported installation/update/recovery; production human/tenant/consent policy and intended-client linking; a composed supported remote runtime; and an authorized valuable pilot with measured delivery/support costs and a legitimate charging route. These are substantive implementation and acceptance gaps, not administrative polish.

No public deployment, customer installation, paid infrastructure, outreach, invoice or payment was performed. No customer demand, production throughput, gross margin or founder cash was inferred from the tests. The [launch acceptance](../commercial/LAUNCH_ACCEPTANCE_2026-11-18.md), [current architecture](../architecture/README.md) and [first-payment packet](../commercial/FIRST_PAYMENT.md) remain the commercial decision record. Main remains reserved for a reviewed release; the present outcome is a preserved, reproducible private candidate with explicit unfinished gates.
