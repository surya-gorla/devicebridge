# Private file staging, update and recovery smoke

**Scope:** executable verification of the existing private temporary staging
workflow. This does not install a service, execute candidate binaries, migrate
real authorization state or authorize an unsigned customer release.

The historical smoke passed **14 checks on the actual two-binary candidate**, including
three real child-process interruptions and supervised recovery. That recorded
run was on Linux. Its receipt explicitly says `native_windows=false` and
`signed_installation_accepted=false`. The native Windows invocation below is
prepared for a separate exact-source run.
[Machine-readable evidence](private-update-smoke-2026-11-18.json).

## Final three-binary follow-up

The final `0.0.3` candidate at source
`617fb7590860be58b5379ae099a33609830655b0` contains three binaries. Two compatible
bundles contribute **90,290,078 verified manifest-file bytes**, exceeding the
smoke's original 64 MiB combined-input cap. The old harness rejected this exact
pair with `smoke input byte budget exceeded` before creating any temporary
staging directory. The byte limit and manifest verification were real; a
temporary-directory guard proved that staging was not reached.

The harness now has a **fixed 96 MiB (100,663,296-byte) combined-input cap**.
There is no caller override. This changes only the non-bundled smoke harness;
the candidate verifier's limits, signature policy, bundled tools and runtime
source are unchanged. Its existing sentinel, rollback and interrupted-child
recovery checks remain intact.

An explicit synthetic `0.0.4` / sequence `4` build used the same exact source
and verified Go 1.27.4. Only the version/sequence build-config artifact differs
from `0.0.3` / sequence `3`: all three PE files, notices and bundled helpers are
byte-identical. The actual `0.0.3` candidate was neither modified nor replaced.
This tests update metadata and file handling; it does not establish compatibility
across changed runtime code or state schemas.

| Follow-up evidence | Observed result |
| --- | --- |
| Source tree | `d35afd85d4fb1de8f674d50e116d700fc5417906` |
| Initial manifest SHA-256 | `5f25382161eb49618bb639c3747d2a4ef6c826cec9413353396378446def6f4f` |
| Synthetic update manifest SHA-256 | `cf805fe007562206f239c1f3bd42af9cc79f4ad0a75bc4d531b71c4a99d93541` |
| Synthetic update ZIP SHA-256 | `3fdf208ec3efba382a95f41f38db546e610383dbdb9b5004c3ea37d2901fb825` |
| ZIP size, each bundle | 45,156,139 bytes; the cap counts manifest files, not ZIP overhead |
| Actual file-stage/recovery smoke | **14 checks PASS**, 7.298 seconds, exit 0, empty stderr |
| Focused smoke tests | **5 methods PASS**, 0.527 seconds, no skips |
| Host / interpreter | Linux / Python 3.12.14 |

The focused boundary test accepts 64 MiB + 1 byte and exactly 96 MiB through
the budget gate, then denies 96 MiB + 1 byte before staging. That unit test
isolates manifest totals and the staging entry with explicit mocks; the actual
artifact smoke above verifies and stages real files without those mocks. It
executes all three trusted Python fault children and checks their exit code 73,
unchanged synthetic sentinels and retained history/high-water.

The [follow-up receipt](private-runtime-update-smoke-2026-11-18.json) records the
complete synthetic config, artifact hashes, byte counts, original denial,
commands and changed harness hash. Its build command uses existing local
dependencies only. With the receipt's exact config saved as `$TEST_CONFIG`, the
corresponding local commands are:

```sh
python "$SOURCE_REPO/scripts/release/candidate.py" build \
  --repo "$SOURCE_REPO" --revision 617fb7590860be58b5379ae099a33609830655b0 \
  --config "$TEST_CONFIG" --output "$UPDATE" --go "$GO"
python -W error::ResourceWarning scripts/release/smoke_private_update.py \
  --initial-bundle "$INITIAL" \
  --initial-manifest-sha256 5f25382161eb49618bb639c3747d2a4ef6c826cec9413353396378446def6f4f \
  --update-bundle "$UPDATE" \
  --update-manifest-sha256 cf805fe007562206f239c1f3bd42af9cc79f4ad0a75bc4d531b71c4a99d93541 \
  --allow-unsigned-private-test
```

No PE, PowerShell, native signature check, new Windows transfer or CI job ran
in this follow-up. New-source native acceptance remains unexecuted under the
destination-authorization block. The synthetic sentinel files are not protected
keys or real authorization databases. Signing, installed-runtime recovery and
customer-release acceptance remain false. Earlier native and two-binary receipts
retain their original source pins and scope.

## Existing implementation and reuse decision

The inspected base is `957f008178ce2b42c4bb723034525af597efe3f8`. Its Makefile
builds the gateway and runs Go/Rust tests; it has no GitHub workflow or ordinary
installer. `candidate.py` already provides verified temporary file staging,
an exact-current update check, bounded version retention, explicit known-target
rollback and retained sequence/version high-water. Its separate native
signature verifier requires real valid signatures and approved certificate
pins. These remain the implementation foundation.

The pinned DeskMCP source was read again at
[`ee228a439b5468ce62f289b609bcc4ea34e6ec8d`](https://github.com/edmen12/deskmcp/tree/ee228a439b5468ce62f289b609bcc4ea34e6ec8d):

| Source inspected | Decision |
| --- | --- |
| [Update policy](https://github.com/edmen12/deskmcp/blob/ee228a439b5468ce62f289b609bcc4ea34e6ec8d/src/update-policy.ts) and [tests](https://github.com/edmen12/deskmcp/blob/ee228a439b5468ce62f289b609bcc4ea34e6ec8d/tests/update-policy.test.ts) | **ADAPT** integrity, target and permission-preservation scenarios. **REJECT** its deliberately eligible unsigned automatic-install path for DeviceBridge's customer-release gate. |
| [Installer smoke](https://github.com/edmen12/deskmcp/blob/ee228a439b5468ce62f289b609bcc4ea34e6ec8d/scripts/test-installer-release.ps1) | **ADAPT** isolated state, failure checkpoints, interrupted-update recovery and unchanged-state assertions. Do not run its installer or process launcher here. |
| [Live-upgrade workflow](https://github.com/edmen12/deskmcp/blob/ee228a439b5468ce62f289b609bcc4ea34e6ec8d/.github/workflows/release-live-upgrade.yml) | **ADAPT** exact source/artifact receipts. Its hosted Windows runner, real current-user install and startup/settings modifications are outside this task. |
| [Apache-2.0 license](https://github.com/edmen12/deskmcp/blob/ee228a439b5468ce62f289b609bcc4ea34e6ec8d/LICENSE) | Reviewed. No upstream implementation is copied. Historical upstream test results remain historical; no competitor test or installer was rerun. |
| DeviceBridge packager and Python standard library | **KEEP**; build the small original verification harness around their existing operations. No new installer framework, updater service, dependency or paid CI job. |

## What the smoke does

`scripts/release/smoke_private_update.py` takes two separately pinned private
bundles and requires `--allow-unsigned-private-test`. It creates its own fresh
OS-temporary app; there is no argument to select an existing application root.
The input bundles are verified and remain unchanged. Their combined declared
contents must fit within 96 MiB for this bounded smoke. The historical
two-binary receipt below used the previous 64 MiB limit.

The 14 checks cover initial staging, duplicate idempotence, a wrong current
revision, tampered update bytes, continued customer-release denial, an upgrade,
unauthorized rollback, explicit rollback with retained high-water, unknown
rollback targets, missing/corrupt history, and the three interruption boundaries.
Synthetic read-only config, consumed/revoked/outcome records and a non-key marker
sit outside replaceable version directories. Their bytes must remain unchanged.
They contain no real key, grant, account, customer file or protected database.

The fault children run the trusted staging module under the existing Python
interpreter. Fixed hooks call `os._exit(73)` after the first copied artifact,
before the atomic state-pointer replacement, or immediately after replacement.
Normal `finally` cleanup cannot run. The parent first proves that the stale lock
denies another stage and that authoritative state is exactly the expected old
or new state. This distinguishes an interrupted copy from a completed pointer
replacement whose caller did not receive a result.

Supervised recovery is restricted to the smoke's fresh directory, owner marker
and confirmed terminated child. It verifies recorded versions, preserves the
authoritative history, quarantines an unrecorded copy and clears only that
child's empty lock. It then repeats or observes the already-completed stage.
It never restores an older history, clears an unknown live process's lock, or
repairs a real installation. Pending metadata is not promoted to authority.
All owned temporary test files are removed when the smoke ends.

The accompanying narrow production fix denies an update that changes the active
application's CPU architecture. Its regression reproduced the old acceptance
before the guard was added. Bundle integrity, path/link checks, file bounds,
rollback authorization and the signature verifier are unchanged.

## Historical two-binary local execution

| Item | Recorded value |
| --- | --- |
| Binary source commit | `5bee989f80b7145397d46f7527740ffe4d31f21f` |
| Binary source tree | `57302744cfdb386e2da207b2d476878194f62087` |
| Compiler / target | Verified Go 1.27.4; Windows/amd64; CGO disabled |
| Initial version / sequence | `0.0.1` / `1` |
| Initial manifest SHA-256 | `90208ed664955930083c9934c1e5252c356d2c3c56f4ea71d8a61f7d9d0dba52` |
| Update version / sequence | `0.0.2` / `2` |
| Update manifest SHA-256 | `3ea36edeaf7fb7871f33cbdf844af764a50441358247ecb439759801f87535c4` |
| Update ZIP SHA-256 | `e0265f46b5820bbd66cc68e7e0e31a5aaf153b9c16cf1fce5821ee811777ffdd` |
| Actual-artifact smoke | 14 checks PASS, 3.415 seconds, exit 0, no stderr |
| Host / interpreter | Linux / Python 3.12.14 |
| Release regression suite | 17 methods PASS in 1.022 seconds, resource warnings treated as errors |

Both bundles were built from the same real source. The only changed manifest
artifact is `metadata/build-config.json`; version/sequence changed, while binary
and notice bytes remain equal. This exercises the update mechanism with real PE
files. It does not prove compatibility across a binary or state-schema change.
The receipt pins the exact packager, smoke and test source hashes separately
from the binary-source commit.

The new architecture regression failed against the old stage function while
the other 12 methods passed. After the correction, the suite also exercises
missing acknowledgement, invalid pins, a non-newer update, refusal of non-Windows
native mode, unrelated/unconfirmed recovery attempts and sanitized CLI failure.
A separate agent reviewed recovery authority, the target guard and failure
reporting and found no material objection within this scope. That source review
did not run another test or establish native/power-loss acceptance.

```sh
python3 -W error::ResourceWarning -m unittest discover \
  -s scripts/release -p test_candidate.py -v
```

## Native Windows invocation

Use the reviewed checkout containing the new smoke script and already-approved
local tools. Keep the initial bundle unchanged. Build the next bundle from the
same exact source using a separate config with only version `0.0.2` and sequence
`2` changed. The [private candidate workflow](PRIVATE_WINDOWS_CANDIDATES.md)
describes the build command and trusted manifest pins. The receipt above includes
the complete update config; no installer or executable needs to be downloaded.

After producing and independently checking the two manifest pins, run:

```powershell
py -3 scripts/release/smoke_private_update.py `
  --initial-bundle <VERIFIED_INITIAL_BUNDLE> `
  --initial-manifest-sha256 90208ed664955930083c9934c1e5252c356d2c3c56f4ea71d8a61f7d9d0dba52 `
  --update-bundle <VERIFIED_UPDATE_BUNDLE> `
  --update-manifest-sha256 3ea36edeaf7fb7871f33cbdf844af764a50441358247ecb439759801f87535c4 `
  --allow-unsigned-private-test --require-native-windows `
  --check-native-signature-denial
```

The optional last switch invokes the **unchanged** native signature verifier,
with a deliberately unapproved digest as a negative input. It must reach a real
signature-denial decision. A missing tool, execution-policy/AppControl block,
integrity failure or timeout is a failed/blocked smoke, never a passing signature
check. No certificate is created or trusted, no execution policy changes, and
no elevation is requested. A successful native invocation reports 15 checks;
it still reports `signed_installation_accepted=false` and
`customer_release_authorized=false`.

Omit the two native switches for the portable staging exercise. The output is
sanitized JSON containing static check names, source/artifact/tool hashes and
scope flags. It excludes temporary paths, sentinel contents and child output.
Persist a fresh native receipt rather than changing the platform of this Linux
record.

## Remaining boundaries

This test verifies file staging and supervised recovery from process exits. It
does not simulate sudden power loss, certify filesystem persistence, establish
real DPAPI/ACL or authorization-database compatibility, stop/start a supported
agent, verify schema migration, install a Windows service or prove live health
after an update. Those require their own implemented runtime and exact native
evidence. Publisher signing and signed installation/update/rollback remain
specific acceptance gates; no signing credential or customer-release authority
is invented by this private exercise.
