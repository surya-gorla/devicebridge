# Private foreground runtime packaging

**Scope:** private Windows engineering preparation, version `0.0.3`, sequence
`3`, Windows/amd64, Go `1.27.4`, CGO disabled. Customer release remains
unauthorized. This adds a concrete foreground execution path to the existing
temporary app layout; it does not install a Windows service or an unattended
updater.

## Included application and tools

The default manifest now builds `device-agent.exe`, `devicectl.exe` and
`devicebridge.exe`. It preserves the same offline Go/module checks, target
validation, canonical artifact ordering, checksum inventory and pinned license
notices. The exact pinned command source determines which CLI capabilities are
present; a packaging entry does not manufacture an absent command or approve its
native behavior.

When `devicebridge.exe` is included, these matching source files are archived
from the same commit and copied into `tools/release/`:

- `candidate.py`: integrity, source packaging and temporary app state checks.
- `WindowsCandidate.Common.ps1`: shared native custody and signature checks.
- `Verify-WindowsCandidate.ps1`: mandatory real-signature verification.
- `Start-PrivateRuntime.ps1`: fixed foreground `devicebridge.exe serve --config`.

Missing shared tools deny verification. Uncommitted helper changes do not enter
the bundle. The files are covered by the manifest digest, but executing a script
cannot establish that script's own initial trust. Begin with a separately trusted
reviewed checkout/tool copy and an independently supplied manifest pin. Verify
the extracted bundle before invoking its bundled tools. The trusted Python and
PowerShell installations remain part of that bootstrap boundary. No tool is
downloaded or installed by these scripts.

The launcher and strict signature verifier share the same native implementation.
The verifier still has no unsigned switch. The launcher requires valid,
timestamped Authenticode signatures on every listed PE, with an exact approved
SHA-256 certificate DER pin, unless the operator explicitly selects the separate
unsigned private-test mode. All successful output keeps
`customer_release_authorized: false`.

## Existing state is a prerequisite

Use the existing [build, integrity and temporary staging commands](PRIVATE_WINDOWS_CANDIDATES.md).
The app must be an initialized ordinary directory strictly below the OS temporary
directory. Its active manifest, bounded known-version history and high-water
values must already be present. `active-private` is a read-only inspection:

```powershell
py -3 -I scripts/release/candidate.py active-private `
  --app-root <EXISTING_PRIVATE_APP> --manifest-sha256 <EXPECTED_ACTIVE_SHA256>
```

It rejects an unexpected active pin, missing or corrupt state, tampered active
artifacts, inconsistent high-water values and a renamed binary that does not map
to `./cmd/devicebridge`. It returns only bounded release metadata. This read by
itself does not lock the app or authorize execution.

Supply an existing private runtime configuration **outside the app directory**.
Its TLS roots, issuer/token mode, provider credential source, workspace binding
and persistent databases must already have been explicitly provisioned through
the runtime's reviewed configuration path. The launcher offers no `init`,
account selection, key creation, re-enrollment, state repair or automatic
credential fallback. It does not generate a provider, root certificate or sample
login. See [runtime composition ADR 0020](../adr/0020-private-runtime-composition.md)
for that separate authority boundary.

## Foreground launch

From the trusted release-tools checkout, use an exact active manifest and real
approved signer pins:

```powershell
.\scripts\release\Start-PrivateRuntime.ps1 `
  -AppRoot <EXISTING_PRIVATE_APP> `
  -ManifestSHA256 <EXPECTED_ACTIVE_SHA256> `
  -Config <EXISTING_PRIVATE_RUNTIME_CONFIG> `
  -AllowedSignerSHA256 <APPROVED_CERTIFICATE_DER_SHA256>
```

There is no caller-selected executable, arbitrary argument string or shell
command. The only child command is the pinned active `devicebridge.exe` with
`serve --config` and the explicit canonical config path. Drive roots, UNC paths,
relative paths, quotes/control characters and a configuration inside the app
are refused. Physical exclusion is also checked against pinned directory
identities, so an alternative Windows pathname spelling cannot qualify an
inside-app configuration as external. The target architecture must match the native host. The process
inherits the operator's already configured environment; no environment values
are printed by the launcher.

Before the child starts, the launcher obtains the existing app's exclusive
update lock. Native handles pin the app state, configuration, manifest, every
artifact, the trusted verifier script and their ancestor directories. Files
deny write/delete sharing; directories deny replacement and reparse points.
Integrity is rechecked after all candidate handles have been acquired. The same
handles remain held while the foreground child runs. A before/after hash alone
is not substituted for that custody.

Ctrl+C is the foreground stop request. The launcher allows the owned child time
to stop, then terminates only that specific child if cleanup is required. It
removes its lock through the owned native handle only after exit is confirmed.
An interrupted controller or unconfirmed child leaves a stale lock, which blocks
ordinary stage/launch attempts. No general stale-lock remover is provided. Stop
and inspect the exact owned process/app before any supervised recovery; never
reset authorization databases to recover a release pointer.

The native lock uses `CREATE_NEW`, zero sharing and explicit `DELETE` access.
Successful cleanup sets `FileDispositionInfo` on that same handle; it does not
close the handle and then delete a potentially replaced pathname. Microsoft
documents these primitives in [CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew),
[SetFileInformationByHandle](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfileinformationbyhandle)
and [FILE_DISPOSITION_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_disposition_info).
That API/source review does not replace native sharing and process tests.

### Explicit unsigned private acceptance

A Go-built candidate is unsigned. If the operator has authorized a private test
of this exact manifest, select that mode explicitly:

```powershell
.\scripts\release\Start-PrivateRuntime.ps1 `
  -AppRoot <EXISTING_PRIVATE_APP> `
  -ManifestSHA256 <EXPECTED_ACTIVE_SHA256> `
  -Config <EXISTING_PRIVATE_RUNTIME_CONFIG> `
  -AllowUnsignedPrivateTest
```

The unsigned switch cannot be combined with signer pins, is never inferred from
signature failure, and never changes Windows trust or policy. Its receipt says
`unsigned_private_test: true` and `signature_verified: false`. Windows policy
can still deny the script or executable. No execution-policy bypass is used.

`-CheckOnly` performs the selected policy, active-state, architecture and custody
checks, then releases the lock without starting the PE. Its receipt explicitly
says `check_only: true` and `candidate_process_started: false`. It does **not**
load the runtime configuration through Go, authenticate a provider, open its
authorization databases or establish a serving endpoint. A successful
CheckOnly result is not a process-start or runtime acceptance result.

## Stop, update, restart and exact rollback

After the foreground runtime has exited, stage the next verified version using
the exact current digest. Stop any separately launched device-agent or owner CLI
using that app before changing versions; this launcher owns only its broker
child and is not a machine-wide process manager.

```powershell
py -3 -I scripts/release/candidate.py stage-private `
  --bundle <NEXT_BUNDLE> --manifest-sha256 <NEXT_SHA256> `
  --app-root <PRIVATE_APP> --expected-current <CURRENT_SHA256>
```

Launch again with the new exact pin and the **same external runtime config and
existing authorization history**. No data file is copied from a binary version
directory. A compatible runtime must open the existing stores normally. A
missing, corrupt, identity-mismatched or unsupported store remains a denial;
the launcher does not migrate, repair or reinitialize it.

An explicitly authorized rollback must name a previously staged target:

```powershell
py -3 -I scripts/release/candidate.py stage-private `
  --bundle <PREVIOUS_BUNDLE> --manifest-sha256 <PREVIOUS_SHA256> `
  --app-root <PRIVATE_APP> --expected-current <CURRENT_SHA256> `
  --authorize-rollback-to <PREVIOUS_SHA256>
```

The high-water version/sequence stays unchanged. A pre-runtime two-binary bundle
can remain historical staging evidence, but the foreground launcher will reject
it because it has no reviewed runtime entrypoint. For runtime upgrade/rollback
acceptance, both tested versions must contain the runtime. Compatibility must be
proven with real enrollment/replay/journal state and the actual commands. The
earlier [synthetic update smoke](PRIVATE_UPDATE_SMOKE_2026-11-18.md) proves only its
own temporary staging/sentinel/fault-recovery boundaries; it does not prove
protected-key preservation or a signed installed application.

## Prepared manual CI and its local equivalent

**CI status: PREPARED / NOT EXECUTED.** The
[manual workflow](../../.github/workflows/private-release-check.yml) has only
`workflow_dispatch`; no push, pull-request or schedule trigger. Its single job
has a 15-minute timeout, `contents: read`, and the fixed self-hosted labels
`Windows`, `X64`, `devicebridge-private-release`. That runner and its approved
checkout/tool/module cache are prerequisites, **not existing infrastructure
created or verified by this change**. Nothing registers a runner, installs an
agent/service or starts a hosted/billed job.

The operator must already have placed a clean checkout of the explicitly
approved commit at `GITHUB_WORKSPACE`. Its HEAD, the manual input and
`GITHUB_SHA` must match. There is no fetch, checkout/download action, custom
secret, external action dependency, upload, publication or automatic update.
The workflow reads its two Python bootstrap files from the exact local Git
blobs into a fresh temporary directory before executing them. Ambient Git
routing/replacement overrides cannot select another checkout or object view.
This preparation does not resolve the current native destination-authorization
block or authorize dispatch.

The independently runnable local equivalent is:

```powershell
py -3 -I scripts/release/check_private_release.py `
  --repo <APPROVED_SOURCE_CHECKOUT> --revision <REVIEWED_40_CHARACTER_COMMIT> `
  --output <NEW_OS_TEMP_OUTPUT_DIRECTORY> --go <VERIFIED_LOCAL_GO_EXECUTABLE>
```

The check requires native Windows and the exact configured host architecture/Go
version. It runs module verification, Go tests with a 120-second per-package
limit, vet, release tests, and two offline candidate builds; it compares complete
ZIP bytes. Child-command timeouts share a ten-minute workload budget, with the
workflow's 15-minute job cap outside it. Fixed phase, numeric exit/timeout and
aggregate Python test/skip counts are retained in sanitized JSON and, once the
owned output exists, `CHECK-RESULT.json`. Raw command diagnostics, credentials
and local paths are not forwarded to CI logs or that receipt.

A clean `git status` is only a checkout identity/preparation check. Actual Go
and Python tests run in a **fresh local archive whose entire file inventory and
every file's Git blob digest match the pinned commit**. Ignored inputs and edits
hidden by `assume-unchanged` or `skip-worktree` do not enter that snapshot.
Windows case aliases across every file/directory prefix are rejected before
extraction. Transforming or omitting export attributes deny the exact-source check, even
though the earlier general packager documents a broader attribute-policy limit.
The optional native tests in `Verify-WindowsCandidate.ps1` use this same source
snapshot mechanism. No source is fetched.

The selected checker and candidate Python source bytes must also match their
snapshot blobs; only Python source CRLF-to-LF normalization is accepted. The
loader reads the selected candidate source directly instead of using ignored
bytecode. A stale external tool copy or hidden tool edit is rejected before
native tests/builds. Initial trust in Python, PowerShell, Git and the bootstrap
itself remains a separate prerequisite; this is not a claim to secure a runner
already controlled by an adversary.

Run the same pinned source/config build on the other approved host before
claiming cross-host parity. The native-only release tests use synthetic PE
headers and CheckOnly; they test denial/custody, never execute those fixtures.
The short-name negative is explicitly skipped if that filesystem has no distinct
8.3 alias; no filesystem policy is changed. A suite exit code does not imply that
a skipped case ran. Real foreground serving, Ctrl+C/cleanup, update exclusion,
same-state restart, compatible upgrade/rollback and valid publisher signing
remain separate acceptance steps.

## Evidence at this change

The isolated Linux command
`python -W error::ResourceWarning -m unittest discover -s scripts/release -p 'test_*.py' -v`
discovered **36 tests: 32 passed and 4 native Windows tests were explicitly
skipped**, in 1.932 seconds. The added portable checks cover exact active pins,
missing/corrupt/tampered state, fixed runtime package mapping, update-lock
exclusion, absent shared tools and committed-source helper packaging. The
packaging unit tests use real Git and files with an explicitly synthetic Go
compiler result; they are not a real PE build claim.

Independent source reviews corrected three launcher boundaries: the external
verifier script receives native custody before its first invocation; drive roots
cannot become drive-relative paths; and config exclusion uses the pinned app
identity against every pinned config ancestor rather than lexical names alone.
The last check recognizes 8.3/long-name, drive and case aliases using native
volume/file-index identity ([Microsoft's handle information contract](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/ns-fileapi-by_handle_file_information)).
Prepared native negatives use only disposable copies.

The real-Git CI regression first demonstrated an ambient `GIT_DIR`/`GIT_WORK_TREE`
redirect accepting a different clean worktree for dirty tested source (one
failure in 0.046 seconds); after correction it passed in 0.047 seconds. Further
portable tests prove ignored/hidden input exclusion, export transformation and
omission denial, bootstrap mismatch denial, and privacy-safe phase/exit/timeout
receipts. Real Git trees exercise file/file, directory/directory and
file/directory Windows case collisions without trying to create those colliding
paths on Windows. The native selector and compiler responses in the receipt-failure test
are deliberately mocked negative fixtures, not native execution evidence.

New-source transfer to Windows was rejected by automatic approval review because
specific private-source destination authorization was not established. No
alternative transfer or policy change is attempted here. The shared-helper
refactor, native tests, actual new runtime launch and signed positive path remain
**unexecuted on Windows**. Earlier A/B/D native receipts apply to their earlier
source pins and are not relabeled as these results. A final integrated source
and real three-binary artifact record will be reported separately; the old
two-binary hashes are not reused.
