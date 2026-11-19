# Private Windows candidate preparation

**Status: preparation tooling, not a customer installer or an authorized release.**
The build, verify and stage commands below create private artifacts, copy them
into an explicit temporary app directory, and preserve bounded version history.
They do not run the packaged programs, enroll a device, create a service, change a
firewall or security policy, request administrator rights, sign software, or
publish a release. Every machine-readable success keeps
`customer_release_authorized: false`.

The separate [foreground runtime workflow](PRIVATE_RUNTIME_PACKAGE_2026-11-18.md)
adds a third binary and a fixed launcher for an already initialized private
runtime. Its signed default, explicit unsigned private-test mode and current
native acceptance limits are described there. It does not turn the earlier
synthetic staging smoke into an ordinary installer.

## Existing entrypoints and reuse decision

The existing Makefile builds `gateway-go`. The existing
`scripts/handoff/Verify-Windows.ps1` runs source/evidence checks; it is not an
installer. The Python evidence verifier already demonstrates bounded manifest
hashes and path checks. This workflow adapts that standard-library pattern and
uses the existing Go toolchain and pinned module graph. No installer framework,
updater daemon, broker, package manager or signing implementation is added.

| Entrypoint | Candidate decision |
| --- | --- |
| `cmd/device-agent` | Include: explicit local read/list preview plus separately configured private foreground device execution and disposable-workspace preparation. No background service is installed. |
| `cmd/devicectl` | Include when its implementation is present in the pinned commit: local protected-key init/public/doctor and explicit fixture approval. Packaging fails if the command is absent. |
| `cmd/devicebridge` | Include: private configuration import, explicit initial state creation, and configured foreground HTTPS/MCP/WSS serving. The launcher exposes only `serve --config`; configuration and authorization history remain outside the replaceable app. |
| `cmd/mcp-local-go` | Exclude by default: local development MCP server. |
| `cmd/gateway-go`, `cmd/broker-go` | Exclude by default: synthetic/loopback server paths. |
| Demo, simulator, pairing-lab and benchmark commands | Exclude by default: disposable test tools, fake account seams or load tooling. |
| Rust broker/gateway | Not in this Windows app candidate; existing Rust contract/conformance work remains separate. |

`scripts/release/candidate.json` lists binary names and their exact main-package
paths. Add a reviewed entrypoint there when the application path changes. The
packager accepts only `./cmd/<name>` packages and bounded `.exe` names.

The earlier pinned DeskMCP review supplies update-policy negative scenarios
([source and execution evidence](../competitive/executed-oss-reuse-decision-2026-11-17.md)).
Its allowance for absent Authenticode evidence does not satisfy this gate. The
native verifier requires a real valid signature, an explicitly approved
certificate digest and a timestamp certificate. No upstream implementation code
or signing bypass is imported.

## Build an exact private candidate

Prerequisites are already trusted local Git, Python **3.12+**, the exact Go
version in the config, and previously downloaded module-cache contents. The
script does not install tools or fetch dependencies. It forces local toolchain,
offline module use, `GOWORK=off`, `GOENV=off`, read-only module selection,
`CGO_ENABLED=0`, the configured Windows architecture, and fixed architecture
baseline flags. `go mod verify` must pass.

The current candidate pin is **Go 1.27.4**. The official release history lists
that patch on 10 November 2026 and supports the 1.27 and 1.26 families under its
two-major-release policy. Earlier 1.25.14 results below are historical build
evidence. Final candidate validation uses the current supported pin.
Sources: [release policy/history](https://go.dev/doc/devel/release),
[official download metadata](https://go.dev/dl/?mode=json).

The source comes from `git archive` of an exact resolved commit, limited to
`go.mod`, `go.sum`, `cmd`, `internal` and, for a runtime bundle, the four declared
release-tool files. Ordinary source edits and untracked
source files are not inputs. The command pins `core.autocrlf=false` and
`core.eol=lf` so host checkout defaults do not change archive line endings.
Explicit Git archive attributes, including committed attributes and local
`info/attributes` overrides, can still transform or omit archived bytes; use
the same reviewed attribute policy on both build hosts. This is not a general
raw-Git-blob extraction guarantee. Source links and special files are rejected.
The build uses `-trimpath -buildvcs=false -ldflags=-buildid=`. Artifact and notice
ordering uses case-sensitive relative POSIX path/name strings. The ZIP contains
fixed timestamps and modes and sorted uncompressed entries. Reproducibility
must still be measured with the chosen source, toolchain, attributes and target;
these flags are not a universal reproducible-build proof. The observed host
default correction and its scope are recorded in
[the reproducibility evidence](REPRODUCIBILITY_2026-11-18.md).

From the repository root in PowerShell, choose a new temporary parent:

```powershell
$work = Join-Path $env:TEMP ('devicebridge-private-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$bundle = Join-Path $work 'candidate'
$go = (Get-Command go).Source
py -3 scripts/release/candidate.py build `
  --repo . --revision <REVIEWED_40_CHARACTER_COMMIT> `
  --config scripts/release/candidate.json --output $bundle --go $go
```

The command emits the exact source commit, manifest SHA-256 and ZIP SHA-256. The
output directory and sibling `.zip` must not already exist. Run it twice into
different destinations and compare the resulting hashes before recording a
reproducibility claim. Building Windows executables on Linux is a crossbuild,
not Windows acceptance.

The bundle contains the PE binaries, a canonical manifest/checksum index,
build config, source `go.mod`/`go.sum`, linked dependency versions and Go `h1`
integrity sums, and the exact module license/notice texts found in their pinned
module directories. Go's own license is included. Missing notices or replaced
modules deny packaging. The inventory describes linked Go modules for the
selected target; it is not a complete legal review or a signed SBOM.
Runtime bundles also contain the matching launcher, shared custody/signature
helper, strict verifier and portable manifest tool under `tools/release/`.
Those tools are manifest artifacts, not an independently trusted bootstrap:
verify them using a separately trusted tool copy before invoking bundled code.

The repository had no root DeviceBridge LICENSE/NOTICE when this workflow was
prepared. Private candidate notices do not decide the product's distribution
license. That decision remains a customer-release gate.

## Integrity and real signature verification

The expected hash must come from a separately trusted review/build channel.
A hash shipped beside an untrusted download does not authenticate its publisher.
Check the ZIP hash before extracting it into a new isolated directory, then
check the extracted bundle:

```powershell
py -3 scripts/release/candidate.py verify `
  --bundle $bundle --manifest-sha256 <TRUSTED_MANIFEST_SHA256>
```

Verification checks the exact file set, canonical relative Windows-safe paths,
file type, absence of symlinks/reparse paths/hard links, size/digest, PE
architecture, config consistency and required dependency notices. Bounds are
eight binaries, 128 artifact records, 128 MiB per file and 256 MiB total.
Errors use fixed categories rather than echoing arbitrary input paths.

The Go-built candidate is unsigned. There is no certificate provisioning or
signing action here. A separately approved signing process can sign a disposable
copy of its listed binaries using the real publisher identity and timestamp
service. Signing changes executable bytes; preserve the original manifest and
reseal that copy into a new directory:

```powershell
py -3 scripts/release/candidate.py reseal-private `
  --bundle <SIGNING_COPY> --original-manifest-sha256 <ORIGINAL_TRUSTED_SHA256> `
  --output <NEW_PRIVATE_BUNDLE_DIRECTORY>
```

Resealing allows changes only to the listed binary bodies. All nonbinary
artifacts must still match the original pin. It records the original manifest
digest and explicitly reports `signature_verified: false`. It does not prove
that changed bytes are only an Authenticode envelope or that signing occurred.
Review the signing pipeline and verify the new immutable bundle natively:

```powershell
.\scripts\release\Verify-WindowsCandidate.ps1 `
  -Bundle <NEW_PRIVATE_BUNDLE_DIRECTORY> `
  -ManifestSHA256 <NEW_TRUSTED_MANIFEST_SHA256> `
  -AllowedSignerSHA256 <APPROVED_CERTIFICATE_DER_SHA256>
```

The PowerShell script obtains `Get-AuthenticodeSignature` observations itself;
it does not trust JSON supplied as signature evidence. Every binary must have
`Valid` status, a signer certificate whose **SHA-256 of DER bytes** exactly
matches the external allowlist, and a timestamp certificate. It rechecks bundle
integrity with native handles held on the manifest and every declared artifact.
File handles deny write/delete sharing, while directory handles deny rename and
reject reparse points. Those handles remain held through the hash, manifest and
signature observations so a pathname cannot deliberately present different
bytes to each check. A failed handle acquisition or `Add-Type`/OS policy denial
stops verification. This custody code still requires native replacement and
sharing-compatibility tests; Linux review does not prove those Windows results.
An ordinary certificate thumbprint may
use a different hash algorithm; do not substitute it for the specified pin.
Certificate rotation needs a deliberate allowlist change through the trusted
review channel. No unknown-signer fallback or absent-signature exception exists.

## Native tests and historical Windows evidence

For the clean matching source checkout, the native script can additionally run
the existing Go tests and vet:

```powershell
.\scripts\release\Verify-WindowsCandidate.ps1 `
  -Bundle <SIGNED_PRIVATE_BUNDLE> -ManifestSHA256 <TRUSTED_SHA256> `
  -AllowedSignerSHA256 <APPROVED_CERTIFICATE_DER_SHA256> `
  -RunNativeTests -SourceRoot <CLEAN_PINNED_SOURCE_CHECKOUT>
```

It requires the pinned commit and Go version, actual Windows host OS and matching
host architecture, then runs `go test -count=1 -timeout=120s ./...` and
`go vet ./...` with offline/local toolchain settings. It restores process
environment settings afterward. A Windows policy denial stops the command.
There is no execution-policy bypass, Defender change, admin request or compiler
substitution.

The initial preparation attempt recorded below was blocked by Windows
Application Control at `compile.exe`; no package test ran in that attempt.
Later source pins have separate successful native receipts, including the
two-binary cross-host build and temporary update smoke. They do not validate a
new source pin or the shared helper/foreground launcher introduced afterward.
New-source native transfer is currently blocked by automatic approval review;
the [runtime packaging record](PRIVATE_RUNTIME_PACKAGE_2026-11-18.md) explicitly
marks its native checks unexecuted. No policy or trust change is attempted.

## Temporary staging, upgrade and rollback

The private stage directory must already exist, be empty at initialization,
contain no link/reparse component, and be strictly below the OS temporary
directory. Initializing a populated directory is denied. Nothing modifies
Program Files, PATH, the registry, services, startup tasks, user workspaces,
owner vaults or permission/enrollment/operation databases.

```powershell
$app = Join-Path $work 'isolated-app'
New-Item -ItemType Directory -Path $app | Out-Null
py -3 scripts/release/candidate.py init-private-app --app-root $app
py -3 scripts/release/candidate.py stage-private `
  --bundle $bundle --manifest-sha256 <FIRST_SHA256> --app-root $app
```

Later upgrades require the exact current active digest:

```powershell
py -3 scripts/release/candidate.py stage-private `
  --bundle <NEXT_BUNDLE> --manifest-sha256 <NEXT_SHA256> --app-root $app `
  --expected-current <CURRENT_SHA256>
```

Each version lives in `versions/<manifest-digest>`. The current version is
verified before changing the private `state.json` pointer. The new version is
copied using only verified manifest paths, verified again, then the pointer is
replaced. No executable runs and no health/connection success is inferred.
An update must retain the active application's CPU architecture.
There are at most eight retained versions; reaching capacity denies new work.

A lower sequence/version, or reuse of an older sequence, requires both the exact
current digest and explicit authorization of a **previously staged** target:

```powershell
py -3 scripts/release/candidate.py stage-private `
  --bundle <PREVIOUS_BUNDLE> --manifest-sha256 <PREVIOUS_SHA256> --app-root $app `
  --expected-current <CURRENT_SHA256> --authorize-rollback-to <PREVIOUS_SHA256>
```

The sequence/version high-water values do not decrease on rollback. An unknown
older bundle, mismatched current revision, missing/corrupt state, altered active
files or interrupted-operation lock denies the change. The tool never silently
deletes a lock, resets history, removes old versions or clears permission state.
A leftover lock, unrecorded version directory or partial candidate needs manual
inspection in that disposable app directory. Local metadata does not provide
protection against an administrator restoring an older valid history.

An ordinary installer still needs signed distribution, a chosen application
directory and Windows ACL model, process quiescence, checked state-schema
compatibility, explicit migration/backups, health/owner-consent checks, and
tested recovery before activation. Keep private keys and authorization databases
outside replaceable binary directories. Rollback must preserve used grants,
revocations and operation history; it must never make old permissions reusable.
These requirements are a design boundary, not features implemented by the
temporary pointer exercise.

The [private update smoke](PRIVATE_UPDATE_SMOKE_2026-11-18.md) automates this
temporary workflow with two explicit candidate pins, synthetic persistent-state
sentinels and three real child-process interruption boundaries. Its supervised
recovery applies only to the fresh app and stopped children it creates. It is
not a general stale-lock remover or a signed installed-agent acceptance test.

## Executed verification

`python -m unittest discover -s scripts/release -p 'test_*.py' -v` passed
**10 tests** on Python 3.12.14. Cases cover tampering, trusted pins, unsafe paths,
unexpected files, wrong architecture, missing state, retained locks, version
capacity, exact rollback authorization and unchanged high-water state. Signer
cases are explicitly portable policy tests with supplied observations; no
certificate or native Authenticode result was fabricated.

The first real artifact proof built **device-agent only** from commit
`54a6b638a16c67024791726c70990996fd9eb4e9` with Go 1.25.14 Linux/amd64 targeting
Windows/amd64. At that pin, `devicectl` was not yet committed. Two isolated
builds produced identical unsigned ZIP bytes:

| Item | Executed result |
| --- | --- |
| Manifest SHA-256 | `c3380df9ff2ca91d8b9481191681700bd634b1565eff32f657c0d598f5d425dd` |
| ZIP SHA-256 | `89ef08c163188a8d91952dd1b2232558e8bad4c619f440251fd943034dbcd356` |
| Real PE SHA-256 | `23f3a42f773b973d1b69e71d9fe274f83f1c2379af31a6ef9796443e8110c5d4` |
| Real PE size | 3,049,984 bytes |
| Valid manifest CLI check | Exit 0, seven artifacts verified |
| One-byte mutation of real PE | Exit 1, digest mismatch |
| `verify --customer-release` | Exit 1, private candidate has no release authorization |
| Native Authenticode / native Windows tests | Not passed; see blocker above |

### Historical two-binary integrated candidate

The default manifest was subsequently built twice from integrated source
`25d360c947534f5ec426819cbafdd2cb9b910db7`, with the same local Go version,
architecture and offline settings. Both ZIPs were byte-identical. The detailed
module/version/integrity/notice inventory and command outcomes are recorded in
[verification-2026-11-18.json](verification-2026-11-18.json).

| Item | Executed result |
| --- | --- |
| Manifest SHA-256 | `c98327929149ddef282def976a80dc6abf4005a2ecc1a2c261c61d75a4746939` |
| ZIP SHA-256 | `01d90e7db7e1565fc2bccfb6315a251dbe9719cfea3e73cb34d56aa8d092fb7b` |
| ZIP size | 14,615,809 bytes |
| `device-agent.exe` | 3,049,984 bytes; SHA-256 `23f3a42f773b973d1b69e71d9fe274f83f1c2379af31a6ef9796443e8110c5d4` |
| `devicectl.exe` | 11,518,976 bytes; SHA-256 `1edb5738bd7c8d2d10a5ca0bd3fcb6ead36bda616b11289b99e51fb1499dae1a` |
| Verified manifest records | 23 |
| External Go modules / notice files | 12 modules; 16 license, patent and notice files including Go's license |
| One-byte mutation of real `devicectl.exe` | CLI exit 1, digest mismatch |
| Customer-release request | CLI exit 1, authorization absent |

These are unsigned private artifacts. The integration owner separately observed
zero current-user code-signing certificates. The source review identified a
before/after-only Authenticode byte-substitution gap; the native handle-custody
correction above received a second source review with no remaining material
objection. No native lock/reparse/signature acceptance test ran. Source changes,
signing and a different toolchain require fresh artifact hashes and native
checks; these measurements do not approve a later release.
