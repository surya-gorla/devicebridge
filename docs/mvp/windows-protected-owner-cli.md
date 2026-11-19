# Windows protected-key operator command

`devicectl` provides four local commands: explicit key initialization, public-key inspection, a local doctor check, and human-confirmed one-use approval for the existing guarded disposable-fixture runner. Owner and device signing keys remain behind current-user DPAPI handles; the command does not export private keys.

**Status:** component candidate. Portable command tests and Windows cross-compilation are recorded below. Native Windows execution is still required. The attempted parent validation was blocked by Windows Application Control at the installed Go compiler; no native package executed and no protection was disabled. A compiler or executable blocked by policy needs an approved build/signing path, not a workaround. This command does not complete authenticated enrollment, signed installation/update, or customer rollout gates.

## Commands and boundaries

| Command | What it does | What it requires |
| --- | --- | --- |
| `init` | Creates a new owner or device vault and emits public identity JSON. | An explicit new vault directory under an existing parent, exact tenant/owner/local profile IDs, and `--purpose owner` or `device`. |
| `public` | Opens and validates existing protected storage, then emits public identity JSON. | The original Windows account, exact purpose/binding, and a separately recorded public-key pin. |
| `doctor` | Checks protected open/pin validation and a local Ed25519 signature over a random diagnostic challenge. Optionally checks the disposable root/workspace mapping. | Existing protected state and pin. Optional root/device/workspace flags must be supplied together. |
| `approve` | Reviews and signs one exact operation, then creates a private grant file inside the owner vault. | An **owner-purpose** vault, the trusted pin, exact identity/root/workspace/op/path, and an interactive confirmation or deliberate operator acknowledgement. |

The public output explicitly states that account and enrollment checks were not performed. Locally typed identity strings are not authenticated claims. The independently authenticated broker/device path must still enforce account membership, enrollment/revocation, configured workspace mapping, durable replay state, quota, and the one-use owner grant. The command makes no network requests and does not execute the requested file operation.

The existing grant format signs tenant, owner, device, workspace ID, operation, exact relative path, grant ID and validity times. It retains its current synthetic protocol purpose/issuer. It does **not** add a signed absolute-root or byte-limit field. Approval checks the supplied root against the existing fixture's workspace marker, displays the resolved root, and repeats that check after confirmation. The current runner enforces the matching workspace plus **64 KiB per read** and **100 non-recursive directory entries**. This is a guarded fixture approval path, not an assertion that general remote workspaces or a real account have been enrolled.

## Build and inspect help

From reviewed source, in an approved Windows build environment with Go 1.25 or later:

```powershell
go build -trimpath -o devicectl.exe ./cmd/devicectl
.\devicectl.exe help
```

The binary is not automatically code-signed by this command. A Linux cross-build establishes compilation only. Non-Windows protected operations return an actionable error and do not create state.

## Initialize an owner key once

Run this in the owner's Windows session. Obtain the tenant and owner identifiers from separately trusted account configuration; the prompts below do not verify them.

```powershell
$TenantId = Read-Host 'Exact tenant ID from trusted account configuration'
$OwnerId = Read-Host 'Exact owner ID from trusted account configuration'
$KeyParent = Join-Path $env:LOCALAPPDATA 'DeviceBridge'
if (-not (Test-Path -LiteralPath $KeyParent)) {
    New-Item -ItemType Directory -Path $KeyParent -ErrorAction Stop | Out-Null
}
$OwnerVault = Join-Path $KeyParent 'owner-profile-1'
$RawIdentity = & .\devicectl.exe init --vault $OwnerVault --tenant $TenantId --owner $OwnerId --local-id owner-profile-1 --purpose owner
if ($LASTEXITCODE -ne 0) { throw 'Owner key initialization failed; inspect existing state before retrying.' }
$Identity = $RawIdentity | ConvertFrom-Json

# This public record is outside the vault; do not overwrite an existing pin.
$PublicRecord = Join-Path $KeyParent 'owner-profile-1-public.json'
New-Item -ItemType File -Path $PublicRecord -Value $RawIdentity -ErrorAction Stop | Out-Null
```

Keep the returned `public_key` in trusted enrollment/configuration. `public_key_sha256` is the full public-key fingerprint for operator comparison. The JSON is public metadata; it is not a login token or proof of enrollment. The CLI never automatically trusts a file found beside the encrypted key. Subsequent commands require the recorded `--public-key` explicitly.

`local-id` is a stable local profile identifier chosen before server enrollment. It is not the eventual server device ID. Initialize a device identity with a **different new vault** and `--purpose device`; that creates an independent key. An existing or partially initialized vault is refused. Missing or corrupt state is not recreated, and rotation/recovery is not automated.

Set reusable **public** command arguments for later invocations:

```powershell
$OwnerKeyArgs = @('--vault', $OwnerVault, '--tenant', $TenantId, '--owner', $OwnerId,
    '--local-id', 'owner-profile-1', '--public-key', $Identity.public_key)
.\devicectl.exe public @OwnerKeyArgs --purpose owner
.\devicectl.exe doctor @OwnerKeyArgs --purpose owner
```

Doctor reports local checks separately from device connection, permission-store state and clock agreement, which remain `not_checked`. Its diagnostic signature is not an operation grant and is not printed. It does not initialize, repair, enroll, revoke, approve or connect anything.

## Issue one explicitly reviewed fixture approval

Use an existing disposable fixture created through the guarded test workflow, and the device ID obtained from independently validated enrollment. The command rejects a different or unmarked workspace. The fixture must be locally available to this owner command; a remote root mapping is not inferred.

```powershell
$DeviceId = Read-Host 'Exact device ID from validated enrollment'
$Fixture = Read-Host 'Absolute path to the existing disposable fixture'
$WorkspaceId = Read-Host 'Exact workspace ID from trusted fixture/device configuration'
.\devicectl.exe doctor @OwnerKeyArgs --purpose owner --device $DeviceId --workspace $WorkspaceId --root $Fixture
if ($LASTEXITCODE -ne 0) { throw 'Local key or fixture mapping check failed.' }

$RawApproval = & .\devicectl.exe approve @OwnerKeyArgs --device $DeviceId --workspace $WorkspaceId --root $Fixture --operation read --path hello.txt --ttl 30s
if ($LASTEXITCODE -ne 0) { throw 'No acknowledged approval output; inspect the reported local failure.' }
$Approval = $RawApproval | ConvertFrom-Json
$GrantPath = Join-Path $OwnerVault $Approval.approval_file
```

Read the local review and type **`APPROVE`** followed by Enter. It shows the tenant, owner, device, workspace, resolved root, operation, exact relative path, owner-key fingerprint, one-use limit, TTL and runner caps. A piped `APPROVE` does not satisfy the interactive path: stdin and the review stream must be Windows console handles. Empty input, EOF, a different phrase, failed display or a changed fixture mapping causes denial before signing.

An operator deliberately invoking the exact request without the interactive prompt may add:

```text
--acknowledge approve-this-exact-one-use-operation
```

This flag is an explicit acknowledgement, not authentication or a technical proof that a human supplied it. Do not add it to an agent, background service, generic retry loop or automatic approval hook. The full review is still displayed. Keep that review in the owner's local console; it intentionally contains the requested paths and must not be collected as shared diagnostic logs.

Only `read` and `list` are accepted. Use `--path .` for listing the fixture root. TTL must be a whole number of seconds from **1 to 60**; the default is 30 seconds starting after confirmation. Paths must be exact, slash-separated, workspace-relative, at most 512 bytes, without traversal, alternate-stream syntax or terminal-control/formatting characters. Invalid and repeated flags are rejected rather than silently replacing the request. There is no batch, shell, write, wildcard or automatic-renewal option.

The result contains a **relative grant filename**, expiry, one-use indicator and protocol purpose. The JWT is written only to that new file, with a protected current-user-only Windows DACL and exclusive creation. Directory traversal rejects reparse points and retains handles through the write. Existing grant files are never overwritten. The command prints no JWT or private key and emits no persistent log.

The approved client may read that single file and place its contents in the existing request's approval field. Do not give the network broker the owner vault or a reusable signer. Grant files remain sensitive until expired or consumed. There is no automatic grant-file cleanup; remove known expired grant files explicitly while retaining `identity.dpapi` and the trusted public pin. A failed output write may leave a private partial file; failure does not trigger another signature or automatic retry.

## Purpose separation and limits

The vault authenticates purpose along with tenant, owner and local ID in both DPAPI entropy and the protected record. Opening an owner vault as a device key, or a device vault as an owner key, fails. `approve` hardcodes `OwnerSigning` and does not accept a purpose override.

The general `crypto.Signer` interface itself has no purpose field. Correctly selecting the protected binding and independently pinning the corresponding public key remain caller responsibilities. Same-user malware or a compromised process with a valid key handle is outside DPAPI's protection claim. This command does not provide hardware nonexportability, account authentication, or isolation between malicious processes under the same Windows account. See [ADR-0018](../adr/0018-windows-key-custody.md) for custody, path, recovery and memory limitations.

## Verification

Portable command tests use an explicit test-only custody/output provider, the actual Ed25519/JWT signer and the actual guarded fixture mapping. They cover explicit initialization, public inspection without signing, diagnostic signing without grants, exact consent, piped/empty/declined input, wrong role/pin/binding, missing state without recreation, invalid scope/TTL/path/flags, fixture changes after confirmation, one-use/exact-path enforcement, secret-free result output and sanitized failures without automatic retry.

Executed with the isolated Linux Go 1.25.14 toolchain: the CLI, key-custody and operation-authorization race suites passed; Linux and Windows-target CLI vet passed; the Windows CLI native-test binary cross-compiled; and the runnable `go run ./cmd/devicectl help` entry point returned the command reference. Tests use the protected-signer seam introduced by the separate integration change; this CLI does not duplicate that implementation.

```sh
go test -race -count=1 ./cmd/devicectl ./internal/keycustody ./internal/opauth
go vet ./cmd/devicectl
GOOS=windows GOARCH=amd64 go test -c -o <scratch-output> ./cmd/devicectl
```

Native fixture-only entry point, when an approved Windows build/execution path is available:

```powershell
go test -count=1 -v -run '^TestWindows' ./cmd/devicectl ./internal/keycustody
```

The native CLI tests exercise real DPAPI initialization/public/doctor, both role-substitution directions, an explicitly confirmed signed grant, owner-only output ACLs, exclusive creation, unsafe output-directory denial and ancestor/final junction rejection. They use disposable test folders and do not contact a device or modify Windows protection. Cross-compilation is not evidence that these native cases passed.
