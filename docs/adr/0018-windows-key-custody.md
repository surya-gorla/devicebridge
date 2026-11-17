# ADR-0018: current-user Windows protection for separate signing identities

Date: 18 November 2026 (Asia/Kolkata). Status: implemented component candidate, pending native Windows execution and independent review. This does not approve customer rollout or a broader permission model.

## Decision and reuse evidence

Use the existing `golang.org/x/sys/windows v0.45.0` DPAPI bindings and the Go standard library's Ed25519 implementation. Add no dependency, private-key export API, network endpoint or plaintext fallback. Keep owner signing outside the broker.

Source inspected before implementation:

| Source | Observed handling | Decision |
| --- | --- | --- |
| [DeskMCP `platform-secret-store.ts`](https://github.com/edmen12/deskmcp/blob/ee228a439b5468ce62f289b609bcc4ea34e6ec8d/src/platform-secret-store.ts), Apache-2.0 | Windows secret storage calls CurrentUser `ProtectedData` through a PowerShell subprocess, uses common application entropy, temporary-file replacement and best-effort `chmod`. | **ADAPT the OS-protection principle**, not the subprocess/export/update API. DeviceBridge needs role/context binding, explicit initial creation and checked Windows ACLs. No source copied. |
| [Desktop Commander MQTT enrollment](https://github.com/wonderwhy-er/DesktopCommanderMCP/blob/bce370e9395f5bc74eda34913e5ae1dee48df8f8/src/remote-device/mqtt/mqtt-enrollment.ts) and [device session saving](https://github.com/wonderwhy-er/DesktopCommanderMCP/blob/bce370e9395f5bc74eda34913e5ae1dee48df8f8/src/remote-device/device.ts), MIT | Private credential JSON is written atomically with mode `0600`; the MQTT source explicitly notes inherited ACL behavior on Windows. Corrupt existing cache does not silently replace keys. | **KEEP the no-silent-replacement invariant; REJECT plaintext JSON plus mode bits as Windows key custody.** No claim about proprietary broker internals or uninspected paths. |
| [x/sys/windows v0.45.0](https://pkg.go.dev/golang.org/x/sys@v0.45.0/windows), BSD-3-Clause | Existing `CryptProtectData`, `CryptUnprotectData`, security-descriptor, handle-relative `NtCreateFile` and filesystem primitives. Source and its `TestNtCreateFileAndNtSetInformationFile` were inspected in the pinned module. | **REUSE** maintained OS wrappers rather than implementing encryption or adding a secret-store library. Existing redistribution notices remain applicable. |

Microsoft documents DPAPI's [current-user scope and MAC](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata), [decryption/integrity limitations](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptunprotectdata), [file security descriptors](https://learn.microsoft.com/en-us/windows/win32/fileio/file-security-and-access-rights), and [handle-relative file options](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntcreatefile). Sources inspected 18 November 2026 (Asia/Kolkata). These are API contracts, not evidence that our Windows implementation has executed successfully.

## API and trust boundaries

`internal/keycustody` exposes:

```go
binding := keycustody.Binding{
    Tenant: "tenant", Owner: "owner", LocalID: "local-enrollment-1",
    Purpose: keycustody.DeviceIdentity, // or OwnerSigning in a separate vault
}
handle, err := keycustody.Initialize(newDirectory, binding)
// Record handle.Public() in trusted enrollment/configuration, then close.
handle, err = keycustody.Open(directory, binding, enrolledPublicKey)
// handle implements crypto.Signer and Close; there is no private export.
```

The stable `LocalID` is chosen locally before enrollment and is **not** the server-assigned device ID. Tenant/owner/local identifiers use the existing project's bounded identifier style. Valid strings are not authenticated identities: the caller must supply trusted account/configuration values. The expected public key must come from trusted enrollment/configuration, not from an untrusted file beside the encrypted key.

Each explicit `Initialize` creates a **new directory** under an already-existing parent. Owner and device purposes require separate calls/vaults and independent random Ed25519 keys. Existing or partly initialized directories cause an error. A failed write/readback leaves a denied partial state for explicit operator inspection; there is no implicit repair, deletion or fallback. Rotation/recovery requires an explicit new identity and corresponding enrollment action, not silent reuse of the old server identity.

The encrypted binary record contains a format marker, the SHA-256 binding digest, a seed and its public key. Its outer record has a strict marker/length and a 64 KiB bound. Current-user DPAPI uses the binding digest as optional entropy and `CRYPTPROTECT_UI_FORBIDDEN`; it never requests machine-wide protection or a prompt. After decrypting, exact format/context and the seed-derived public key must match the inner public key and external pin. Thus a successful OS call with invalid plaintext still fails validation.

`Sign` accepts only ordinary Ed25519 (`crypto.Hash(0)`, no Ed25519ph/context) and messages up to 1 MiB. It reloads storage and validates DPAPI/context/public pin for every signature; key-file deletion, corruption, sharing failure or ACL change cannot fall back to a cached private key. Private bytes are cleared after use on a best-effort basis. `Public` returns a copy from the validated open; `Close` disables the handle. This package neither revokes enrollment nor replaces operation-grant checks.

## Filesystem behavior

Only bounded absolute local drive paths are accepted. UNC/device/alternate-stream paths, relative/dot components, reserved device names and trailing dots/spaces are denied. The drive must be fixed, resolve to its own volume root and support persistent ACLs; SUBST/redirected roots are rejected. Existing parent directories are not created or have permissions altered.

Traversal opens one component at a time relative to already-held directory handles. Every component uses `FILE_OPEN_REPARSE_POINT` and handle-based attribute validation; reparse points are rejected. The implementation does not rely on a path `Lstat` followed by a separate ordinary open, nor on the inconsistent user-mode documentation around `OBJ_DONT_REPARSE`. Directory handles deny delete sharing during the operation. The private file opens without sharing, must be a disk file with one hard link, and is bounded before and during reading.

The new vault directory and file receive a protected DACL containing exactly one full-access ACE for the current process user, with that user as owner. The same owner/DACL/ACE conditions are checked through handles before use. Broad/inherited/null ACLs are not accepted or automatically repaired. DPAPI additionally checks the effective thread user against the selected process user while pinned to that OS thread.

## Limits and remaining integration work

- DPAPI is protection at rest, **not** TPM-backed or nonexportable hardware custody. Same-user malware, a compromised signing process, an administrator or applicable recovery credentials remain outside this protection claim. A roaming profile can change same-machine assumptions; no cryptographic machine binding is claimed.
- Separate purposes/files prevent accidental role/context substitution, not isolation between malicious processes running as the same Windows user. Keep the owner signer out of network-broker processes and add OS separation if the threat model requires it.
- A copied old valid record with the same binding/public key is not rollback-detectable here. Durable grant replay/revocation and enrollment state remain separate authorities. This package must not be used as a substitute for them.
- Best-effort clearing does not guarantee erasure of compiler/runtime copies, crash dumps or paging. It is not a locked-memory claim.
- Only initialization is writable. There is no backup recovery, key rotation, installer, service registration, identity-provider flow, customer-device operation or new command/write capability here.
- Non-Windows runtime initialization/open returns `ErrUnsupported` without touching disk. Portable envelope/lifecycle tests use explicit unexported test doubles; they do not establish Windows protection.

The parent integration must use `crypto.Signer` seams rather than recovering raw bytes for the existing pairing/operation-signing code. Existing account authentication and one-use permission checks remain required. Successful native tests qualify this component only; signed installation/update/rollback and the full release gate remain separate.

## Validation and native entry point

Executed on isolated Linux with Go 1.25.14, `GOTOOLCHAIN=local`, `GOMAXPROCS=2`, `GOMEMLIMIT=512MiB` and the existing dependency cache:

- `go test -race -count=1 ./internal/keycustody`: passed portable envelope, context/pin, initialization-failure, missing/corrupt storage, signer-option, concurrency and non-Windows-denial tests, plus fuzz seeds.
- `go test -run '^$' -fuzz FuzzEnvelope -fuzztime=3s ./internal/keycustody`: passed 95,590 bounded fuzz executions; this exercises the portable parser with a test protector, not DPAPI.
- `go vet ./internal/keycustody` and `GOOS=windows GOARCH=amd64 go vet ./internal/keycustody`: passed.
- `GOOS=windows GOARCH=amd64 go test -c -o <scratch-output> ./internal/keycustody`: compiled the Windows implementation and native tests. **This is compilation, not native execution.**

Native fixture-only entry point on the authorized Windows host:

```powershell
go test -count=1 -v -run '^TestWindows' ./internal/keycustody
```

Native tests generate disposable keys in `t.TempDir()`. They cover DPAPI round-trip/reopen, separate purposes, wrong context/pin/effective-user guard, corrupt/missing files, unsafe file/directory ACLs, hard links, locked reads, and ancestor/final junction rejection. The junction fixture uses Win32 directly, without shell commands or changes to Windows protection. The mismatched-SID guard test does not constitute a cross-account DPAPI experiment. Native execution and any failed/skipped checks must be recorded before calling those cases passed.
