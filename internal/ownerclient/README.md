# Owner-local enrollment and operation delivery

`ownerclient` connects an owner-local process to the private DeviceBridge runtime. It reuses the official MCP Go SDK, existing account-bound pairing APIs, protected Ed25519 signer handles, and existing operation-grant verification. It creates no accounts, authorization server, signing service, automatic approval, or recovery engine.

The paired runtime/executor still serves the guarded disposable workspace. A successful local protocol test does not establish real provider login policy, production client linking, a signed distribution, or public remote service availability.

## Fixed trust and request boundaries

`New(Config{ResourceID, Roots})` accepts only a canonical HTTPS **literal-loopback** resource ending in exactly `/mcp`, with an explicit root pool copied into a fresh transport. The client accepts no ambient proxy/client/transport, redirect, hostname override, insecure TLS switch, token-derived endpoint or discovery URL. Management destinations are fixed routes on that same origin; the bearer token is attached only after a second exact endpoint check.

Calls are bounded by the caller's context and a 12-second maximum per network action. Requests, headers, management responses and MCP responses have explicit size limits. Only bounded JSON responses are accepted; duplicate/case-variant object keys are rejected. Errors are fixed messages and never include server diagnostics, tokens, grants, content, or local paths. The client provides no logging callback.

Every explicit MCP action creates and closes a fresh SDK client/session. `MaxRetries: -1`, disabled standalone SSE and the absence of an OAuth handler prevent background reconnection or token-refresh replay. The transport removes replay headers and the request body-recreation callback. An HTTP authorization failure may permanently fail that SDK session; a later explicit action starts a new session. This does not automatically repeat the earlier operation.

## APIs and required owner decisions

| API | Behavior |
| --- | --- |
| `Account` | Returns the account freshly validated by the service, using its `devices:manage` route. It performs no login. |
| `Begin` | Checks the expected account, starts enrollment for an existing full device public pin, and retains the secret/challenge only in an opaque local object. |
| `Inspect` | Checks the code's name, locally derived fingerprint and durable expiry against the started enrollment, producing a review object. |
| `Approve` | Requires the exact reviewed code/fingerprint and explicit acknowledgement. The API can check correlation; it cannot prove a human supplied those values. |
| `Finish` | Uses `pairing.EnrollmentProofWithKey` only after approved review. Validates the returned account, name and complete public key against the local pin. A finish attempt is not automatically repeated. |
| `Reconcile` | Finds the exact active account-owned device for an existing full public key after an uncertain finish. Performs no signing, initialization, reenrollment or key replacement. |
| `RevokeDevice` | Rechecks the expected account immediately before explicit acknowledged revocation of the selected device. No automatic retry or reenrollment follows. |
| `Submit` | Takes an existing signed grant, exact identity/operation/path, public owner-key pin and caller-retained operation ID. It has no signing-key parameter or signing path. |
| `Status` | Uses a fresh MCP request to retrieve only the bounded operation metadata schema. It accepts no grant and returns no file content. |

The caller opens a **DeviceIdentity** handle for enrollment. Generic `crypto.Signer` does not convey purpose; the CLI enforces that purpose through `keycustody.Open` with the recorded binding/pin. An owner signing handle never belongs in the broker. `devicectl approve` remains the separate existing local owner-signing command.

`Submit` checks a grant's current signature, identity, operation, path and expiry using an isolated existing `opauth` verifier. That local check does not replace the device's durable one-use/revocation enforcement. It does not change or initialize any device replay database. The grant binds its identity, operation and relative path; the separate journal ID is a caller-supplied recovery key, not a newly added signed grant claim.

The coordinator persists enrollment expiration in Unix seconds. The client normalizes `Begin`'s possibly fractional timestamp to that exact durable boundary before comparing `Inspect` or accepting confirmation.

## CLI flow

The variables below represent existing trusted operator configuration and explicitly selected files. They contain no example credential or invented enrolled identity. `DEVICEBRIDGE_ACCESS_TOKEN` must already contain a token from the configured provider; it is an environment-variable **name**, never a token command-line argument. The runtime's `LoadClientConfiguration` loads only the fixed endpoint and public roots from the protected profile, without opening broker databases or reading its provider secret or TLS private key.

```powershell
.\devicectl.exe account --config $Profile --token-env DEVICEBRIDGE_ACCESS_TOKEN
```

Use that verified tenant/owner when explicitly initializing a new device-purpose vault, or open the already initialized vault with its separately recorded public pin. `enroll` itself never initializes a vault:

```powershell
.\devicectl.exe enroll --config $Profile --token-env DEVICEBRIDGE_ACCESS_TOKEN `
  --vault $DeviceVault --tenant $Tenant --owner $Owner --local-id $LocalID `
  --public-key $DevicePublic --name $DisplayName --result-file $NewReceiptFile
```

Enrollment displays the account, device name, public pin, code, fingerprint and expiry. It requires an interactive console and the exact `ENROLL <code> <fingerprint>` response. There is no CLI flag that automatically supplies enrollment consent. The exact six-field finish receipt goes to the newly created protected file; stdout reports only its device ID and that the receipt was saved.

After a lost finish response, reconcile the existing key into a new protected file:

```powershell
.\devicectl.exe reconcile --config $Profile --token-env DEVICEBRIDGE_ACCESS_TOKEN `
  --vault $DeviceVault --tenant $Tenant --owner $Owner --local-id $LocalID `
  --public-key $DevicePublic --result-file $NewReceiptFile
```

If a process stops before finishing enrollment, a pending enrollment may expire without creating a device. Failed reconciliation is not permission to initialize or replace keys. The existing runtime/device profile APIs retain their explicit initialization and existing-state startup rules.

Prepare and retain an operation ID and exact request before issuing the separate owner approval. Submit the existing protected grant file promptly; the existing grant lifetime remains at most 60 seconds:

```powershell
.\devicectl.exe submit --config $Profile --token-env DEVICEBRIDGE_ACCESS_TOKEN `
  --tenant $Tenant --owner $Owner --device $DeviceID --workspace $WorkspaceID `
  --owner-public-key $OwnerPublic --operation read --path $RelativePath `
  --grant-file $ExistingGrantFile --operation-id $RetainedOperationID `
  --result-file $NewResultFile

.\devicectl.exe status --config $Profile --token-env DEVICEBRIDGE_ACCESS_TOKEN `
  --device $DeviceID --operation-id $RetainedOperationID
```

Use `--operation list --path .` only with the corresponding exact list approval. Missing/empty IDs are rejected; the client never generates one. An explicit duplicate with the same still-valid grant/request may return metadata but no content. After grant expiry, use `status`; the client does not refresh or reissue approval. An unknown/failed outcome does not authorize automatic new work.

`submit` returns content only through its explicit protected result file; stdout contains operation metadata and a saved-result flag. An API caller instead receives the intentional `Result` value and owns its handling. A lost initial response or failed result-file write can leave only recoverable metadata, because the service does not cache file contents. Do not automatically execute again to recover missing content.

The operator stop path is explicit revocation:

```powershell
.\devicectl.exe revoke --config $Profile --token-env DEVICEBRIDGE_ACCESS_TOKEN `
  --tenant $Tenant --owner $Owner --device $DeviceID
```

The CLI displays the freshly verified account and selected device, then requires the exact `REVOKE <device> <tenant>/<owner>` response. The client rechecks the account before sending the acknowledged revocation. A revoked or uncertain device is never reenrolled automatically.

## Protected files and failure behavior

CLI output preflight requires an existing owner-only private directory and an absent output leaf. It does not reserve that name; the final write exclusively creates through the shared `keycustody.PrivateDirectory` handle API. A race or failed write remains an explicit failure, with any private partial file preserved for inspection. Nothing is overwritten, permission-repaired or silently deleted.

Grant reads and receipt/result writes reuse native current-user owner/DACL checks, non-reparse parent traversal, single-link leaf validation and bounded handle-relative I/O. Non-Windows protected-file operations fail closed; portable tests use explicit test dependencies or intentional returned API values. No plaintext key export is introduced. Same-user malware remains outside the DPAPI/current-user protection boundary.

Grant, receipt and result files contain plaintext data protected by current-user filesystem access controls. Signing private keys remain inside the separate DPAPI-protected key vault.

## Source and reuse decisions

- **KEEP:** the repository-pinned official MCP Go SDK, `resourceauth` guard/verifier, account-bound `pairing` APIs, `opauth` verifier and `keycustody` native file checks. No new JWT account-verification path or broker was added.
- **ADAPT:** the context-bound session persistence and explicit terminal/uncertain outcome handling identified in the [recorded competitor source review](../../docs/competitive/DECISION_REVIEW_2026-11-18.md). This client uses its fixed trusted resource and retained request identity; it does not copy competitor credential, raw-argument logging or fail-open execution paths.
- **BUILD:** the small owner-local protocol/CLI adapter because existing components did not deliver reviewed enrollment consent or protected one-use grants through the composed service.

The package adds no external dependency. The CLI's native file boundary is implemented once in the shared key custody helper.

## Executed verification — 2026-11-18

Toolchain: official Go 1.27.4 on Linux, `GOTOOLCHAIN=local`, `GOMAXPROCS=2`, `GOMEMLIMIT=512MiB`, using the existing local module/build caches.

```sh
go test ./internal/ownerclient ./cmd/devicectl -count=1 -timeout=60s
go test -race -p=2 ./internal/ownerclient ./cmd/devicectl -count=1 -timeout=90s
go vet ./internal/ownerclient ./cmd/devicectl
GOOS=windows GOARCH=amd64 go test -c -o /workspace/scratch/89f109d9b55d/ownerclient-windows.test.exe ./internal/ownerclient
GOOS=windows GOARCH=amd64 go test -c -o /workspace/scratch/89f109d9b55d/devicectl-owner-network-windows.test.exe ./cmd/devicectl
```

The ordinary package runs passed in 0.308 and 0.028 seconds. The final complete race runs passed in **1.864 and 1.310 seconds** respectively. Vet and both Windows/amd64 cross-compilations passed. The dedicated native protected-file test is `TestProtectedOwnerFilesRejectOverwriteAndHardlinkAliases`; its binary was compiled but was not executed on Windows in this verification.

The protocol suite uses real local TLS, the existing live-introspection verifier/HTTP guard against a test provider, actual account-bound enrollment and device proof, and the official MCP client/server SDK. MCP outcomes in this package's fixture are controlled synthetic values; they are not a claim of real device-file execution. The separate runtime integration suite owns the actual journal/device path. CLI tests explicitly substitute custody, file I/O and service dependencies to verify consent, key-purpose selection, exact arguments and diagnostic privacy; the existing local approval tests remain unchanged.

Negative checks include untrusted/mutated roots, alternate endpoints, ambient transports/proxies, redirects, ambiguous/oversized responses, invalid tokens, cancellation, consent mismatch, wrong account/key/pin, expired enrollment, lost finish reconciliation, missing operation IDs, changed/expired grant scope, lost operation responses without retry, fresh scope/token revocation, metadata-only status, failed protected output, unavailable existing vaults and unsupported non-Windows protected file I/O.

An independent bounded source review found no material forwarding, retry, consent, pin-binding or output-disclosure objection. An early test-fixture cleanup wait was corrected; protocol testing also exposed and corrected the Begin/Inspect expiry precision mismatch described above. No new native Windows execution, real human login/MFA policy, public exposure or signed-release acceptance is claimed by these results.
## Retained request workflow — 19 November 2026

Use the [retained-request guide](../../docs/runtime/RETAINED_REQUEST_WORKFLOW.md)
for the new `prepare`, `approve-request`, `submit-request` and `status-request`
forms. They preserve a request before approval, reuse the original authority
checks and never treat the unsigned request file as permission. The older
explicit-flag commands below remain supported. Current acceptance and source
pins are recorded through [issue #62](https://github.com/surya-gorla/devicebridge/issues/62).
