# Run the private DeviceBridge runtime

Updated 18 November 2026. This guide describes the composed **private** profile implemented on the runtime feature branches. It is an engineering operation guide, not authorization to publish an endpoint or distribute an unsigned release. Exact acceptance results and remaining gates are maintained in [issue #62](https://github.com/surya-gorla/devicebridge/issues/62). [ADR-0020](../adr/0020-private-runtime-composition.md) explains the authority and recovery decisions.

## What this profile supports

The service combines an externally configured access-token verifier, account-bound device enrollment, certificate-verified TLS/WSS, a ready device executor, separate one-use owner approval and durable operation status. The service stays on a canonical numeric loopback address. The device executes bounded UTF-8 reads and non-recursive directory listings inside a newly marked disposable test workspace. Read output is limited to 64 KiB and listings to 100 entries.

Three executables have separate roles:

| Command | Role |
| --- | --- |
| `devicebridge` | Initialize new service state explicitly; serve existing state with TLS, account management and MCP. |
| `device-agent` | Prepare a disposable workspace; bind existing enrollment and protected device identity to new permission state; run the device in the foreground. The older explicit local `-root` read/list utility remains separate. |
| `devicectl` | Manage protected local keys and deliberate owner approvals; authenticate account requests; enroll/reconcile/revoke; deliver an existing grant; retrieve durable status. |

This profile does not expose public remote access, launch a Windows service, configure autostart, log into an identity provider, issue provider access tokens, create a production certificate or grant general filesystem/shell access. Broader product capabilities and later GUI control remain governed by the existing project decisions.

## Prerequisites and trusted inputs

Use an existing, approved private build under the same Windows account that owns its protected keys. Native Windows key custody requires a fixed local volume with persistent ACL support. Do not relax Application Control, change trust stores, use administrator access or treat a cross-compiled binary as native acceptance.

Supply these operator-controlled inputs before initialization:

- A fixed unused numeric loopback address and port, for example `127.0.0.1:37443`. The MCP audience/resource is exactly `https://127.0.0.1:37443/mcp`; the device endpoint is exactly `wss://127.0.0.1:37443/paired/connect`.
- A server certificate valid for that loopback IP, its matching private key and an explicit root certificate bundle. The service verifies the leaf, server-auth usage, IP SAN, chain and current validity. It never falls back to unverified TLS.
- An approved external provider issuer, token mode (`opaque` or `jwt`), live introspection endpoint and client credentials. JWT mode additionally requires the configured JWKS URL. Endpoints must meet the existing same-issuer-host policy. The provider must enforce audience, expiry, client and scope policy, plus the repository's provider-specific `principal_type=user` and `tenant_id` assertions. These claims need a real issuance policy; editing a client request does not establish them.
- Provider credentials and access tokens delivered through the launching process's named `DEVICEBRIDGE_*` environment variables. Do not put their values in CLI arguments, configuration JSON, logs or source control. This guide does not prescribe credential acquisition or fabricate an approved provider policy.
- New absolute directories for configuration, broker state, separate owner/device key vaults, and device permission state. Choose directories below an existing owner-controlled parent. Preserve existing installations and files. Windows native key paths are bounded and reject UNC/device namespaces, reparse paths and ambiguous components.

The `/owner/account` response supplies DeviceBridge's verified tenant and opaque owner ID. The owner ID is derived from issuer and subject; it is not necessarily the raw subject, email or a display name. Use the returned exact identifiers throughout key binding and configuration.

## 1. Prepare a private profile and disposable workspace

Run `device-agent prepare-workspace`. It creates a fresh marked directory under the OS temporary directory and returns `workspace_directory` and `workspace_id`. Record those values. It neither selects personal files nor creates a key, enrollment or permission.

Run `devicebridge config-directory --path ABSOLUTE_NEW_PROFILE_DIRECTORY`. This creates the private configuration directory exclusively. If it already exists or is incomplete, inspect the existing state; do not retry with an automatic deletion or permission repair.

Prepare the service JSON with real operator-controlled values. This is a field guide, not an executable default profile:

```json
{
  "schema": 1,
  "profile": "private-loopback",
  "name": "private-devicebridge",
  "listen": "127.0.0.1:37443",
  "state_directory": "ABSOLUTE_NEW_BROKER_STATE_DIRECTORY",
  "workspace_id": "EXACT_WORKSPACE_ID_FROM_PREPARE_WORKSPACE",
  "max_operations": 64,
  "tls": {
    "certificate_file": "ABSOLUTE_PRIVATE_SERVER_CERTIFICATE",
    "private_key_file": "ABSOLUTE_PRIVATE_SERVER_KEY",
    "roots_file": "ABSOLUTE_PRIVATE_ROOT_BUNDLE"
  },
  "provider": {
    "issuer": "https://approved-provider.example.invalid",
    "token_mode": "opaque",
    "introspection_url": "https://approved-provider.example.invalid/introspect",
    "client_id": "APPROVED_INTROSPECTION_CLIENT_ID",
    "secret_environment": "DEVICEBRIDGE_PROVIDER_SECRET"
  }
}
```

Replace every placeholder, encode Windows backslashes correctly in JSON, and use the provider's actual documented endpoint. For JWT mode include `jwks_url`. Include `provider.roots_file` only when an explicit private root bundle is needed for the approved provider. There is no discovery based on an untrusted access token.

Import each already prepared input into the private directory using:

```text
devicebridge import-file --directory ABSOLUTE_PRIVATE_DIRECTORY --name FILE_NAME --source ABSOLUTE_INPUT_FILE
```

Import creates a new protected file; it does not overwrite an existing file or repair its permissions. Imported configuration still must pass strict validation. JSON profiles are limited to 16 KiB; import inputs and TLS material are bounded. Keep custody of any original secret material under the operator's existing secret-handling process. The command reports only creation metadata.

## 2. Initialize and serve once

With the final profile and named provider-secret environment variable in place:

```text
devicebridge init --config ABSOLUTE_PRIVATE_SERVICE_JSON
devicebridge serve --config ABSOLUTE_PRIVATE_SERVICE_JSON
```

`init` creates a **new** broker state directory, pairing database and outcome journal, then writes its completion marker. `serve` opens only existing state and remains in the foreground. Its `serving_private_tls` message means the listener started; it is not proof that any account has logged in or that an opaque-token provider is available. An authenticated request performs that check.

Do not change bound configuration and then delete a marker to make startup work. Configuration/state migration and broader certificate/provider rotation are not implemented by a reset command. Changing secret **values** delivered through the already configured environment-variable name does not change the JSON binding, but still needs the correct provider policy and a controlled restart.

## 3. Verify the account and enroll the existing device key

Obtain an access token through the approved provider's own flow, with the exact MCP audience and the needed scopes. Inventory needs `devices:list`; file/status operations need `files:read`; owner management needs `devices:manage`. These are independent scopes.

```text
devicectl account --config ABSOLUTE_PRIVATE_SERVICE_JSON --token-env DEVICEBRIDGE_MANAGER_TOKEN
devicectl init --vault ABSOLUTE_NEW_DEVICE_VAULT --tenant VERIFIED_TENANT --owner VERIFIED_OWNER --local-id LOCAL_DEVICE_PROFILE --purpose device
devicectl init --vault ABSOLUTE_NEW_OWNER_VAULT --tenant VERIFIED_TENANT --owner VERIFIED_OWNER --local-id LOCAL_OWNER_PROFILE --purpose owner
```

Record each full public key independently. The owner and device keys must differ, have separate purposes and use separate vaults. Key creation is local provisioning, not account verification or enrollment. The reusable owner private key stays out of the broker and device runner.

```text
devicectl enroll --config ABSOLUTE_PRIVATE_SERVICE_JSON --token-env DEVICEBRIDGE_MANAGER_TOKEN --tenant VERIFIED_TENANT --owner VERIFIED_OWNER --vault ABSOLUTE_EXISTING_DEVICE_VAULT --local-id LOCAL_DEVICE_PROFILE --public-key FULL_DEVICE_PUBLIC_KEY_HEX --name REVIEWED_DEVICE_NAME --result-file ABSOLUTE_NEW_PRIVATE_RECEIPT_JSON
```

Enrollment opens the existing pinned device key, verifies the account, begins and inspects the account-bound request, and displays the exact identity and fingerprint for deliberate local review. The operator must type the displayed `ENROLL <code> <fingerprint>` phrase interactively. There is no automatic consent option in the network enrollment command. Finish also proves possession of the device key.

The receipt contains exactly the enrolled device ID, tenant, owner, name, fingerprint and full public key. Its destination must be a new file in an existing protected private directory. If the finish reply or output write is uncertain, keep the existing key and use `devicectl reconcile` with the same account, vault, local ID and full public pin, plus a new receipt filename. Reconciliation is read-only and cannot revive a revoked device. Do not create a replacement key or repeat enrollment to hide a lost receipt.

## 4. Bind permission state and start the device

Prepare and privately import the device JSON:

```json
{
  "schema": 1,
  "profile": "private-disposable-device",
  "resource_id": "https://127.0.0.1:37443/mcp",
  "roots_file": "ABSOLUTE_PRIVATE_ROOT_BUNDLE",
  "enrollment_file": "ABSOLUTE_PRIVATE_RECEIPT_JSON",
  "tenant": "EXACT_VERIFIED_TENANT",
  "owner": "EXACT_VERIFIED_OWNER",
  "device_id": "EXACT_ENROLLED_DEVICE_ID",
  "local_key_id": "LOCAL_DEVICE_PROFILE",
  "device_key_directory": "ABSOLUTE_EXISTING_DEVICE_VAULT",
  "device_public_key": "FULL_DEVICE_PUBLIC_KEY_HEX",
  "owner_public_key": "FULL_SEPARATE_OWNER_PUBLIC_KEY_HEX",
  "workspace_id": "EXACT_PREPARED_WORKSPACE_ID",
  "workspace_directory": "ABSOLUTE_PREPARED_DISPOSABLE_DIRECTORY",
  "permission_directory": "ABSOLUTE_NEW_PERMISSION_STATE_DIRECTORY"
}
```

```text
device-agent init-runtime --config ABSOLUTE_PRIVATE_DEVICE_JSON --acknowledge bind-this-enrolled-device-and-owner
device-agent run --config ABSOLUTE_PRIVATE_DEVICE_JSON
```

The initialization acknowledgement binds a new durable permission store to the existing enrollment, device key, separate owner pin and workspace. It does not issue an operation grant. Normal `run` never initializes or resets state. A socket is online only after key proof, prepared workspace and durable authorization checks, and a readiness exchange on that same connection.

## 5. Approve, retain the operation ID, and deliver the result

Choose and retain a 32-character lowercase hexadecimal operation ID **before** submission. A new GUID formatted without separators can supply the identifier, but a transient shell variable alone is not a durable recovery record. Record the selected device and request alongside it in the caller's trusted state.

For a read of the prepared fixture's `hello.txt`:

```text
devicectl approve --vault ABSOLUTE_EXISTING_OWNER_VAULT --tenant VERIFIED_TENANT --owner VERIFIED_OWNER --local-id LOCAL_OWNER_PROFILE --public-key FULL_OWNER_PUBLIC_KEY_HEX --device ENROLLED_DEVICE_ID --workspace PREPARED_WORKSPACE_ID --root ABSOLUTE_PREPARED_DISPOSABLE_DIRECTORY --operation read --path hello.txt
```

Review the exact scope and type `APPROVE` yourself. This local command does not verify account login or remote enrollment. It writes a new protected one-use grant in the owner vault and prints its relative filename and expiry; it does not print the grant or private key. The default validity is 30 seconds. Do not have an agent provide the separate noninteractive acknowledgement on behalf of a human.

```text
devicectl submit --config ABSOLUTE_PRIVATE_SERVICE_JSON --token-env DEVICEBRIDGE_FILE_TOKEN --tenant VERIFIED_TENANT --owner VERIFIED_OWNER --device ENROLLED_DEVICE_ID --workspace PREPARED_WORKSPACE_ID --owner-public-key FULL_OWNER_PUBLIC_KEY_HEX --operation read --path hello.txt --operation-id RETAINED_OPERATION_ID --grant-file ABSOLUTE_EXISTING_PROTECTED_GRANT --result-file ABSOLUTE_NEW_PRIVATE_RESULT_JSON
devicectl status --config ABSOLUTE_PRIVATE_SERVICE_JSON --token-env DEVICEBRIDGE_FILE_TOKEN --device ENROLLED_DEVICE_ID --operation-id RETAINED_OPERATION_ID
```

The submit path loads an existing grant, checks the separate owner public pin and exact signed identity/operation/path, and sends one explicit SDK request. It has no signer and cannot create a grant. Results are written exclusively to a new protected file; diagnostics do not print contents, credentials, grant data or personal paths. A failed result write after a successful remote call is a recovery problem, not permission to execute again with a new ID.

The server's journal returns metadata for a matching duplicate without reexecuting it or replaying file contents. `status` returns metadata only. A changed request under an existing ID is denied. A lost result after dispatch may be `unknown`; neither a successful handshake nor a missing error proves the operation completed. Retain the ID and inspect status. Reexecution needs an explicit new decision and applicable owner approval; it is never an automatic recovery action.

## Stop, revocation, recovery and limits

Stop foreground processes with their normal cancellation signal. The service closes its upgraded sockets as well as HTTP requests. The runner has a bounded reconnect budget; authentication/protocol/TLS errors or unavailable local authorization state are terminal. Transient reconnection never replays an operation. After an HTTP authentication rejection, the pinned SDK may fail that logical session; each explicit owner-client call creates a fresh session, with retries disabled.

`devicectl revoke` uses the verified management account and deliberate interactive confirmation of the exact device. It invokes the service's existing device-revocation route. Revocation disconnects the live device and denies subsequent operations and status access. There is no automatic unrevoke, rekey or re-enrollment command.

Keep broker databases, device replay/revocation state, key vaults and trusted profiles outside the replaceable release directory. Restart uses the same existing state and pins. Missing, locked, corrupt or replaced authority state must remain unavailable for reviewed recovery; never initialize over it. Observed broker marker loss latches that process closed even if the marker is restored. Device marker/receipt/workspace checks also stop its executor after observed loss. Polling is bounded detection, not instantaneous observation.

All four runtime provisioning/start entrypoints require private custody for `pairing.db`, `operations.db` and `permissions.db`. Windows creates those files with an explicit protected current-user DACL and retains their read/write handles and private parents. Each guarded transaction validates ownership, protection and link count before and after use. An observed failure stays latched even if metadata is restored; a failed post-check does not prove that no transaction committed. Startup never repairs permissions or recreates missing history. The compatibility defaults of older isolated lab constructors do not qualify them for this runtime. [ADR-0021](../adr/0021-private-authority-database-custody.md) records the reproduced hard-link defect, correction and remaining native verification limits.

The journal is configured for 1–1,024 records and fails closed at capacity. It is not an unbounded production usage ledger, retention service or exactly-once effects guarantee. File contents are not stored in it. State migration, retention, production identity policy, actual AI-client linking, signed installation and authorized public deployment remain distinct acceptance work. Fixture-provider tests, portable ephemeral-key controls and Windows cross-compilation must be labeled separately from executed native protected-key tests.
## Retained-request continuation — 19 November 2026

The [retained-request workflow](RETAINED_REQUEST_WORKFLOW.md) adds preparation,
explicit approval, submission and recovery from one protected request file.
Its [provisional product decision](../product/FIRST_RELEASE_DECISION_V1_2026-11-19.md)
does not expand the private trust boundary or establish real-client/native acceptance.
