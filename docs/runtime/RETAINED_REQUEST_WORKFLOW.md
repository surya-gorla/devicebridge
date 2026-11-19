# Prepare, approve, submit and recover one request

The private owner client can retain an exact read/list request before approval.
This implements the reversible local work in the [first-release decision](../product/FIRST_RELEASE_DECISION_V1_2026-11-19.md).
It does not make the private service remotely reachable or establish ChatGPT,
production identity-provider, native Windows or signed-release acceptance.

## What the request file means

`prepare` creates a random 128-bit operation ID and exclusively saves a versioned
request in an existing protected directory. The request contains the configured
resource, account/device/workspace identifiers, owner public-key pin, operation
and exact relative path. It contains **no access token, signed grant, private key
or returned file content**. Its size is limited to 4 KiB, its schema is strict,
and the CLI does not overwrite it or regenerate its ID during submission/status.

The file records intent, not authority. It is not a signature or an independent
tamper-evident object. Existing grants bind account/device/workspace/operation/path
and one-use expiry; they do not sign this file or its operation ID. The service's
durable journal binds the ID to the actual request/grant digest when submitted.
A malformed request or an inconsistent configured resource, current account or
signed scope is denied. A valid owner edit is not automatically detectable as
tampering. **Keep the original request unchanged after dispatch or uncertainty.**

## Prerequisites

Use the [existing private runtime setup](PRIVATE_RUNTIME.md), with a configured
numeric-loopback TLS service, an already enrolled ready device, a marked
disposable workspace, separate protected owner/device keys, a pinned external
provider and an existing protected enrollment receipt. No login/token issuance,
key initialization, enrollment or root expansion is performed by these commands.
The caller must already have the relevant scopes: preparation and account checks
use `devices:manage`; file submission additionally requires `files:read`.

Protected file and key operations require the existing Windows custody boundary.
Production commands on unsupported platforms fail closed. Linux tests inject
explicit fixture file/key dependencies; that seam is not selectable by a CLI
option, environment variable or configuration setting.

The examples below use operator-supplied absolute paths in PowerShell variables.
`$DbConfig` is the trusted existing configuration, `$DbReceipt` its retained
enrollment receipt, `$DbOwnerPin` the recorded complete owner public-key pin,
`$DbVault` the existing owner vault, `$DbOwnerProfile` its existing local profile,
and `$DbRoot`/`$DbWorkspace` the matching guarded workspace. `$DbRequest` and
`$DbResult` must be **new** files in existing protected directories. An existing
access token is already loaded into `DEVICEBRIDGE_ACCESS_TOKEN`; do not put the
token value on a command line, in the request file or in logs.

## One explicit operation

First retain the request. The service reconciles the historical enrollment
receipt with the authenticated account and full device public key. Preparation
does not sign or dispatch anything:

```powershell
.\devicectl.exe prepare --config $DbConfig --token-env DEVICEBRIDGE_ACCESS_TOKEN --receipt-file $DbReceipt --workspace $DbWorkspace --owner-public-key $DbOwnerPin --operation read --path diagnostic.txt --request-file $DbRequest
```

Review and approve that exact request locally. This displays account, device,
workspace, checked root, path, operation, owner-key fingerprint, output limits
and the retained recovery ID. Type `APPROVE` only after checking them:

```powershell
.\devicectl.exe approve-request --config $DbConfig --request-file $DbRequest --vault $DbVault --local-id $DbOwnerProfile --root $DbRoot --ttl 30s
```

The grant is written to a new protected file in the owner vault; the receipt
contains its relative filename and expiry. Set `$DbGrant` to that file. The
existing explicit `--acknowledge` form remains available under its original
authorization contract; this workflow does not add automatic approval. Maximum
grant lifetime remains 60 seconds.

Submit the retained request with the existing grant before expiry:

```powershell
.\devicectl.exe submit-request --config $DbConfig --token-env DEVICEBRIDGE_ACCESS_TOKEN --request-file $DbRequest --grant-file $DbGrant --result-file $DbResult
```

The client rechecks the configured resource and account, validates the grant
through the existing verifier and uses the existing MCP SDK path. The service
and enrolled executor perform their own current authorization, one-use and
revocation checks. The result goes only to the new protected result file.
Ordinary output contains outcome metadata. The client does not sign, retry,
reenroll or replace the request ID.

## Recovery

If the call or result-file write fails, preserve the original request, grant and
any partial output. Query the same operation without signing or execution:

```powershell
.\devicectl.exe status-request --config $DbConfig --token-env DEVICEBRIDGE_ACCESS_TOKEN --request-file $DbRequest
```

`completed` is durable outcome evidence, but status does not retrieve lost file
contents. Matching duplicates return metadata only. `unknown` means dispatch
occurred without a verified outcome; do not convert it into a new request/grant
or treat it as failure with permission to retry. A known failure retains its
reason; inspect it before any new, separately reviewed operation. Neither
missing status nor an expired grant authorizes reenrollment, state deletion,
automatic signing or access-policy changes.

Existing outputs and hard-link/reparse aliases are rejected by protected I/O.
After a partial output, choose a new output filename only for a deliberate
permitted follow-up; never overwrite the evidence. Device revocation continues
to deny status and operations. It does not erase results already observed.

## Evidence and costs

The new runtime tests execute actual loopback TLS, synthetic provider
introspection, official MCP SDK, enrolled WSS execution and durable one-use
storage. The disconnect test deliberately uses a nonexecuting authenticated
fault peer; it proves conservative unknown/recovery behavior, not a successful
read by that peer. CLI unit tests substitute custody/output/service boundaries;
they do not count as native or real-client acceptance.

One controlled fixture observed two provider introspections for preparation,
three for submission including its account check, and three for status including
its account check. These are distinct provider requests, not settled operation
credits, measured provider prices or a production cost forecast. Approval is
local and makes no provider request. Avoid deriving a low subscription price
from these fixture counts or from an older read-only latency measurement.

Native acceptance includes `TestWindowsRetainedRequestApprovalAndFileProtection`
and the existing protected-file/key/path/runtime suites. The release validation
records the exact tested source, build and outstanding real-client gates;
[issue #62](https://github.com/surya-gorla/devicebridge/issues/62) remains the queue.
