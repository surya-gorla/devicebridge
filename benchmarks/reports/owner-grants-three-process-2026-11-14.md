# Signed synthetic operation grants — local verification record

**Date:** 2026-11-14
**Machine:** authorized Apple Silicon Mac, Go 1.27.4
**Environment:** localhost only, disposable OS temp fixture, randomly generated developer tokens and test owner keys
**Scope:** official MCP client → localhost broker → separately connected synthetic device; not remote customer access

## Confirmed behavior

| Check | Outcome |
|---|---|
| Two separate MCP and device developer tokens | PASS (cross-role reuse rejected in tests) |
| Owner key generated outside broker and device fixture | PASS |
| Owner public key pinned in the demo device process | PASS |
| Owner-signed 30-second file-read permission | PASS; 46-byte synthetic file returned |
| One-use replay prevention while device process stays running | PASS; second call rejected |
| Signed permission used against a different filename | PASS; denied |
| Separate signed directory listing | PASS |
| Wrong tenant, owner, device, workspace and signing key | PASS; rejected in repeatable integration tests |
| Missing permission, forged signature, wrong issuer/audience, expired token | PASS; rejected in Go security tests |
| Attempted file access outside authorized fixture, symlinks | PASS; denied |
| Owner private key exposed via a forged approval-file symlink | PASS; denied by isolated approval subdirectory and os.Root checks |
| Broker started after device | PASS; device reconnects |
| Broker restarted during demo | PASS; device reconnects and accepts a **new** approved operation |
| 24 parallel signed file reads | PASS with Go race detector |
| 64 simultaneous uses of one signed permission | PASS; exactly one verifier accepted |
| Persistent replay protection across device process restart | NOT IMPLEMENTED |
| Real signed-in user/device pairing | NOT IMPLEMENTED |
| Real cloud network/Agent37/Windows runtime testing | NOT PERFORMED |

## Reproduction

From repository root:

```sh
sh scripts/demo/approval-smoke.sh
go test -race -count=10 ./internal/opauth ./internal/demoowner ./internal/demorpc ./internal/demodevice ./internal/mcplocal
```

The smoke printed:

```text
1/6 DEVICE_CONNECT_PASS
2/6 OWNER_APPROVED_READ_PASS
3/6 REPLAY_DENIED_PASS
4/6 WRONG_PATH_DENIED_PASS
5/6 OWNER_APPROVED_LIST_PASS
6/6 RECONNECT_AND_READ_PASS
DEVICEBRIDGE_OWNER_APPROVAL_SYNTHETIC_SMOKE_PASS
```

No development-token values, signing private keys, grant JWT strings, host user paths, or customer file contents are saved in this report. Temporary secrets are created and removed by the smoke script.

## Security interpretation

The local demo is useful evidence that a broker cannot request a file merely
because it has an open device connection: the device performs a second, signed
and scoped authorization check for each action.

However, the current signature issuer is only a **test CLI**. It is not
cryptographically tied to an authenticated customer account or real local
consent. The used-ID and revoked-key state is also memory-only. This experiment
is not suitable for customer machines, shared hosting, Agent37 or real OAuth
client access until those controls are implemented and adversarially tested.
