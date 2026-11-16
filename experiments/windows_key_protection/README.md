# Windows device-key protection preflight (DPAPI)

**Status: Windows 11 native preflight tested. NOT a production keystore, installer, pairing flow or remote agent.**

## Purpose

A real DeviceBridge device needs a private credential stored on its owner's machine, not in a shared broker token, source control, or a cloud environment. We must verify native OS protection before choosing a production key store.

This standalone experiment uses the signed-in Windows user's native DPAPI (CryptProtectData / CryptUnprotectData) through Python standard-library ctypes, without adding a dependency or changing Windows security settings. It informs a future maintained Go Windows adapter. The real Windows device agent is not implemented by this experiment.

## What was actually exercised

1. Generate a disposable 32-byte random test seed in process memory, never a real enrolled device key.
2. Bind optional DPAPI entropy to synthetic tenant, owner and device identifiers, framed with lengths and a version/domain.
3. Protect the seed under the **current Windows user** (not machine-wide scope), with interactive DPAPI dialogs forbidden.
4. Decrypt under the same signed-in account and exact trusted context, and compare the bytes.
5. Reject wrong owner/tenant/device identities, tampered ciphertext, malformed fields and oversized blobs.
6. Release DPAPI's allocated output using LocalFree, attempting to wipe plaintext output first. This does **not** guarantee all Python memory copies are erased.

No persistent file, customer key, personal folder, network request, OS security setting change or key upload is involved. Windows execution did not use the Mac.

### Reproduction

Run from the repository root with Python 3.13 on the approved Windows machine:

    python -W error::ResourceWarning -m unittest discover -s experiments/windows_key_protection -p 'test_*.py' -v
    python -m compileall -q experiments/windows_key_protection

On 2026-11-16, the connected Windows 11 host returned **6/6 tests PASS**, compileall PASS and a clean feature-branch Git worktree. Native DPAPI APIs were actually called. On non-Windows hosts, 4 native tests skip and only 2 pure identity-validation tests run.

## What it does NOT prove

- Secret keys are safe against malware executing as the same Windows user or against a privileged administrator. Public-ID-derived entropy is NOT secret.
- Encrypted key files have correctly restricted ACLs. We deliberately did not persist ciphertext; production needs secure ACL inheritance, atomic writes, backups and stale-key rollback testing.
- Keys survive password resets, operating-system reinstalls, domain changes or account migrations. Recovery/re-enrollment policy remains unimplemented.
- Non-exportable keys using Windows CNG/TPM can sign with the chosen protocol. Evaluate maintained library support and Ed25519 capabilities rather than assuming hardware guarantees.
- Generated real device-key integration, owner approval, per-device revocation, signed updates, authenticated remote WSS or cross-machine behavior.
- Full Go 1.25+/Rust builds, end-user UI, ChatGPT/Claude OAuth or a publicly deployable connector.

## Product engineering decision

**DPAPI CurrentUser wrapping is a tested fallback candidate**, not the final key-custody choice. Prefer a maintained OS keystore interface where native non-exportable signing can satisfy our device protocol; compare actual support first. Any real Windows agent must create per-device credentials locally, never log private-key bytes, require explicit user-attended enrollment, and fail closed if key storage or revocation state is missing.

Next: choose a maintained Go Windows keystore adapter, implement explicit first-time initialization versus existing-only reopening, persist with secure Windows ACLs, test recovery/rollback, and enforce signed per-operation permission with real user approval. No real computer control until trusted Go 1.25+ end-to-end tests and the OAuth/consent gates pass.
