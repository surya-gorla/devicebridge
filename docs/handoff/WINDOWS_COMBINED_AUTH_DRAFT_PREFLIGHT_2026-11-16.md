# Windows-only combined authentication draft integration preflight

**Verified:** 2026-11-16 (approved Windows 11 machine, without Mac access)
**Status:** Verified *compile-only* Go integration and independently executed Python suites. **NOT a production or Go-test security clearance.**

## Reason for this record

Four unmerged security-sensitive draft PRs now fit together without a Go compilation conflict. This eliminates an integration uncertainty, but **does not** make their unexecuted Go tests pass or justify merging them. Capture the exact evidence and open gates in the GitHub repo rather than leaving them solely in a chat or ephemeral Windows checkout.

## Inputs

- `development` before temporary integration: `6bbd3e23332e093eb689fcbee10b2c3f021f881d`.
- Draft [#33](https://github.com/surya-gorla/devicebridge/pull/33), JWT access-token verifier: `d0092657b407a0c0625eb716151fc1c414728d54`.
- Draft [#35](https://github.com/surya-gorla/devicebridge/pull/35), protected-resource OAuth metadata: `ad7ff52b2ae10d5790fa2bbfa141db144d5cc953`.
- Draft [#38](https://github.com/surya-gorla/devicebridge/pull/38), canonical operation fingerprint: `bc408bdb033444bd6e3672f5fd77e0c3af8c4d9a`.
- Draft [#41](https://github.com/surya-gorla/devicebridge/pull/41), account-token expiry rechecks and independent `files:read` scope: `0cf6cc6617671e07280b0d4e9052f4cb93e10364`.

A **throwaway local Git worktree**, detached from the user’s `development` checkout, merged the four exact remote branch tips sequentially using the standard Git ort merge engine. Every merge exited successfully without conflict. The last temporary local merge commit was `c06aa872c017b4f1165374ea680760f1b17ebd1d`; it was **not pushed** and is not a source branch. The temporary worktrees and compiled test executables were removed successfully. Original `development` remained clean and synchronized.

## Actual executed checks

All commands below were run in the integrated temporary Windows worktree using a **locally installed Go 1.27.4** and Python 3.13. These are not GitHub Actions, Agent37, the owner’s Mac, Docker, or WSL.

| Command / check | Verified result | Limitation |
|---|---|---|
| `go build ./...` | Exit **0** | All Go packages build; this does not execute tests |
| `go test -vet=off -c -o <temporary-binary> ./internal/resourceauth` | Exit **0** | Compiled test source; no test execution or vet |
| Same compile-only command, `./internal/oauthmeta` | Exit **0** | As above |
| Same compile-only command, `./internal/opcontract` | Exit **0** | As above |
| Same compile-only command, `./internal/pairedlink` | Exit **0** | As above |
| Same compile-only command, `./internal/pairing` | Exit **0** | As above |
| `python -W error::ResourceWarning -m unittest discover -s finance -p 'test_*.py' -q` | **28/28 passed** | Includes cross-language fingerprint vectors; not Go runtime |
| `python -W error::ResourceWarning -m unittest discover -s tests/conformance -p 'test_*.py' -q` | **11/11 passed** | Offline Python checks; did **not** launch Go/Rust HTTP gateways |
| `python -W error::ResourceWarning -m unittest discover -s experiments/windows_key_protection -p 'test_*.py' -q` | **6/6 passed** | Real Windows DPAPI with disposable, memory-only seed; not production key custody |
| `python scripts/handoff/verify_evidence.py` | **113 archived artifacts / 80,883 bytes verified** | Historic evidence archive, **not 113 new test executions** |
| `python -m compileall -q finance tests/conformance experiments/windows_key_protection` | Exit **0** | Python syntax check |

The run ended with the temporary Git worktree successfully removed and the original Windows `development` checkout reporting clean. No real user files, personal credentials or customer machines were touched; no paid provider or external load test was started.

## Windows execution blocker (genuine human handoff)

- Windows reports `Microsoft-Windows-Subsystem-Linux = enabled` and `VirtualMachinePlatform = enabled`.
- Windows still reports `Component Based Servicing\RebootPending = true`; last OS boot was 2026-11-16 08:52:11 local time when checked.
- No WSL Linux distribution registration exists yet. WSL initialization after a user-authorized ordinary reboot remains unverified.
- Standard `go test` cannot execute: Smart App Control blocks `vet.exe`. With vet temporarily disabled **for compilation only**, the Go compiler successfully creates test binaries, but Windows Application Control prevents execution of generated `*.test.exe` files. **We did not bypass or disable this OS protection.**
- `cargo test --workspace --locked` and a true full `go test -race ./...` / `go vet ./...` remain **not executed**.

**Only owner action currently required:** restart the Windows machine normally when convenient. After restart, verify WSL, establish a trusted Go 1.25+ and Rust toolchain in an owner-approved **non-Mac** environment, run and inspect all full repository tests and race/vet output. This may require subsequent WSL setup; do not assume the reboot alone completes setup.

## Release decision

**Keep PRs #33, #35, #38 and #41 in DRAFT; DO NOT MERGE merely because compilation succeeds.** Required next checks: full signed JWT positive/negative tests, token scope/expiry/revocation and identity-provider integration, OAuth client interoperability, cross-language Go/Rust protocol conformance, race/vet suites, durable operation grant tests, crash/replay/unknown-outcome behavior, and a human-attended device-consent design.

No public remote computer operations, billing, deployment, marketplace submission, tier change or real customer identity were authorized by these checks. Pricing assumptions remain provisional; operational costs should be measured during development and commercial pricing chosen before launch.
