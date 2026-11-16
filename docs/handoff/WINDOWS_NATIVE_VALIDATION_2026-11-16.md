# DeviceBridge — first native Windows development check

**Date:** 2026-11-16
**Operating system:** Windows 11, build 26200, x64
**Repository:** private `surya-gorla/devicebridge`, branch `development`
**Verified source revision:** `af4bfb1d8e2070762506ae00b1cb2bf13c65f20f`
**Scope:** authorized developer computer, local file checkout, non-production checks only.

## Installed tools and trustworthy installation checks

| Tool | Outcome |
| --- | --- |
| Git for Windows 2.56.1 | Installed; browser/device sign-in through Git Credential Manager completed; private repository cloned successfully |
| Node.js 26.13.1 | Installed |
| Go 1.27.4 | Official go.dev zip verified against the published SHA-256; `go version` works |
| Rustup / stable GNU toolchain | Rustup and stable 1.100.0 toolchain downloaded from official Rust infrastructure with bootstrap SHA-256 verification; compiler execution blocked by Windows policy |
| Python 3.13.9, pip 25.2 | Official Python installer had a valid Windows Authenticode signature; installed without machine-wide privileges |
| Docker Desktop, GitHub CLI | Not detected; optional at this stage |

Tools were installed in user-writable directories without a paid subscription,
elevated Windows permissions, security-policy changes, or any public service.

## Repository and data-integrity checks

The Windows copy is a genuine private Git clone, not a file-only reconstruction.
Branch `development` matches the repository's source commit above. Git has a
clean working tree before this documentation change.

Windows Git had a machine-wide `core.autocrlf=true` setting. The first clone
silently converted LF to CRLF in archived logs, causing the exact-evidence
checker to reject their byte lengths. A **fresh clone** with
`git -c core.autocrlf=false clone ...`, followed by
`git config --local core.autocrlf false`, restored the byte-exact records.

Confirmed results on the corrected Windows checkout:

- `python -m unittest discover -s finance -p "test_*.py" -q`:
  **7 tests passed**.
- `python scripts/handoff/verify_evidence.py`:
  **113 artifacts, 80,883 bytes verified** against the committed manifest.
- `python -m compileall -q finance scripts/handoff`: **passed**.
- `go mod verify`: **all modules verified**.
- `git status --short --branch`: clean `development` branch.

The new repository `.gitattributes` rule guards archived evidence against
future line-ending rewriting on Windows regardless of a user's global
`core.autocrlf` preference.

## Confirmed Windows Code Integrity blocker

Native Go and Rust test execution did **not** pass or fail on application
logic: Windows refused to start the compilers.

- `go test ./...` was stopped because Windows Application Control blocked
  the Go `asm.exe` executable.
- `cargo --version` and `rustc -V` were blocked with Windows error 4551.
- Windows Code Integrity/Operational event IDs **3077 and 3033** report that
  these unsigned compiler binaries did not meet the active **Enterprise
  signing-level requirements**.

Go source, Rust code and actual customer device operations have therefore NOT
been validated at runtime on Windows yet. A prior successful Mac build or
cross-compiled Windows binary must not be represented as native Windows proof.

**Human/administrator action required:** obtain an organization-approved
allowlist or approved developer environment for the official, checksum-verified
Go and Rust compiler binaries. Do not disable Smart App Control, WDAC or other
machine-wide security protection as a workaround. After approval, rerun:

```powershell
go test -race ./...
go vet ./...
cargo test --manifest-path rust/Cargo.toml --workspace --locked
cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets --locked -- -D warnings
```

This record is an environment assessment only. No production OAuth, customer
computer pairing, public network access, Agent37 deployment, payment action,
or benchmarking cost is authorized by these checks.
