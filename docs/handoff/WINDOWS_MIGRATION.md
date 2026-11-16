# Windows laptop recovery — DeviceBridge

**Source of truth:** private [surya-gorla/devicebridge](https://github.com/surya-gorla/devicebridge).
**Required branch:** `development` (NOT `main`, which is reserved for reviewed releases).
**Migration evidence:** `benchmarks/evidence/mac-2026-11-14/`.
**First real Windows check (2026-11-16):** [native validation and security gates](WINDOWS_NATIVE_VALIDATION_2026-11-16.md).

This handoff is intended to recover the same **source, complete tracked Git history,
archived raw results, run configurations, reports and planning documentation** on
Windows. The original Mac executables, installed compilers and Docker images
are intentionally rebuilt rather than uploaded.

## 1. Authenticate and clone

On Windows, install **Git for Windows**, **Python 3.10+**, **Go 1.25+**,
**Rustup + a compatible Rust toolchain**, and optionally **Docker Desktop
with Linux/WSL2 integration**. The official MCP Go SDK now requires Go 1.25+. Earlier Mac tests used Go 1.27.4 and Rust 1.99.1;
consult the evidence manifest for those versions. Use official installers.
Rust native Windows builds may also require the Visual Studio C++/MSVC build
tools selected by Rustup.

Authenticate to GitHub on your Windows PC using a supported browser/credential
manager or `gh auth login` if GitHub CLI is installed. **Never paste your
GitHub PAT into code, chat or terminal command history.** Access the private
repository with the same authorized GitHub account.

From PowerShell:

```powershell
cd $HOME\Documents
git clone --branch development https://github.com/surya-gorla/devicebridge.git
cd devicebridge
git status --short --branch
git log -1 --oneline
```

If the repository has already been cloned:

```powershell
git fetch origin
git switch development
git pull --ff-only origin development
```

Do **not** reset or overwrite existing Windows work without checking for local
changes first. This checkout provides the previously ignored historical
benchmark data under `benchmarks/evidence/mac-2026-11-14/`, not under
`benchmarks/reports/raw/`.

**Windows line-ending integrity:** tracked benchmark evidence is SHA-256
verified as raw bytes. Repository `.gitattributes` marks it `-text` so
Windows Git must not transform LF to CRLF. An older checkout that fails
integrity checks should be replaced with a fresh, safely backed-up clone,
not with edited manifests or altered archived logs. A reliable fallback is
`git -c core.autocrlf=false clone ...` followed by repository-local
`git config core.autocrlf false`.

## 2. Verify all evidence before retiring the Mac

From the repository root:

```powershell
py -3 scripts/handoff/verify_evidence.py
py -3 -m unittest discover -s scripts/handoff -p "test_*.py"
py -3 -m unittest discover -s finance -p "test_*.py"
go test ./...
go vet ./...
cargo test --manifest-path rust/Cargo.toml --workspace --locked
```

If Python is installed as `python` instead of the Windows `py` launcher,
replace `py -3` with `python`.

Alternatively, PowerShell users who can execute local scripts can run:

```powershell
.\scripts\handoff\Verify-Windows.ps1
```

It checks all migrated evidence SHA-256 hashes, negative verifier tests,
financial calculations, Go, Rust and Git status. If Windows script execution
policy prevents this script from running, use the explicit commands above
without changing system-wide execution policy.

**Expected evidence result:** `HANDOFF_EVIDENCE_VERIFIED: 113 artifacts`.
After checking out the final handoff commit, the snapshot's source revision
and SHA are also available in `manifest.json` and the Git tag.

## 3. Reproduce bounded benchmarks safely

The Go/Rust gateway examples bind to loopback only. For functional checks,
run Go and Rust servers in two separate PowerShell windows:

```powershell
go run ./cmd/gateway-go
```

```powershell
cargo run --manifest-path rust/Cargo.toml --locked -p devicebridge-gateway-rs
```

Then run:

```powershell
py -3 tests/conformance/run.py
```

**Do not** use these development gateways as public endpoints: real OAuth,
per-device identity and authorization have not been implemented.

The resource benchmark runner is a **Bash/Linux Docker** workflow, not a
native PowerShell script. To rerun `benchmarks/resource/run.sh`, use **WSL2
Ubuntu** with Go installed inside WSL and Docker Desktop WSL integration.
Run with conservative settings first:

```bash
BENCH_RATE=200 BENCH_SECONDS=10 BENCH_WORKERS=20 bash benchmarks/resource/run.sh low
```

The script limits itself to network-isolated loopback traffic. Do not
compare Windows/WSL Linux AMD64 results directly with Mac Docker Linux ARM64
without recording CPU, OS, container and toolchain differences.

### Synthetic device process checks

The new demo broker/device/client programs have been cross-compiled to Windows
amd64, but still need an actual Windows run. After installing Go 1.25+:

\`\`\`powershell
go test ./internal/demorpc ./internal/demodevice
\`\`\`

The local demo now also requires a separate owner signer and a one-use signed approval file. The device now also requires explicitly initialized durable local
permission state. It will refuse missing/corrupt/mismatched state rather than
reset prior permissions. Follow the [synthetic test walkthrough](../mvp/synthetic-three-process-demo.md)
for the four separate processes, owner approval, state enrollment and revocation.
The Bash reproduction runs under WSL2 with curl and OpenSSL. Cross-compilation
on Mac is not Windows runtime validation.
This is **not production remote access** and must remain localhost only.

### Local pairing state-machine check

After cloning the development branch and installing Go 1.25+:

```powershell
go run ./cmd/pairing-lab
go test ./internal/pairing
```

These run a temporary, offline fake-account lab. They do not enroll a real
Windows PC, authenticate with a real identity provider, open a port or read
the user's files. Production Windows keychain/DPAPI and installer validation
remain separately gated.

### Identity-bound WebSocket security test

After installing Go 1.25+ and cloning development:

```powershell
go test ./internal/pairedlink
```

This creates only synthetic local WebSocket connections and temporary
owner/device credentials; no real Windows computer is enrolled. The new
connection path is ping-only. Windows cross-compilation and a Mac runtime
test do NOT replace native Windows runtime and installer testing.

### Enrolled-key MCP read-only integration tests

After cloning development and installing Go 1.25+:

```powershell
go test ./internal/pairedlink ./internal/demodevice ./internal/pairing ./internal/opauth
```

These tests use only disposable temporary files and local HTTP/WebSocket
connections. They do not install a Windows agent or authenticate with
real ChatGPT/Claude accounts. Windows cross-compilation is not native
Windows runtime verification.

## 4. What you have recovered

- Go and Rust source code and module lockfiles.
- 2025-era MCP transport correctness fixes and shared negative tests.
- Docker resource runner, high-rate synthetic-load generator, reports and
  historical raw outputs.
- Both **synthetic** WebSocket brokers, Go device simulator and cross-language
  broker conformance test.
- CFO scenario model and seven unit tests.
- Decisions, security threat model, architecture, issues/PR history and source
  configuration.
- Original source SHA-256 and verified portable SHA-256 for each archived
  local test artifact.

This is **not** a remotely working computer-control product yet. The brokers
only handle simulated devices; production OAuth, pairing and real work
authorization remain open.

## 5. Things that do NOT move via GitHub

The Mac's signed-in Desktop Commander device connection, private GitHub
credentials, local OS keychains, Docker images, installed compilers and any
customer files are intentionally excluded. Reconnect Desktop Commander on the
new Windows device separately; after verifying the new device works, revoke
the old Mac in the provider's device-management UI if it will no longer be
used.

Do not remove your Mac files or revoke access before **the Windows checkout
and handoff checksum verification pass**. GitHub is the primary remote copy,
not a replacement for an independent encrypted backup of any future customer
data.

## 6. Git branch and safety policy

The `main` branch stays reserved for reviewed production releases under
`AGENTS.md`. All verified work and this handoff are merged to
`development`. A separately pushed handoff Git tag provides a stable
historical reference; to inspect it without altering your development
checkout, use `git show <tag>` and `git log --all --oneline`.

Do not upload test tokens or GitHub credentials to the repository. The raw
historical evidence was sanitized for Mac paths and common secret patterns
before committing. Future benchmarks should continue producing raw data
locally and archive only reviewed evidence.
