# Windows-hosted Docker full test verification — 2026-11-17

**Status:** executed validation evidence, **NOT production authorization**.
**Approved machine:** Windows 11 Home with WSL 2.6.1 and Docker Desktop/Engine 29.9.3. The owner's Mac was **not accessed**.
**Post-merge development SHA:** `c21a4507585f291a79b43ea768116681557f97b5`.

## Previously blocked environment

Windows Smart App Control blocked unsigned native Go and Rust test executables and `vet.exe`. WSL previously failed with `Wsl/CallMsi/Install/REGDB_E_CLASSNOTREG`. On 2026-11-17 the WSL service was repaired using the **same-version, Microsoft-signed WSL 2.6.1.0 MSI**, validated against its upstream release SHA-256. Docker Desktop was restarted without factory reset. `wsl --version`, `wsl --status`, `wsl --list --verbose`, `docker info` and `docker ps` subsequently worked. Docker's WSL 2 environment started.

No Windows security protection was disabled, no Mac was used, and no external hosting or paid tier was deployed.

## Trustworthy non-Mac test environment

- Official Go image `golang:1.25-bookworm`, **Go 1.25.14**, Linux/amd64. Pulled image digest: `sha256:3b4a11519ad929d1e1d261a12cff056f0c85b735253d7d861346b9c6f8b36437`.
- Official Rust image `rust:1-bookworm`, **rustc/cargo 1.100.0**, Linux/amd64. Pulled image digest: `sha256:ade39a710ef85f3506cffcfec3e8a24ba090badef1dff2fb798f71d878833fea`.
- Go test containers: Docker `--network none`, `--cap-drop ALL`, `--security-opt no-new-privileges`, 3 CPUs, 4-GiB memory, 512 process limit; source and Windows Go module cache mounted **read-only**. An isolated named Go build cache allowed repeated test runs.
- Rust unit-test containers: Docker `--network none`, limited CPU/memory/processes and capabilities, read-only repository source, Cargo's already fetched **locked** dependency registry and local build cache. `cargo fetch --locked` was separately performed against the official Rust registry before offline tests.
- Official images and dependencies required one-time downloading; **the actual Go/Rust test and live-conformance containers had networking disabled**. Strict Rust Clippy/rustfmt components were first downloaded from Rust's official toolchain distribution, then formatting checks and Clippy ran with Cargo offline.
- No Docker host socket or customer workspace was exposed to test containers; there was no port publishing or customer/device access.

## Results on the final merged development commit

| Executed check | Result | Scope |
|---|---|---|
| `go test -race -count=1 ./...` | **PASS (exit 0)** | All Go repo packages, Go 1.25.14 Linux |
| `go vet ./...` | **PASS (exit 0)** | All Go repo packages |
| `cargo test --workspace --locked --offline` | **PASS, 6/6 tests** | Rust broker and gateway |
| `cargo fmt --all -- --check` | **PASS** | All Rust sources, performed before these Go-only merges |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | **PASS** | Rust lint, performed before these Go-only merges |
| `python -W error::ResourceWarning -m unittest discover -s finance -p 'test_*.py' -q` | **PASS, 28/28** | Finance and shared Go/Python operation fingerprints |
| `python -W error::ResourceWarning -m unittest discover -s tests/conformance -p 'test_*.py' -q` | **PASS, 16/16** | Offline legacy protocol semantic/denial tests |
| `python -W error::ResourceWarning -m unittest discover -s experiments/windows_key_protection -p 'test_*.py' -q` | **PASS, 6/6** | Synthetic native Windows CurrentUser DPAPI, not production custody |
| `python tests/conformance/run.py` against live Go/Rust loopback gateways | **PASS, 39/39** | Actual independently running Go/Rust **legacy MCP** servers, inside one network-disabled Docker container |

The live 39-scenario run used independently compiled Go and Rust Linux gateways listening only on `127.0.0.1:8080` and `127.0.0.1:8081` **inside the same Docker container network namespace**. It did not publish ports or test public-network MCP; it must not be described as modern 2026-07-28 MCP interoperability. The separate official-Go-SDK modern MCP synthetic-device tests are included in the Go race suite; real ChatGPT/Claude interoperability still awaits a configured production-grade IdP.

### Separate security branch acceptance gates

1. **PR #38 (canonical operation fingerprint)**: tested combined with five draft branches using `go test -race -count=1 ./...`, `go vet ./...`, and `go test -race -count=10 ./internal/pairedlink ./internal/pairing ./internal/opauth ./internal/resourceauth ./internal/oauthmeta ./internal/opcontract`. Cross-language Python finance/fingerprint checks passed 28/28. The reference package has no public execution or billing effect. PR #38 squash-merged as `4e78972fc29551dee07a68ed5698aaf8359ac4e7`.
2. **PR #45 (synthetic heartbeat)**: tested in an isolated branch merged on then-current development after #38, with `go test -race -count=5 ./internal/pairedlink ./internal/pairing`, full `go test -race ./...`, `go vet ./...` and gofmt all passing. Additional negative tests injected forged `pong` frames and checked failure plus zero owner-grant consumption. PR #45 squash-merged as `a4ac05c087a7a7e17270e5988f3c363b9607cef6`.
3. **PR #41 (file-read OAuth scope and token-expiry rechecks)**: tested in an isolated branch merged on then-current development after #38 and #45, with `go test -race -count=10 ./internal/pairedlink ./internal/pairing`, full `go test -race ./...`, `go vet ./...`, and gofmt all passing. Negative tests cover file-only vs list/manage scopes, owner expiry before dispatch and after reply, and signed one-use device consent. PR #41 squash-merged as `c21a4507585f291a79b43ea768116681557f97b5`.

Temporary Git test worktrees, test executables and conformance script were deleted after their tests; the original Windows `development` working tree was restored, fast-forwarded, and confirmed clean.

## What these tests DO NOT prove

- **PR #33 RFC 9068 JWT verifier** and **PR #35 OAuth resource metadata** passed the combined five-draft full Go suite and repeated targeted race tests; however, they are still **DRAFT**. No real IdP issuer, consent/PKCE client flow, keys/rotation/revocation, hosted MCP resource server, ChatGPT/Claude account linking or production account middleware has been demonstrated.
- No real physical Windows agent has been installed and paired with a signed installer and operating-system-protected device credentials. The DPAPI synthetic experiment proves only current-user wrapping feasibility; it is not a deployed keystore.
- No paid live broker, TLS/WSS across proxies, distributed revocation, customer files, shell execution, durable execution/settlement integration, or real-world crash recovery was tested.
- The 39 legacy Go/Rust protocol cases cannot prove that Rust implements the modern SDK protocol. The modern read-only signed synthetic Go path remains local and isolated.
- No hosting price, throughput capacity, production latency, customer retention, or willingness-to-pay number is established by test success. Pricing is **not fixed**; collect anonymous aggregate traffic/concurrency/operation-cost measurements before an approved launch.

## Next verified workstream

1. Integrate pinned token verification, RFC 9728 discovery and per-tool scopes with a **local-only, intentionally synthetic** modern Go MCP resource-server test. Keep real IdP configuration and customer access blocked until correctly verified.
2. Select an OS-supported Windows key-custody implementation, explicit user-attended enrollment/consent and signed agent distribution; test cross-user and recovery failure cases.
3. Implement durable job IDs and state, unknown-outcome reconciliation, retry suppression and exactly-once **accounting**, then fault-injection tests.
4. Run legitimate opt-in pilot measurements and revisit capacity/margins/pricing only after measured costs and pre-launch approval.

**Hard controls remain:** no Mac until owner reauthorization; no weakening of Windows security; no paid/provider public deployment or high-load tests without an approved cost cap; no real customer computer access or secrets based on synthetic evidence alone.
