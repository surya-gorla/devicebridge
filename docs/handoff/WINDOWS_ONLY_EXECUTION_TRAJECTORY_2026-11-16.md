# DeviceBridge — Windows-only execution trajectory

**Decision date:** 2026-11-16  
**Scope:** active DeviceBridge development until the owner explicitly changes this restriction  
**Status:** operating decision; no production authorization

## Non-negotiable access rule

**The owner's Mac is unavailable for several days. Do not connect to it, request tools against it, use it for builds, wake it, or otherwise access it until the owner explicitly authorizes reuse.** Prior source-control records and historical test artifacts already preserved online remain readable; they are not authorization to use that computer.

Development continues through the connected Windows 11 machine, authenticated GitHub repository tools, and verified, authorized non-Mac execution environments. Avoid contacting the owner merely for routine engineering decisions.

## Actual working environments and evidence

1. **Windows 11 x64 / GitHub** — the local private Git clone and GitHub repository are available for source inspection, branches, PRs, static review and documentation; the Windows terminal can execute Git and Python. Smart App Control blocks native Go/Rust compiler components. WSL initialization currently reports `Wsl/CallMsi/Install/REGDB_E_CLASSNOTREG`. **Do not disable Smart App Control, bypass code integrity, or attempt covert compiler evasion.**
2. **Existing isolated Linux x86_64 session** — Go **1.23.2** is available, but outbound DNS/network access is unavailable and the repository requires **Go 1.25+**. Therefore it can verify deliberately isolated, standard-library-only Go components, not the full DeviceBridge repository. Do not claim Go 1.23 runs prove Go 1.25 compatibility.
3. **Authorized modern Go/Rust environment** — a release and security-validation gate, not an assumed prerequisite for every independent design or source task. It must be **non-Mac**, owner-authorized, and have an acceptable cost and supply-chain posture.

### Fresh checks performed without the Mac (2026-11-16)

On the connected Windows machine (read-only checks):

- `python -m unittest discover -s finance -p 'test_*.py' -q` — **7 passed**.
- `python scripts/handoff/verify_evidence.py` — **113 files / 80,883 bytes verified**.
- `python -m compileall -q finance scripts/handoff` — **passed**.

In isolated Linux with Go 1.23.2 (the **standalone resource-metadata helper only**, not the repo):

- `gofmt -l oauthmeta/metadata.go oauthmeta/metadata_test.go` — empty output, formatted.
- `go test -race -count=3 ./oauthmeta` — **passed**.
- `go vet ./oauthmeta` — **passed**.

These results do not clear the Go 1.25+ whole-repo release/security gate.

## Workstreams and sequence

| Workstream | Continue immediately on Windows / GitHub? | Graduation gate |
| --- | --- | --- |
| OAuth protected-resource discovery, tests and negative-case review (PR #35) | Yes; keep draft while full tests unavailable | Go >=1.25 race/vet, security review, real IdP/client interoperability later |
| Pinned JWT resource verifier and human/tenant claim policy (PR #33) | Yes; static review and isolated test design. Keep draft | Trusted Go >=1.25 suite, correct real issuer/audience/JWKS model, denial tests |
| Device enrollment, key proof, revocation and on-device one-time approval | Review existing contracts and tests now; no public execution | Full end-to-end security tests and explicit human owner consent |
| Windows agent and user approval UX | Source, UX and negative-case planning can proceed | Trusted Windows executable validation, no arbitrary shell and no blanket file access |
| Rust and Go parity / load results | Maintain conformance fixtures and resource-budget design | Go/Rust trusted builds, real representative workload, hard resource limits |
| Pricing and quota ledger | Python financial model and pure logic tests can continue | Atomic accounting under concurrency; real provider pricing and approved spend caps |
| Public AI-client linking and hosted MCP | Architecture and standards review only | Working OAuth, permission UX, full suites, cost/security approval; no deployment yet |

## Executable next checkpoints

1. Continue targeted static review of PR #33. Record reachable security bugs and missing negative cases; no speculative claims of successful token verification.
2. Keep PR #35 isolated and draft. Improve RFC 9728 and MCP authorization compliance, then qualify it on a trusted Go 1.25+ **non-Mac** toolchain.
3. Establish a no-security-downgrade, non-Mac build/test path. Prefer an approved locally available toolchain or an explicitly authorized environment; **do not use paid CI or cloud infrastructure without a spending ceiling and approval**.
4. Implement and verify customer-consented account/device binding and read-only operation approval behind fail-closed checks. Do not expose the synthetic pairing lab or unapproved customer file access.
5. Evaluate durability, retries, exact one-use permissions, credit-ledger atomicity and Agent37 proxy economics using actual measurements before a commercial beta.

## Branch and release rules

- Work from GitHub `development`, feature branches and small reviewed PRs; `main` is the release branch. Avoid moving untested draft PRs onto `development`.
- Never treat archived Mac tests as new Windows test results.
- Keep all meaningful source, reports and architecture decisions online, without secrets or personal filesystem paths.
- If a task is blocked on a trusted compiler, continue the independent workstreams and clearly record the gate; do not make the project wait for the Mac.
- Costs, high-load tests, third-party accounts, public deployment and computer access retain the existing explicit authorization requirements.

**Cross-references:** `AGENTS.md`, `docs/handoff/WINDOWS_NATIVE_VALIDATION_2026-11-16.md`, `docs/adr/0010-oauth-resource-discovery.md` (PR #35), `docs/security/threat-model-v1.md`, PR #33, PR #35.
