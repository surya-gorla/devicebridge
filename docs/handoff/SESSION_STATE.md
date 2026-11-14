# DeviceBridge — full work-session handoff (Mac to Windows)

**Recorded:** 2026-11-14.
**Repository:** private `surya-gorla/devicebridge`.
**Working branch:** `development`; `main` remains a release-only branch.
**Source revision before handoff evidence capture:** `3c191e4cd0589512195323b4880945e6021f5821`.
**Mac code at capture:** clean and synchronized with `origin/development`;
`git log --branches --not --remotes` showed no unpushed local-only commits.

## What was implemented and verified

| Area | Tracked work | Verified outcome | NOT verified |
|---|---|---|---|
| MCP transport | PR #11 | Go/Rust agree on 39 targeted legacy-MCP validation/security cases | Full 2026-07-28 modern MCP |
| Resource runner | PR #12 | Reproducible Linux ARM64 capped 256/512MiB profiles, 0 errors in initial tests | Long soak/production peak capacity |
| High-rate loader | PR #13 | 20,000/20,000 synthetic `tools/list` operations at requested 2,000 RPS for each capped language run | Customer machine requests |
| Financial model | PR #14 | Seven tests, explicit unknown network and production-rated RPS inputs; $2 top-ups are scenarios | Actual profitability/merchant pricing |
| Go broker | PR #15 | Synthetic WebSocket 100 active / 500 idle, bounded protocol, local-only | Production device pairing or execution |
| Rust broker | PR #16 | Go simulator interoperates with Rust; 500 idle sockets under identical hard caps | Production connection density on Agent37 |
| Security | PR #19 | OAuth/user/device trust separation decision and threat model recorded | Implemented OAuth or security certification |

Earlier Go agent, Rust gateway, initial benchmark research, issue tracking
and archived reports are already retained in the same Git history.

**Selected measured facts:** Docker Desktop Linux ARM64 0.5 vCPU/256MiB
static MCP test: both languages completed 20,000/20,000 requests within
approximately ten seconds at 2,000 requested RPS; no reported errors,
drops or OOM. Synthetic WebSocket broker tests: each Go/Rust broker held
500 *idle* simulated sessions under 1 vCPU/512MiB for 15 seconds with no
reported failures or OOM. These are **one-run local screening numbers**,
not sustained Agent37 throughput. The detailed reports and raw evidence
are in `benchmarks/reports/` and `benchmarks/evidence/`.

## Missing from Git before this migration

Exactly **72 files** under the previously ignored
`benchmarks/reports/raw/` and **41 relevant temporary text files**
under `/tmp/devicebridge-*` and `/tmp/db-*`. They are now copied,
sanitized, checksummed and preserved under:
`benchmarks/evidence/mac-2026-11-14/`.

This includes successful and failed benchmark runs, negative test output,
resource samples, build logs, experimental Dockerfile configurations,
synthetic fixture and toolchain-install diagnostics. Original source files
remain unmodified on the Mac. Mac-only compiled binaries and downloaded
compiler caches are intentionally excluded because they are rebuildable.

Read the evidence folder README and
`docs/handoff/WINDOWS_MIGRATION.md` before moving machines.

## Security and product state

- Experimental only; no paid/cloud Agent37 deployment performed.
- MCP endpoints and device brokers bind to localhost.
- Brokers share an ephemeral *synthetic test* credential; not usable as
  a production authorization system.
- Actual connected user-computer operation, OAuth, signed pairing,
  revocation, quota settlement and durable idempotent jobs are not built.
- Do not expose this code publicly as an unrestricted remote computer tool.
- Do not claim verified ChatGPT/Claude plugin marketplace acceptance.
- Do not choose Go vs Rust based only on sampled idle-socket memory.
- The finance model includes a hypothesized 4,000-free-operations plan
  and a $2/10k top-up; those are **not** published prices or audited profit.

## Next engineering handoff

1. [Issue #17](https://github.com/surya-gorla/devicebridge/issues/17):
   modern MCP SDK-based protocol and real AI-client interoperability.
2. [Issue #18](https://github.com/surya-gorla/devicebridge/issues/18):
   resource-server OAuth, device identity and separation of trust.
3. [Issue #2](https://github.com/surya-gorla/devicebridge/issues/2):
   secure pairing and local permission enforcement.
4. [Issue #8](https://github.com/surya-gorla/devicebridge/issues/8):
   Agent37 Linux/amd64 load and memory qualification (requires provider
   authorization and an explicit spending ceiling).

The next host is Windows. Rebuild Go/Rust there, run integrity and tests,
then use WSL2 + Docker for Linux resource comparison. Historical Mac
ARM64 results are preserved as data, not a performance-equivalence claim.
