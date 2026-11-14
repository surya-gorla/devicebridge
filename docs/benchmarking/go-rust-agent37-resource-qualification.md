# DeviceBridge — Go/Rust Agent37 resource-qualification protocol

**Status:** Approved for planning and low-impact local preflight only; NOT production benchmark-certified.  
**Owner:** CTO / Performance / SRE / Security / CFO.  
**Tracking:** [#8](https://github.com/surya-gorla/devicebridge/issues/8) (benchmark), [#9](https://github.com/surya-gorla/devicebridge/issues/9) (protocol drift).  
**Date:** 2026-11-14.

## 1. Decision and non-goals

Find the lowest **total cost of ownership per successful, authorized customer operation** while meeting correctness, security, latency, memory and reliability SLOs. Go is the implementation baseline; Rust is a legitimate competing gateway. Do not choose a language based on one short localhost throughput number.

We do not yet have a remotely callable computer agent, secure device broker, user OAuth, credit ledger, or production Agent37 deployment. Current Go/Rust gateways only expose a static MCP status tool. These are **language microbenchmarks**, not paid-product capacity measures.

There are three distinct environments:
1. macOS arm64 native: fast functional iteration and regression tests. Not a proxy for Linux resource limits.
2. Docker Desktop Linux arm64 with cgroup v2 limits: compare language/resource sensitivity on the same host. As observed on 2026-11-14, the Docker VM has **4 vCPUs and 4,107,141,120 bytes (~3.83 GiB) total RAM**. Run at most 2 GiB gateway containers while leaving memory for the load generator. Do not claim an Agent37 4-GiB result.
3. Agent37 **Linux/amd64** standard instance, initially 2 vCPU/4 GiB RAM with documented disk configuration: the decisive provider test after explicit approval and spending cap. Local x86 emulation can check compatibility but must not be used for final x86 performance claims.

Cloud rate reference: https://www.agent37.com/pricing . A 2-vCPU/4-GB/4-GB-disk standard allocation is quoted at $4.76 per 730-hour month. Standard instances share host CPU; higher performance is not guaranteed merely by vCPU count. Pricing excludes egress/model/tool/DB/support expenses; verify minimum disk shape and contract before deployment.

## 2. Correctness and reproducibility gates

Before any Go/Rust cost/performance decision:
- Align behavior with an explicitly pinned MCP specification and official SDK where appropriate.
- Shared black-box fixtures: initialize, negotiated protocol revision, notifications, ping, list, call, valid/invalid HTTP headers, Content-Type, Accept, JSON-RPC ID types, malformed JSON, oversized body, invalid UTF-8, and session semantics.
- Negative security tests: unauthorized tool invocation, path traversal, symlinks, replay, cross-tenant access; local agent remains offline until proper auth/broker design.
- Reproduce observed parity drift (2026-11-14): Go accepted `Content-Type: text/plain;application/json` (200) vs Rust 415; Go accepted `id:null` vs Rust returned an error; malformed JSON gave Go 200 vs Rust 400. See #9.
- Pin commit SHA, compiler/toolchain version, dependencies/lockfiles, image digest, OS/kernel/architecture, cgroup settings, load-generator build, operation mix and configuration. Record test failures, not only successes.

No credentials, personal files or paid cloud infrastructure in repeatable load tests.

## 3. Hard resource cap matrix

Run each configuration separately for **Go and Rust**, using container hard limits. Preflight using a *separate* load-generation container, with its own CPU/RAM cap. Stop each instance and verify exit/OOM status after each run.

| Profile | Gateway vCPU cap | RAM hard cap | Purpose |
|---|---:|---:|---|
| L0 | 0.5 | 256 MiB | Low-memory crash/GC behavior |
| L1 | 0.5 | 512 MiB | CPU contention |
| L2 | 1.0 | 512 MiB | Current local preflight |
| L3 | 1.0 | 1 GiB | Stable midrange |
| L4 | 2.0 | 2 GiB | Local large-cap screen |
| A37 | 2.0 | 4 GiB | **Agent37 only** until the local Docker VM is resized safely |

Use `--memory-swap` equal to `--memory` to disable additional container swap in these tests. For Go, vary `GOMEMLIMIT` (e.g., 70/80/90% of container RAM) and separately test the default `GOGC`. `GOMEMLIMIT` is a **soft** runtime budget, not a kernel OOM cap (https://go.dev/doc/gc-guide). For Rust, keep allocator/runtime settings controlled and record process RSS, heap/task growth and Tokio worker configuration. Both languages must be subject to the **same hard cgroup limit** (https://docs.docker.com/engine/containers/resource_constraints/).

Do not aggregate Go heap-only statistics with Rust whole-process RSS.

## 4. Workload matrix

The same fixture corpus, request distribution, concurrency and response validation must be used on both implementations. Split results:
- **G0**: lightweight `tools/list` and `ping` (current baseline only).
- **G1**: strict HTTP/JSON-RPC parse & validation, 0.5/4/16/64 KiB request/response profiles and explicit 1-MiB rejection.
- **G2**: real authentication, tenant/quotas, audit and durable job state, with identical downstream dependencies.
- **G3**: simulated device router/broker, 10 ms / 100 ms / 1 s / 30 s device delays, 1/100/1000+ concurrent device sessions and reconnect storms.
- **G4**: bounded read-only real computer operations in an explicitly authorized synthetic workspace.
- **G5**: billing/metering, idempotency and database outage behavior with synthetic accounts.

Any workload requiring nonexistent functionality remains **NOT TESTED**, not assumed successful.

Rate-controlled arrival targets: 25 → 100 → 250 → 500 → 1000 → 2000 RPS, ending at the first failure of SLO; each step must be explicitly bounded. Current `bench-sustained` tool caps at 200 RPS; upgrade it with safe hard caps and scheduling/closed-loop checks before using higher rates. Add concurrency 1/10/50/100/500/1000 under explicit limits.

Network payload distribution for the realistic mix should include directory responses, small file bodies, bounded logs, rejection traffic and deliberate slow-device requests. Do not count internal retries as separate customer billable operations.

## 5. Benchmark mechanics and statistical validity

- Preflight: functional correctness, resource cap confirmed via `docker inspect`, no unexpected persistent processes.
- Warmup: 1–2 minutes to stabilize caches/GC.
- Each load cell: at least 5 repeated samples, alternating Go/Rust test order; never simultaneously saturate both on the same host.
- Screening: 10–15 minutes per candidate rate after warmup. Promote passing candidates to a 60-minute sustained soak; separately test 24h leak behavior if needed.
- Sample at 1-second granularity: cgroup `memory.current`, `memory.peak`, `memory.events`, `cpu.stat` usage/throttled periods; container exit status, network bytes, system load; Go `gctrace`/pprof and GC allocation; Rust runtime/task metrics/profiler.
- Every result: scheduled, sent, rejected, received, completed, failed, dropped, timed out, retried, duplicated; wall time, CPU seconds, p50/p95/p99/p99.9, throughput, CPU utilization, RSS, memory peaks, OOM and throttling. Show both gateway-only latency and end-to-end operation latency.
- Load-generation limits matter: compare offered RPS against **successfully scheduled/accepted** RPS. A generator that cannot keep up cannot establish the gateway's capacity. Put the generator on a separate machine for Agent37 runs.
- Failure intervals: include and report uncertainty/variance. A fast 0.2-second burst is not steady-state evidence.

## 6. Fault and security matrix

Fail the candidate if any of the following produces unauthorized machine access, duplicate billable operation, silent data loss or uncontrolled resource escalation:
- Reject 1–10 MiB input bodies and large headers safely, with bounded memory and predictable HTTP status.
- Malformed JSON, invalid Content-Type/Accept, unknown tool names, invalid session tokens, replayed IDs and expired authorization.
- Slow clients (partial uploads/responses), forced disconnects, cancelled tasks and response backpressure.
- Abrupt process kill, restarted broker, unavailable database, lost device, expired job and duplicate retries; unknown-outcome job state handled separately.
- 10× and 100× arrival bursts only in controlled local/staging environments with hard ceilings.
- Many idle sessions and active session send/receive, memory leak checks, burst reconnects, tenant fairness; these tests are gated on the broker actually existing.
- Host CPU contention and memory pressure without destabilizing the Mac.

Use synthetic fixtures and an isolated network; do not expose unauthenticated gateways publicly.

## 7. Candidate SLOs and decision gates

- Protocol / security semantics: **100% pass** for required fixtures; no unauthorized or duplicated device operations.
- Steady-state rated gateway workload: >=99.9% successful operations; no unexpected process restarts or OOM kills; no silent drops.
- Gateway overhead p95 <250 ms and p99 <1 s excluding device execution; end-to-end targets to be negotiated based on device latency.
- Resource budget: >=30% CPU and >=20% RAM headroom at the selected rated capacity for 60 minutes; memory trend after warmup not increasing >5%/hour without explanation.
- Return safe, explicit overload errors rather than uncontrolled tail latency.
- If one language performs better on G0 only but lacks comparable G2/G3 features, result is **inconclusive**, not a product decision.

## 8. CFO / commercial model

Derive results from **successful billable MCP operations**, not raw HTTP requests.

```peak_required_rps = monthly_billable_operations * internal_attempt_multiplier / seconds_in_month * peak_to_average_factor
gateway_instances = ceil(peak_required_rps / (measured_slo_rps_per_instance * target_utilization))
gateway_lease = gateway_instances * published_instance_monthly_rate
fully_loaded_service_cost = gateway_lease + broker + database + audit + network + backups + observability + direct_support
cost_per_million_successes = attributable_total_cost / successful_billable_ops * 1e6
```

Compare economics at 1k / 10k / 100k users, each using 10%, 50%, 100% of the **4,000 free operations/month**, then 0.5%, 2%, 5%, 10% paid conversion for **$2 / 10,000 extra operations** (candidate pack). Model 50 KiB / 500 KiB / 5 MiB average transferred data, 1×/5×/10×/100× peak load, and 1%, 5%, 20% internal retries. Payment processing, self-service support and free-user subsidies must be included. Account for egress using a verified provider quote (not an invented flat fee).

**Go → Rust selection:** Compare 12-month engineering/maintenance and security cost against infrastructure savings. Require meaningful, repeatable total-cost improvement, not a low-confidence 5% burst RPS win.

## 9. Execution order

1. Resolve #9 protocol drift and expand conformance tests.
2. Commit reproducible Docker resource-capped scripts and telemetry capture; validate with Go and Rust on Linux arm64.
3. Establish 256 MiB–2 GiB memory / 0.5–2 vCPU baseline curves and test failure response under load.
4. Add auth and broker to both implementations behind language-neutral contracts; compare G2/G3 workload parity.
5. Implement connection-memory and failure-recovery benchmarks with synthetic computers.
6. Request Agent37 provider load/egress/concurrency clarification and explicit spending approval.
7. Run **Linux/amd64 Agent37** repeated benchmarks with external generator and charge reconciliation.
8. Publish an ADR with measured limits, finance model and evidence-backed Go/Rust recommendation.

## 10. Measurements so far (local only)

On 2026-11-14, using Docker Desktop Linux **arm64** on an Apple M5 Mac, the Go and Rust gateways were each run in **separate containers** with exactly **1 vCPU, 512 MiB hard memory, no extra swap, read-only root filesystem, no external network and reduced Linux capabilities**. A separate Go load-generator container sharing the gateway's network namespace sent fixed-rate lightweight `tools/list` requests. Neither test is an Agent37 measurement.

| Gateway | Requested rate | Duration | Sent | Successful | Failed | Dropped | p95 | p99 | Sampled memory |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| Go, GOMEMLIMIT 384MiB | 200 RPS | 30s | 5,999 | 5,999 | 0 | 0 | 0.412 ms | 0.579 ms | roughly 10–13 MiB |
| Rust, release build | 200 RPS | 30s | 5,994 | 5,994 | 0 | 0 | 0.382 ms | 0.515 ms | roughly 1.2 MiB |

`docker inspect` showed **OOMKilled=false** for both. Memory data are periodic Docker stats readings and **not exact peak RSS, cgroup memory.peak or allocator-attributed memory**; output excludes image layers. Difference between sent counts is scheduling jitter (all issued calls succeeded), not failure. These are single-run, unsaturated, static tool-list microbenchmarks. They are **insufficient** to declare a Go/Rust winner, memory-per-connection capacity, production throughput, or an Agent37 fleet size.

Earlier in the same session, Go also completed 10,000 lightweight calls in 0.181s (~55,214 observed *burst* RPS) under the same 1-vCPU/512-MiB cap with 0 failures and 14.91 MiB post-burst memory; that isolated burst is **not sustainable throughput**.

The formal repeated resource curve, WebSocket/device workloads, genuine 2-vCPU/4-GiB provider test and production cost model remain pending.
