# Local resource-capped Go/Rust MCP benchmark

This runner compares the **same narrow status-only MCP gateway work** in Linux containers under the same enforced CPU/memory ceiling. It is not a production benchmark or an Agent37 benchmark.

Run from the monorepo root:

```sh
bash benchmarks/resource/run.sh small
bash benchmarks/resource/run.sh low
bash benchmarks/resource/run.sh medium
```

Profiles:

| Name | Gateway CPUs | Gateway memory | Extra swap |
|---|---:|---:|---:|
| low | 0.5 | 256 MiB | None |
| small | 1 | 512 MiB | None |
| medium | 2 | 1024 MiB | None |

The script refuses non-listed profiles, uses **no network egress**, never targets third-party hosts, executes Go/Rust separately, and uses an independently capped Go load generator. It is a local workflow and does not enable GitHub Actions.

Optional environment variables: `BENCH_RATE` (1-2000; isolated loopback only), `BENCH_SECONDS` (1-120), `BENCH_WORKERS` (1-100), `BENCH_ORDER` (`go-rust` or `rust-go`; alternate across repeated trials), and `RESOURCE_REPORT_DIR`. Never use Bash's reserved elapsed-time variable `SECONDS` as the benchmark duration. The sustained runner additionally enforces a hard maximum of 24,000 scheduled calls. Runs are stopped if the generator reports any failed or dropped requests. Hard caps are recorded in the report.

Go is built for the Docker guest's native Linux architecture using the installed Go compiler. Rust is built from the pinned workspace lockfile in the versioned Dockerfile, and both images are run separately with `--network none`, read-only filesystem, dropped capabilities and no-new-privileges. Build/test image sizes are **not** the full customer agent deployment footprint.

Results land under `benchmarks/reports/raw/` (gitignored). The run directory records Git commit SHA, Go/Rust versions, Docker architecture/resources, image IDs, CPU/memory constraints, result JSON, sampled `docker stats` and container OOM/restart state. Do not mistake sampled memory for exact peak RSS. Always investigate errors, failed generator attempts and OOM status before publishing results.

This runs within Docker Desktop's VM. For Agent37 provider qualification, build matching **Linux/amd64** images and test on an authorized isolated Agent37 instance with a separately authorized load generator, documented bandwidth terms, a strict spend cap and provider permission. On the currently authorized Mac, Docker Desktop has less than 4 GiB VM RAM; the 2-vCPU/4-GiB Agent37 profile must not be claimed from these local results.

See `docs/benchmarking/go-rust-agent37-resource-qualification.md` for the complete protocol and the list of unimplemented production workloads.

The first two validated profiles (256 MiB/0.5 CPU and 512 MiB/1 CPU) are in `benchmarks/reports/local-resource-go-rust-2026-11-14.json`. They are one-run screening results at 200 RPS, not performance ceilings. The raw Docker samples remain locally in gitignored `benchmarks/reports/raw/`.
