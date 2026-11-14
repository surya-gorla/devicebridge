# Mac-to-Windows evidence handoff (2026-11-14)

This directory is part of the **private** `surya-gorla/devicebridge` repository.

The collection consists of **113 text artifacts (80,883 bytes of archived content)**:
72 previously ignored files from `benchmarks/reports/raw/`, and 41 relevant
temporary outputs produced while building and testing DeviceBridge on the Mac.
Both successful and unsuccessful benchmark attempts are retained. In particular,
the original shell-timer and Bash compatibility failures have *not* been
silently rewritten as passing results.

## Integrity and provenance

- `manifest.json` lists each artifact, its original source category,
  original SHA-256 and archived SHA-256, byte size, and whether normalization
  occurred.
- The archived copies were checked for common secret signatures and sanitized
  for local username, hostname, absolute home-directory paths, email addresses,
  and terminal ANSI formatting when present.
- **Original SHA-256 values refer to the original Mac source files.** On
  Windows, verify the *archived* SHA-256 values instead, because sanitized
  copies can legitimately have different checksums.
- Run `python scripts/handoff/verify_evidence.py` from the repository root.
- `scripts/handoff/collect_mac_evidence.py` was the collection script. It
  does not collect unrelated personal files or credentials and is not a
  general-purpose customer-log uploader.

## Included

- All previously ignored raw capped-benchmark output files, including
  metadata, resource limits, `docker stats` samples, results, program logs,
  error streams, failure markers, and summaries.
- Relevant `/tmp/devicebridge-*` and `/tmp/db-*` **text** run logs, tests,
  original Dockerfile experiments, and early Go/Rust measurement files.
- Toolchain-installation log and the historical temporary Cargo lock snapshot,
  retained as diagnostic history **not** active build inputs.
- A small synthetic workspace fixture (no customer data).

## Deliberately excluded

- `.git` internal files: all required commits and branches live in GitHub.
- Compiled Mac executables, Docker image layers, Go/Rust downloaded compiler
  distributions, Cargo/Go caches, Python `__pycache__`, and unrelated local
  machine files. Rebuild from `go.mod/go.sum`, `rust/Cargo.lock`, the
  Dockerfiles, and source.
- Secrets, shared test tokens, GitHub credentials, customer documents, local
  OS identity settings, and any data outside the audited DeviceBridge paths.

## Interpretation

These are **local Mac/Docker Linux ARM64** historical results, including some
failed tests. They are **not** Agent37 provider tests, not measurements from
a Windows machine, and not a production throughput or cost guarantee.

For Windows cloning, testing, recovery steps, and a one-command verifier see:
`docs/handoff/WINDOWS_MIGRATION.md`.
