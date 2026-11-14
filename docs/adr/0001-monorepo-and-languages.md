# ADR 0001: Go-first, Rust-parity monorepo

Status: Accepted for initial implementation.

One private monorepo hosts Go gateway and agent, a Rust parity gateway, shared schema, tests, benchmarks, finance and deployment. Go is the first runnable implementation. Rust parity must be demonstrated with shared conformance tests before comparative throughput claims. Agent37 is an interchangeable hosting candidate, not a required dependency. Paid load tests require explicit capped authorization. No CI runs are required by the initial workflow; local Mac tests and recorded results are the evidence.
