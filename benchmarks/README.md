# Benchmark protocol

Run the **same** MCP workloads against both gateways. This repository does not claim Agent37 throughput without measured tests.

Local test example (start the Go or Rust gateway in a separate terminal):

```sh
go run ./cmd/gateway-go
go run ./cmd/bench-local -url http://127.0.0.1:8080/mcp -requests 500 -concurrency 10
```

The benchmark sends safe `tools/list` requests with distinct JSON-RPC IDs. It reports completed throughput, wall-clock duration, errors, and p50/p95/p99 latency. Runs on loopback only by default, and remote targets require `-allow-remote`. A hard bound of 100 concurrency and 10,000 requests prevents accidentally generating unrestricted traffic. The result is **not** an Agent37 capacity figure.
