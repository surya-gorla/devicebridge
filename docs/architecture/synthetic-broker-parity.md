# DeviceBridge synthetic device-broker parity (Go and Rust)

**Status:** local experiment; NOT a public remote-computer service.

The repository now has two independently runnable **loopback-only synthetic WebSocket brokers**:

- `go run ./cmd/broker-go -max-devices 1` (default `127.0.0.1:8090`)
- `cd rust && cargo run --locked -p devicebridge-broker-rs -- -max-devices 1` (default `127.0.0.1:8091`)

Both require `DEVICEBRIDGE_BROKER_TOKEN` set to a locally generated random development token at least 32 bytes long. Never commit or print that token. Start the brokers from separate shells, then use the **same client**:

```sh
go run ./cmd/broker-conformance -url ws://127.0.0.1:8090/devices/connect
go run ./cmd/broker-conformance -url ws://127.0.0.1:8091/devices/connect
```

The shared tests require capacity set to one and check missing/wrong authentication, invalid ID, spoofed Origin, duplicate device, capacity limit, heartbeat-ack behavior, session cleanup, and refusal of command-like frames. Both broker implementations pass on the authorized Mac, using the same Go conformance client.

Synthetic workload tests also verified 100 simultaneously active devices each receiving 5 heartbeat acknowledgements, and 500 idle devices for 10 seconds on localhost. Linux ARM64 containers with **1 vCPU/512 MiB RAM hard limits/no extra swap** each supported 500 idle sockets for 15 seconds, with zero reported simulation failures and no OOM kill.

**Single-run Docker memory samples**, not peak memory:

- Go broker: approximately 22.7–24.9 MiB
- Rust broker: approximately 5.7–7.9 MiB

Full inputs, image IDs, methodology and warnings are recorded in `benchmarks/reports/local-go-rust-synthetic-broker-2026-11-14.json`.

## Interpretation and architectural decision

The Rust broker uses less sampled memory in this limited 500-idle-connection workload, but **the sample is not sufficient to select Rust for production**. Container memory accounting includes different runtime/allocator behaviour; measured environments are Mac-hosted ARM64 Linux, not Agent37 x86; no production auth, database, file transfer, jobs, compression, TLS proxy or true customer work was included. Both implementations fit within a 512 MiB cap, so lower observed usage does not automatically produce an invoice saving on the provider's standard instance.

Keep Go as the reference for product functionality and Rust as a competing broker candidate. Re-run randomized-order, repeated tests under equal 256/512/1024 MiB limits, with increasing idle and active socket counts, 60-minute soak, reconnection storms, cgroup memory.peak/cpu.stat, and realistic per-device operations before drawing a cost/performance conclusion.

**Strict security boundary:** Both brokers share a single synthetic test token; neither has real pairing, per-device identity, OAuth, tenant isolation or durable job handling. Both forbid file/shell/mouse operations. Never expose these gateways to external networks or connect them to the real local agent. Production requires owner-approved device pairing, individually revocable credentials, short-lived operation authorizations and independent on-device permission enforcement.
