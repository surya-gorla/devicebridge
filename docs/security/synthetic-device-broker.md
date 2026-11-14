# Simulated-device WebSocket broker — SECURITY BOUNDARY

**Status:** local-only pre-production transport experiment, not a remote computer product.

This stage introduces a loopback-only Go WebSocket broker and synthetic device fleet. A synthetic "device" can only send a JSON heartbeat and receive a JSON acknowledgement. Neither broker nor simulator can read, modify or execute real computer resources. The existing `cmd/device-agent` remains completely offline and is not connected to this broker.

## Local test

In a controlled shell, generate an ephemeral token **without printing or committing it**, then build/start broker and simulator:

```sh
export DEVICEBRIDGE_BROKER_TOKEN="$(openssl rand -hex 32)"
go build -o /tmp/devicebridge-broker ./cmd/broker-go
go build -o /tmp/devicebridge-simulator ./cmd/device-simulator

/tmp/devicebridge-broker -max-devices 150 &
broker_pid=$!
/tmp/devicebridge-simulator -devices 100 -seconds 5
kill "$broker_pid"
unset DEVICEBRIDGE_BROKER_TOKEN
```

The default local broker endpoint is `127.0.0.1:8090`. The simulator refuses non-loopback targets and limits traffic to at most 2,000 devices and 120 seconds (30 seconds in idle mode). The broker refuses non-loopback Host headers, unexpected browser Origin, missing/mismatched development tokens, invalid IDs, duplicate device sessions and excess capacity. Each WebSocket message is limited to 4096 bytes and must be a heartbeat with a nonnegative sequence number.

## Important known limitations

- The shared environment token is a **test credential only**. It is **not** production user/device identity; any simulator with the token can impersonate a synthetic ID. No OAuth, tenant identity, device certificate, pairing approval, credential rotation or revocation.
- Session state is in one in-memory process; restarts disconnect all devices. No broker sharding, durable device presence or backpressure when database/storage fail.
- While the broker supports thousands of synthetic sessions in principle, it has not been capacity-certified with Agent37 networking or Linux/amd64. Do not project session memory or tenant availability from short local smoke runs.
- It does **not** expose any MCP tools and has no connection to the real local file agent. **Do not open this listener to the internet or embed these tokens in customer software.**
- A later production broker needs independently verified per-device credentials, secure pairing, scopes enforced on the physical device, multiple-tenant authorization, message signatures/IDs, expiry/revocation, resource quotas and failure-recoverable jobs.
- All testing must use synthetic IDs, no customer data or workloads, and no paid provider without explicit spending and load authorization.
