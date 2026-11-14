# Architecture

DeviceBridge uses a Go-first implementation with an independently benchmarkable Rust gateway and language-neutral contracts.

Initial stages:
1. Local-only MCP foundation, no machine control.
2. Authenticated broker and simulated devices with explicit permissions.
3. Read-only local agent in a bounded workspace.
4. Device operation lifecycle, secure persistence, metering.
5. Agent37 staging and controlled Go/Rust benchmark.

Cloud execution, billing and unrestricted desktop actions are intentionally deferred. The gateway must not become unrestricted authority over connected machines. The agent must validate every action locally.
