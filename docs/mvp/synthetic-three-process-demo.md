# DeviceBridge — isolated three-process local demo

**Status:** tested prototype, not real customer-device access.

This demonstration proves that our **official MCP client** can request a file through the **Go broker** and receive a result from a **separate outbound WebSocket device process**. The device is allowed to open only a specially marked **temporary synthetic fixture**. It cannot open the user's Documents folder or run shell commands.

## Flow

```text
MCP SDK client: cmd/demo-client
             |
             | HTTP POST, 2026-07-28, MCP-only development Bearer token
             v
Go broker: cmd/demo-bridge (127.0.0.1:8092)
             |
             | bounded request ID + "read" / "list" only
             | one outbound-connected synthetic demo device
             v
Device: cmd/demo-device --root TEMP/devicebridge-demo-*
             |
             | on-device os.Root restriction, 64 KiB read cap
             v
hello.txt -> bounded JSON response -> official MCP result
```

## One-command verification of the protocol and permissions

Go **1.25+**:

```sh
go test -race ./internal/demorpc ./internal/demodevice -count=10
go vet ./internal/demorpc ./internal/demodevice
```

The Go tests start real HTTP/WebSocket listeners and exercise the SDK client, the broker and the device library. They also test denial cases and 24 concurrent reads. They are **not** a cloud network test.

## Separate-process demonstration

Build the three programs:

```sh
go build -o /tmp/devicebridge-demo-bridge ./cmd/demo-bridge
go build -o /tmp/devicebridge-demo-device ./cmd/demo-device
go build -o /tmp/devicebridge-demo-client ./cmd/demo-client
```

Generate TWO distinct random 32+ byte tokens. Set DEVICEBRIDGE_DEMO_MCP_TOKEN for the broker and MCP client, and DEVICEBRIDGE_DEMO_DEVICE_TOKEN for the broker and device. The broker rejects identical role tokens. Never print, share or commit either token.

Generate a permitted synthetic fixture:

```sh
/tmp/devicebridge-demo-device -create-fixture
```

Start the broker and device in separate terminals, supplying the generated fixture path:

```sh
/tmp/devicebridge-demo-bridge
/tmp/devicebridge-demo-device -root /absolute/temp/devicebridge-demo-xxxxxx
```

Then call from a third shell:

```sh
/tmp/devicebridge-demo-client -mode read -path hello.txt
/tmp/devicebridge-demo-client -mode list -path .
```

`http://127.0.0.1:8092/demo-status` reports synthetic device presence only. The demo device retries with a bounded backoff when the broker is unavailable; restart the broker to verify it reconnects. **A disconnected in-flight read fails rather than being replayed automatically.**

## Windows notes

All four Go entrypoints — `demo-bridge`, `demo-device`, `demo-client` and `mcp-local-go` — were cross-compiled successfully from macOS to **Windows amd64**. They have **not yet been executed and visually verified on Windows**.

Use demo-device -create-fixture in PowerShell to create a disposable Windows fixture. Configure the two different role tokens in separate PowerShell sessions for the broker, client and device processes. Only an absolute path under the OS temporary directory is permitted. Never paste tokens into chat or GitHub.

The [Windows migration guide](../handoff/WINDOWS_MIGRATION.md) contains the ordinary clone and test commands.

## Security and limits

- **No public listener:** all three programs refuse non-loopback addresses.
- **Not account authentication:** two separate development tokens stand in for the MCP-client and device roles; neither has a real account or per-device identity. This cannot be offered to customers.
- **No production device pairing, revocation, authorization tickets or tenant isolation.**
- **No shell, write/delete, browser control or real personal documents.**
- **No usage-credit metering, durable jobs, retries of file actions or external network deployment.**
- **No Agent37 qualification:** all traffic stays on the authorized test machine.

Do not connect this demo implementation to a public URL. Production needs unique device credentials, a human owner approving each device and its workspace, OAuth for the AI client, and an independently checked operation permission on the physical device.

For POSIX development shells, the broker environment can be prepared with two separate commands:

    export DEVICEBRIDGE_DEMO_DEVICE_TOKEN="$(openssl rand -hex 32)"
    export DEVICEBRIDGE_DEMO_MCP_TOKEN="$(openssl rand -hex 32)"

Start the three programs from that shell (or propagate only the appropriate token to each process). A demo-device process retries safely if the broker starts later; stop it with Ctrl+C.
