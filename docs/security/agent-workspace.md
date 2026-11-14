# Go local read-only agent threat boundaries

This is a local proof-of-concept CLI, **not** a remotely accessible agent.

- Requires an explicit operator-selected directory. There is no default home or filesystem root.
- Uses Go's `os.OpenRoot` for traversal-resistant rooted access.
- Reads regular files only, with a maximum of 64 KiB per file in the CLI.
- Lists at most 100 non-recursive directory entries in the CLI.
- Rejects absolute paths, `..` escapes, and special filesystem entries.
- No network listener, no shell commands, no file writes, no browser control, no credentials and no background execution.

## Known limits

`os.Root` does not prevent crossing mount points/bind mounts or reading special virtual filesystem files on all platforms. The agent checks that opened file handles are regular, but a full production security review must also cover hard links, mount boundaries, permission checks, user consent, sensitive-file redaction, text decoding, quota accounting, stream budgets, and OS-specific sandboxing. It must not be treated as a complete security boundary or connected to an internet-facing MCP server without a hardened device authorization protocol.

## Local example

```sh
mkdir -p /tmp/devicebridge-demo
printf 'hello\n' > /tmp/devicebridge-demo/hello.txt
go run ./cmd/device-agent -root /tmp/devicebridge-demo -list .
go run ./cmd/device-agent -root /tmp/devicebridge-demo -read hello.txt
```
