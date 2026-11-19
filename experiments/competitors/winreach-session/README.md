# WinReach persistent-session behavior probe

This original harness checks two observed behaviors in external source from
[`GhouI/winreach-mcp`](https://github.com/GhouI/winreach-mcp) at exact commit
`304a8adca23d32f2878f796def9996eb7cb55ac4`. It contains no copied upstream implementation.

## Run

Use a separate disposable checkout. Do not install or start WinReach.

```sh
git clone --no-checkout https://github.com/GhouI/winreach-mcp.git /tmp/winreach-probe-source
git -C /tmp/winreach-probe-source checkout --detach 304a8adca23d32f2878f796def9996eb7cb55ac4
node probe.mjs /tmp/winreach-probe-source > result.json
```

Tested with **Node v24.22.1, Linux x64**, on 18 November 2026 (India date).
No npm packages are required. The harness verifies HEAD plus the SHA-256 of four
source modules and the upstream MIT license. A mismatch stops the run. On systems
that convert Git line endings, use a checkout with original LF bytes.

The harness uses Node's built-in TypeScript transformation; its experimental-feature
warning is expected. Generated JavaScript is stored in a fresh temporary directory
and removed afterward. Source files in the supplied checkout are never modified.

## Isolation and meaning

Only `git rev-parse HEAD` is invoked as a real child process, before loading the
upstream modules. Their `spawn` function is replaced by an in-memory fixture.
No PowerShell command, remote agent, installer, HTTP listener, public service,
customer device or personal-directory workflow runs. This is source behavior
reproduction, not native Windows end-to-end validation or a hosted-service exploit.

The assertions intentionally confirm the behavior of the pinned version:

| Case | Observation |
|---|---|
| Per-call output cap of 4 bytes; runtime cap 1024 | 10 bytes returned and `truncated=false`. |
| Complete marker carrying exit code 7 | Reports 7; positive control. |
| Same marker split from the `:exit=7` suffix | Reports 0. |

Exit zero means the **four behavioral assertions reproduced the recorded findings**.
It does not mean the upstream executor satisfies a correctness gate. The behavior
comes from `src/powershell/session.ts: handleStdout()`: final buffer construction
uses the runtime limit, and an incomplete exit suffix defaults to zero.

The supplied `result.json` is the actual run output. Native Windows frequency,
real child-process framing and full HTTP client impact are unmeasured. These
findings justify additional tests and rejecting unchanged parser reuse; they do
not establish willingness to pay for DeviceBridge or a durable competitive edge.

The upstream implementation remains MIT licensed with its original author notice.
No upstream source is distributed by this harness. This task made no upstream
issue, comment, pull request or production-service security disclosure.
