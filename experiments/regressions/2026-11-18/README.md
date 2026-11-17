# Reproduce the 18 November baseline failures

This diagnostic runs only synthetic, loopback/temporary-directory tests on Linux.
Use a disposable DeviceBridge checkout at the exact baseline below. It does not
install or start a user-device agent, contact an identity provider, or change that
checkout. Go overlays add the regression source without editing repository files.

```sh
git worktree add --detach /tmp/devicebridge-baseline 432d1abd98d3b0781602dcb5d4535048f5dca97c
python experiments/regressions/2026-11-18/reproduce_baseline.py /tmp/devicebridge-baseline --go /path/to/go
```

Tested with checksum-verified Go 1.25.14 on Linux amd64. Dependencies must already
be available in the Go module cache, or Go must be allowed to fetch the pinned
modules. `GOTOOLCHAIN=local` and `GOMAXPROCS=2` were used. No high-load benchmark runs.

**Interpretation:** exit zero from this Python diagnostic means both known failures
were reproduced; each Go regression is expected to exit one. It is not a passing
product acceptance suite. Missing dependencies, a different commit, changed
tracked code, or an unrelated test failure does not count as reproduction.

- Queued cancellation: a cancelled request remains behind a held writer. A later
  socket result/error varies with the write race; no universal disconnect claim
  is made. The common failure is that cancellation does not interrupt the wait.
- FIFO: four cases cover read/list against a direct pipe and an in-root symlink.
  Each blocked reader is released with a cleanup writer so the test exits cleanly.

The proposed fixes have separate repository regressions and draft PRs. The FIFO
fix is Linux-specific. Neither fix proves native Windows behavior, durable jobs,
or that cancellation during actual transmission prevents execution.
