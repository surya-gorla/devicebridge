# Private candidate reproducibility: host defaults

**Decision:** retain the existing Git/Go/Python packager and correct its inherited
line endings and native path comparisons. The revised packager passes the
reproduced negative controls and produces identical complete ZIP bytes with the
real pinned compiler under both local host-profile controls. Native Windows
execution of this revised packager is a separate acceptance step. Customer
release authorization remains `false`.

This is Priority B evidence for the execution amendment. It does not replace
the canonical work queue or relabel earlier native, licensing, signing or
runtime observations. [Compact execution record](reproducibility-2026-11-18.json).

## Observed defect and narrow correction

The [earlier native report](https://github.com/surya-gorla/devicebridge/issues/62#issuecomment-6963304234)
built source `cfe257da471136b29a2dce10ee5d05f5d79b4f3c` twice on Windows.
Its two native bundles matched each other; their executable hashes matched
Linux, while the manifest and ZIP differed. That report belongs to its original
source and packager. It is not a native pass for this correction.

The two causes were reproduced locally before the change:

| Control | Before correction |
| --- | --- |
| Real `git -c core.autocrlf=true archive` at the pinned source | `go.mod` became 620 bytes with 22 CRLFs; `go.sum` became 3,241 bytes with 38 CRLFs. Neither matched its committed LF blob. |
| The same archive with `core.autocrlf=false` | `go.mod` was 598 bytes; `go.sum` was 3,203 bytes. Both matched their committed blobs. |
| Real fixture Git with `* text=auto`, `core.autocrlf=false`, `core.eol=crlf` | Archive text also acquired CRLF, showing why `core.eol` must be pinned too. |
| Explicit POSIX versus Windows `Path` comparison on the same local files | Dependency-notice inventory, manifest, checksum index and ZIP digests differed. Windows comparison folds case. |

The production delta pins `core.autocrlf=false` and `core.eol=lf` on the archive
command and sorts manifest/ZIP entries by relative POSIX strings and notices by
filename strings. ZIP timestamps, origin platform, file modes and compression
were already fixed. No dependency, copied upstream implementation or packaging
framework is added; existing notices and validation remain in use.

Explicit Git archive attributes still apply. Committed attributes and local
`info/attributes` can deliberately transform or omit bytes. The fix establishes
independence from these two host checkout defaults and from path comparison,
under the same reviewed source/attribute policy. It does not promise universal
raw-blob extraction or protection from arbitrary Git configuration changes.

## Executed regression evidence

Baseline packager: `5900acd4a014f2f2899f4bb96d8d30a4af28d290`.
Tools: Python 3.12.14 and Git 2.52.0 on Linux.

```sh
python3 -W error::ResourceWarning -m unittest discover \
  -s scripts/release -p test_candidate.py -v
```

The two new test methods use isolated real Git repositories and local file I/O.
Their compiler seam returns explicitly synthetic PE and module fixtures; no
upstream executable or dependency is fetched or run. Explicit POSIX and Windows
comparison wrappers keep the test meaningful on either host OS.

With the original packager, the new tests failed in six subcases: two line-ending
profiles and four artifact comparisons. All ten existing safety tests passed.
After the correction, **12 tests passed in 0.391 seconds**, with resource warnings
treated as errors. The existing tamper, untrusted-manifest, unsigned/unknown-signer
policy, path/link, missing-history, downgrade and unauthorized-rollback negatives
remain passing. These policy fixtures do not fabricate native Authenticode proof.

## Actual two-binary build comparison

Both builds executed the real verified **Go 1.27.4** compiler, offline, for
Windows/amd64 with CGO disabled. Source remained
`cfe257da471136b29a2dce10ee5d05f5d79b4f3c`, tree
`3d38d319d0409c668a6ff8fae5e56e7d5ec663bd`. The corrected packager's SHA-256 was
`2ca5282077f91e2feda98bf7a5d9e9c06f2b63581609ee1fd992d919a699381e`.

One build inherited LF/POSIX defaults; the other inherited CRLF defaults and
used `PureWindowsPath` comparison wrappers around enumerated local paths.
Git commands, Go commands, file contents, verifiers and digests were real in
both runs. **Both ran on Linux**; the second profile is a controlled reproduction
of the observed Windows ordering/defaults, not a Windows test.

| Observation | Both builds |
| --- | --- |
| Complete ZIP bytes | 16,699,135; byte-for-byte equal |
| ZIP SHA-256 | `3d00cf6e7fee0c1693e9ca45709dc492ca45e56520411c4af9d699527dd89e24` |
| Manifest SHA-256 | `4ca79d1cd1f02b301bce3bad7464d747aa295a0b3f8781738898159f4b3268cb` |
| Verified file rows / linked external modules / notice files | 23 / 12 / 16 |
| Build wall times | 3.882 seconds / 2.272 seconds; local cache state, not a performance claim |
| `device-agent.exe` | 4,264,960 bytes; SHA-256 `0cf3b4b9f17d3f09260665067b17f41434efbba7b4b6d361b20501bcd4ce6932` |
| `devicectl.exe` | 12,387,328 bytes; SHA-256 `7abdbb1e17d988c8aa4991229961fec1713b989a96a4912f3811243ab48acd5b` |

These hashes also match the earlier canonical Linux artifact recorded in
[the historical validation](VALIDATION_2026-11-18.md#exact-private-artifact).
This confirms that the correction preserves that artifact for that source and
toolchain; a later source or signing change needs a new record.

To reproduce a normal build with this packager and a reviewed source pin:

```sh
python3 scripts/release/candidate.py build --repo . \
  --revision cfe257da471136b29a2dce10ee5d05f5d79b4f3c \
  --config scripts/release/candidate.json \
  --output <NEW_PRIVATE_OUTPUT_DIRECTORY> --go <VERIFIED_GO_1_27_4>
```

The machine-readable record gives the actual direct `candidate.build` entrypoint,
host controls, source/tool hashes, observations and limits. A separate agent
review found no material objection within this scope and independently confirmed
the explicit-attribute limitation. It did not execute native Windows tests.

The next acceptance step is to run the corrected packager natively and compare
complete artifacts against Linux at exactly the same reviewed source and
packaging inputs. This work does not establish publisher identity, distribution
rights, signed installation/update/rollback, a supported remote runtime or
customer-release authorization.
