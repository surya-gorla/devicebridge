# Pinned runtime dependency and notice audit — 2026-11-19

**Result: PASS for the exact dependency inventory and notice coverage below.**
No dependency version, release generator, or runtime code change was needed.
This audit does not authorize customer distribution or assert native acceptance.

## Source and artifact boundary

- Inspected repository head: `f7c9495230093cbb305abc5ad3917ff16331ccef`.
- Recorded runtime build source: `617fb7590860be58b5379ae099a33609830655b0`.
- Compared against `candidate_builds.manifest` in
  [`private-runtime-verification.json`](../../experiments/launch/2026-11-18/private-runtime-verification.json).
- Target closure: Windows amd64, `CGO_ENABLED=0`, packages
  `./cmd/device-agent`, `./cmd/devicectl`, and `./cmd/devicebridge`.
- Toolchain: `go1.27.4`. Module source came from the downloaded Go module cache,
  verified against the repository's `go.sum`; the audit required no downloads.
- The restored `go.mod` and `go.sum` hashes match the recorded build manifest.

The previous ZIP was not available in this restored workspace. The comparison
therefore verifies current module bytes, generator selection, and the committed
manifest's hashes, not a newly read copy of that ZIP. Each newly generated
candidate must still pass the existing manifest/ZIP verification before use.

## Exact linked modules

There are **13 linked external modules**: seven direct and six indirect. The
license descriptions below classify the inspected pinned files; the original
license text remains authoritative. No newer branch license was substituted.

| Module | Exact version | Relationship | Inspected license | Bundled notice prefix |
|---|---|---|---|---|
| `github.com/MicahParks/jwkset` | `v0.11.4` | Direct | Apache-2.0 | `78d9647579131052` |
| `github.com/coder/websocket` | `v1.8.15` | Direct | ISC | `49574bc43675bc27` |
| `github.com/golang-jwt/jwt/v5` | `v5.3.1` | Direct | MIT | `a56f495673886990` |
| `github.com/modelcontextprotocol/go-sdk` | `v1.8.0` | Direct | Apache-2.0/MIT transition; documentation terms also retained | `cab43a47320b1dd9` |
| `go.etcd.io/bbolt` | `v1.5.0` | Direct | MIT | `d6e6975006a7582b` |
| `golang.org/x/sync` | `v0.20.0` | Direct | BSD-3-Clause plus `PATENTS` | `2e02e44b066e55e6` |
| `golang.org/x/sys` | `v0.45.0` | Direct | BSD-3-Clause plus `PATENTS` | `7c2aacf5b87cfab9` |
| `github.com/google/jsonschema-go` | `v0.4.3` | Indirect | MIT | `8fd6c021619e70d9` |
| `github.com/segmentio/asm` | `v1.1.3` | Indirect | MIT | `b477ab01a906328e` |
| `github.com/segmentio/encoding` | `v0.5.4` | Indirect | MIT for linked packages | `d6f7d28ef6a8851b` |
| `github.com/yosida95/uritemplate/v3` | `v3.0.2` | Indirect | BSD-3-Clause | `21341595d074f008` |
| `golang.org/x/oauth2` | `v0.35.0` | Indirect | BSD-3-Clause | `109339290ce3d234` |
| `golang.org/x/time` | `v0.15.0` | Indirect | BSD-3-Clause plus `PATENTS` | `45c2972ee85c68bd` |

`candidate.py` derives this set from the binaries' actual `go list -deps` closure,
requires exact module/version/checksum records, refuses replacements, and copies
all module-root files beginning with `LICENSE`, `NOTICE`, `COPYING`, or `PATENTS`.
It also copies the pinned Go toolchain's `LICENSE`. The result here is **16
module-root notices plus `Go-LICENSE`**. All 17 sizes/hashes match the recorded
runtime manifest.

The reconstructed canonical `metadata/dependencies.json` hash is
`bae1fa6f1dec510e53e96a27df08269bcd59b040782c501c303a34c47bb7cad9`, identical to
the recorded manifest. That comparison covers the module checksums, exact
versions, and selected notice filenames, not only license names.

## SDK transition: exact pinned text is already preserved

The actual [`go-sdk v1.8.0 LICENSE`](https://github.com/modelcontextprotocol/go-sdk/blob/v1.8.0/LICENSE)
states that new code/specification contributions use Apache-2.0, contributions
without relicensing consent remain MIT, and nonspecification documentation uses
CC-BY-4.0. The bundle preserves that entire file, including both code-license
texts and the documentation notice. It must not be described as a single MIT
license or silently replaced with a newer repository's license.

| Evidence | Exact value |
|---|---|
| Module integrity | `h1:KIvahhYqwtbeniWVPs3TcXEA7b8jEtwfBpOTAI+Urx4=` |
| `go.mod` integrity | `h1:dL7u98E/zjJTGzEq+j30jQ8K2k1mb6LeAH4inEcSGts=` |
| Copied file | `notices/cab43a47320b1dd9-LICENSE` |
| Bytes | `12223` |
| SHA-256 | `af679003d933f045393a6a029f43da113f9ae364eac651d9ae268392985580f5` |
| Recorded manifest match | `true` |

The direct `jwkset v0.11.4` Apache license is likewise present, as
`notices/78d9647579131052-LICENSE`, 11,341 bytes, SHA-256
`d29a612e558e5dfe5cc4f526db47e34333fd964670d71d165381667ac3237683`.

## Nested notice check

A recursive scan of all 13 module directories found one additional nested
notice: `github.com/segmentio/encoding@v0.5.4/json/fuzz/LICENSE` (Apache-2.0,
SHA-256 `b40930bbcf80744c86c46a12bc9da056641d722716c378f5659b9e555ef833e1`).
The exact Windows dependency closure does **not** include
`github.com/segmentio/encoding/json/fuzz`. Its separate fuzz harness is not
distributed in this binary candidate. Omitting that notice is therefore not a
missing notice for the inspected runtime. Adding that package, redistributing
module source, or changing the binary package set requires a fresh scope check.

No nested `NOTICE`, `COPYING`, `PATENTS`, or additional license applicable to
the inspected linked module packages was found. This is a result for these
pins and this binary closure, not a generic guarantee for future dependencies.

## Executed checks and reproducible commands

The audit used the restored toolchain at
`/workspace/scratch/89f109d9b55d/work-v2/toolchain/go/bin/go`. From the repository
root, the essential commands are:

```bash
GO_AUDIT=/workspace/scratch/89f109d9b55d/work-v2/toolchain/go/bin/go
export GOTOOLCHAIN=local GOENV=off GOWORK=off GOPROXY=off GOSUMDB=off
export GOOS=windows GOARCH=amd64 CGO_ENABLED=0
"$GO_AUDIT" env GOVERSION
"$GO_AUDIT" mod verify
"$GO_AUDIT" list -mod=readonly -deps -f '{{if .Module}}{{.Module.Path}}{{end}}' ./cmd/device-agent ./cmd/devicectl ./cmd/devicebridge
"$GO_AUDIT" list -mod=readonly -deps ./cmd/device-agent ./cmd/devicectl ./cmd/devicebridge
"$GO_AUDIT" list -mod=readonly -m -json all
```

| Check actually executed | Result |
|---|---|
| `go env GOVERSION` | `go1.27.4` |
| Offline `go mod verify` | `all modules verified` |
| Exact Windows binary dependency closure | 13 external modules |
| Recursive notice scan | 16 root notices; one unlinked fuzz notice |
| Generator-selected notice bytes against recorded manifest | 17/17 matched, including Go |
| Reconstructed canonical dependency metadata against manifest | Hash matched |
| Restored `go.mod` / `go.sum` against manifest | Both matched |
| `segmentio/encoding/json/fuzz` in linked closure | `false` |

For the hash comparison, the audit imported the existing `candidate.py` helpers,
used `go list -m -json` for the sorted linked module set, reconstructed its
`module`, `version`, `sum`, `go_mod_sum`, and `notices` records, and compared
`digest(canonical(records))` with the committed manifest. Each selected notice
was separately compared by SHA-256 and byte length. No file was normalized,
rewritten, or replaced before comparison.

## Remaining gates

- **No dependency-notice blocker was found for this exact runtime.** Preserve
  the full pinned notices in every rebuilt candidate.
- A new artifact must still pass existing integrity verification; this audit
  does not substitute for reading that artifact or for release signing.
- DeviceBridge's own distribution terms, publisher identity, native acceptance,
  authorized deployment, and commercial decisions remain separate gates in the
  authoritative release/commercial records.
