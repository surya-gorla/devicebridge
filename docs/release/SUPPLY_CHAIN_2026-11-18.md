# Supported toolchain and offline vulnerability check

**Recorded:** 18 November 2026, Asia/Kolkata. **Code:** `18bc2496abea46788e606806ad3f343ecbf216e8`. **Scope:** private candidate preparation. **Customer release authorized:** `false`.

The bounded offline scan completed with **no module, package or symbol findings** for the Windows/amd64, CGO-disabled source profile under Go 1.27.4. This conclusion comes from parsing the complete JSON stream and converting the same stream with the official tool. JSON exit zero alone is not a clean-result test. No Windows program or native test executed during this analysis. See the [interpreted result](../../experiments/launch/2026-11-18/supply-chain/scan-result.json) and [converted output](../../experiments/launch/2026-11-18/supply-chain/scan-output.txt).

## Supported toolchain decision

The live [official download feed](https://go.dev/dl/?mode=json) was checked on 17 November at approximately 21:45 UTC, already 18 November in Asia/Kolkata. It listed Go **1.27.4** and **1.26.11** as stable releases. The [official release policy/history](https://go.dev/doc/devel/release) supports each major until two newer majors exist: Go 1.27.0 was released on 19 August 2026, so Go 1.25 is outside that window. Go 1.27.4 was released on 10 November 2026.

The final candidate build and verification use Go **1.27.4**. The module's `go 1.25.0` language minimum is separate from its build-toolchain pin. Earlier Go 1.25.14 tests and unsigned artifact hashes remain historical evidence for their original source/toolchain. Changing compiler versions requires fresh artifact hashes and reproducibility measurements; it does not satisfy signing or native acceptance.

| Official Linux toolchain observation | Value |
| --- | --- |
| Archive | `go1.27.4.linux-amd64.tar.gz` |
| Requested official URL | `https://go.dev/dl/go1.27.4.linux-amd64.tar.gz` |
| Observed download destination | `https://dl.google.com/go/go1.27.4.linux-amd64.tar.gz` |
| Official and measured bytes | 70,680,823 |
| Official and measured SHA-256 | `7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840` |
| Executed version | `go version go1.27.4 linux/amd64` |

The archive's size and SHA-256 matched the official feed before extraction into a separate directory. The previous toolchain was retained. [Sanitized provenance](../../experiments/launch/2026-11-18/supply-chain/go-toolchain.json) records the retrieval and verification times. No applicable-CVE count is inferred from release notes.

## Official scanner and complete local database

The [Go security documentation](https://go.dev/doc/security/vuln/) recommends `golang.org/x/vuln/cmd/govulncheck`. The live official module proxy reported **v1.10.0**, tagged `2026-11-17T20:25:28Z`, at source commit **`ef4cb2f7cae47fe3e21fc596455f694951867b29`** in [the Go project's vulnerability-tool repository](https://go.googlesource.com/vuln/+/ef4cb2f7cae47fe3e21fc596455f694951867b29). Search-indexed package documentation was older; it was not used to select the version.

The official module and its dependencies were downloaded through `proxy.golang.org` with `GOSUMDB=sum.golang.org`, then the pinned tool was built using verified Go 1.27.4. The downloaded `go.mod` requires Go 1.26.0 or newer. Its source/license, source-scan configuration, JSON finding protocol and local database client were inspected. The tool's dependencies were kept separate from DeviceBridge's module graph.

| Scanner observation | Value |
| --- | --- |
| Module checksum | `h1:W/Im35AGknunDiqBysVe9VoMfaeTJE7lptrD+1s//aE=` |
| `go.mod` checksum | `h1:kNpckBWtSQiR+USd0ZgdhJCCWf/ZXOl1+n3Wybcj8eE=` |
| Measured Linux scanner binary SHA-256 | `18828af7bb0ca2534bd88184d16c998df0981f0e3942483b6394169ee47d4068` |
| License | BSD-3-Clause; [exact notice](../../experiments/launch/2026-11-18/supply-chain/govulncheck-LICENSE.txt) |
| Provenance | [govulncheck-tool.json](../../experiments/launch/2026-11-18/supply-chain/govulncheck-tool.json) |

The scanner is an analysis tool and is not included in the private Windows bundle.

The [official database API documentation](https://go.dev/doc/security/vuln/database) provides `https://vuln.go.dev/vulndb.zip` as a bulk download for offline use. That **complete generic public ZIP** was obtained independently of repository contents. The request did not select modules or reports based on private source. All extracted report IDs were checked against both public indexes before use.

| Database observation | Value |
| --- | --- |
| Retrieved | `2026-11-17T21:55:31.132676+00:00` |
| ZIP bytes / entries | 3,599,175 / 4,804 |
| Measured ZIP SHA-256 | `56f8295678af6a16ca6ed2ab675efe05613555e16f413407abd0fd19611f9cb1` |
| Database-reported modification | `2026-11-11T02:51:11Z` |
| OSV reports / indexed modules | 4,801 / 1,457 |
| Completeness | All indexed vulnerability IDs and module references have a report |
| Attribution/license | Go Vulnerability Database, curated by the Go Security Team; database entries are CC-BY-4.0 |

The database ZIP hash is a **measured retrieval digest**, not a separately published upstream checksum. It identifies the exact HTTPS-obtained snapshot used. The HTTP file modification time and the database's own modification time have different meanings; neither is silently substituted for the other. [Database provenance](../../experiments/launch/2026-11-18/supply-chain/offline-database.json) retains both.

## Exact source, execution and interpretation

The analysis used an extracted `git archive` of the exact commit; it did not read a moving working tree. The [final validation record](VALIDATION_2026-11-18.md) maps that frozen local code to reachable published source `cfe257da471136b29a2dce10ee5d05f5d79b4f3c` with identical analyzed code/dependency inputs. Later documentation changes mean a complete archive of the published commit has a different tar digest; the recorded tar digest identifies the original extraction, not that later archive. Cached Go module contents passed `go mod verify`. The source archive and the complete local database were checked before and after analysis and remained unchanged.

| Execution boundary | Recorded value |
| --- | --- |
| Code commit | `18bc2496abea46788e606806ad3f343ecbf216e8` |
| Git tree | `2355459244ccbb7edf6f769c42dd8b54b5b37dbd` |
| Source tar SHA-256 | `32b9b6ed0a870b52271991c24c0a54cdb92a575613f76c56be98224a0cc4a944` |
| Tool host / source build profile | Linux/amd64 / Windows/amd64, `GOAMD64=v1`, `CGO_ENABLED=0` |
| Mode | Source, symbol level, `./...`, tests excluded |
| Scope loaded | 32 root packages; project + 13 external modules + Go 1.27.4 standard library |
| Start / finish UTC | `2026-11-17T21:57:39.421658+00:00` / `2026-11-17T21:57:43.469336+00:00` |
| Recorded elapsed / cap | 4.158 seconds / 240 seconds |
| Resource settings | `GOMAXPROCS=2`, `GOMEMLIMIT=512MiB` |
| Exit / stderr | 0 / empty |
| Module / package / symbol findings | **0 / 0 / 0** |

The JSON stream contained 198 OSV metadata records representing 191 distinct report IDs, plus configuration, SBOM and progress records. These are database reports returned during analysis; **they are not applicable findings**. The stream contained no `finding` records. The official tool's text conversion of that same complete stream also reported no vulnerabilities. Conversion did not repeat source analysis. The [compact observation](../../experiments/launch/2026-11-18/supply-chain/scan-observation.json) retains metadata counts and an ordered-ID digest, all findings (none), configuration, roots and modules. Detailed public OSV bodies are omitted; the original complete stream's digest is retained.

Symbol findings would represent **static call-graph candidates**, not observed runtime execution. No runtime reachability result was measured. This check cannot prove absence of vulnerabilities: it is limited to known public reports, the pinned database, selected Go/build profile and the analyzer's model. Reflection and `unsafe` can hide calls; interface/function-pointer analysis can over-report. Other platforms, CGO/build-tag configurations, test code and binary-mode analysis were not scanned. The result does not validate custom authorization logic, unpublished defects or native Windows behavior.

## Network boundary and earlier approval rejection

An earlier online scan attempt returned a running session. Automatic approval review then rejected polling it because service requests could disclose repository-derived module metadata without explicit end-user authorization. No usable scan result was available: the observed output files were empty, and local management checks found no matching scanner or output-file holder to stop. **It was not established whether a network request occurred before rejection.** No further online source scan or repository-derived request was retried. [The sanitized observation](../../experiments/launch/2026-11-18/supply-chain/online-attempt.json) preserves that distinction.

The completed scan used the materially safer local database route. In the reviewed scanner, a `file://` database selects `os.DirFS`/`fs.ReadFile`, with no HTTP fallback. `GOPROXY=off`, `GOSUMDB=off`, `GOVCS=*:off`, `GOTOOLCHAIN=local`, readonly modules and a separately isolated telemetry-off configuration prevented configured dependency downloads or telemetry uploads during the scan. This statement describes the inspected/configured data path; no packet-capture claim is made. No global user setting or OS security control changed.

## Recorded command and reproduction boundary

Use the exact source commit, verified Go/scanner versions and the complete local database snapshot identified above. Put the verified Go executable first on PATH, use an isolated tool configuration with telemetry off, and run from the extracted source directory. The placeholder below deliberately replaces the private temporary database pathname:

```sh
env GOTOOLCHAIN=local GOENV=off GOWORK=off GOFLAGS=-mod=readonly \
  GOPROXY=off GOSUMDB=off GOVCS='*:off' \
  GOOS=windows GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=0 \
  GOMAXPROCS=2 GOMEMLIMIT=512MiB \
  govulncheck '-db=file:///<OFFLINE_PUBLIC_DATABASE>' \
  -format=json -mode=source -scan=symbol ./... > scan.raw.json
```

The executed conversion used `govulncheck -db=file:///<OFFLINE_PUBLIC_DATABASE> -mode=convert -show=verbose` with the complete JSON stream on standard input. [Execution](../../experiments/launch/2026-11-18/supply-chain/scan-execution.json) and [conversion](../../experiments/launch/2026-11-18/supply-chain/scan-conversion.json) retain normalized command arguments. No absolute personal/scratch paths or raw system telemetry are committed.

The bulk endpoint is mutable. A later download with another digest is a new database observation and must receive its own result; it cannot recreate this exact evidence merely by reusing the date label. Source, compiler, dependency or build-profile changes likewise need an appropriately scoped new check.

The private candidate's release gate remains **false**. Native Windows custody/ACL/reparse/sharing execution, actual publisher signatures, supported installation/update/rollback, real client linking and an authorized customer workflow remain governed by [launch acceptance](../commercial/LAUNCH_ACCEPTANCE_2026-11-18.md) and [AGENTS.md](../../AGENTS.md).
