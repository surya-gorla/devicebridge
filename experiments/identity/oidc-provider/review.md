# Independent authentication and candidate review evidence

Reviewed in the isolated Linux workspace on **2026-11-17 UTC**. These are
independent automated engineering reviews and executed regressions, not human
security certification or production acceptance. No external identity account,
personal device, customer data, real certificate or public deployment was used.

## Source and proof status

| Subject | Source / correction | Evidence |
| --- | --- | --- |
| Authenticated enrolled-device MCP | `32fc77de3f7cb69f4c14874185e91356caf4d5e9` | Real signed identity and enrolled-fixture integration; independent one-use operation permissions remain required |
| Remote JWT/opaque verification and JWK profile correction | `1dd2480b2627d4e45472413204fb45b9364ba0a8` | Independent ten-case negative probe failed before correction and passed against this commit |
| Signed account expiry behind a real relay writer | `09b5613ebcaa01da731914456e6ffcc2c625b8c7` | Reviewed regression checks both denial and absence of a device frame; connection failure cannot count as successful no-dispatch evidence |
| Opaque principal lower lifetime bound | `1dc9d8cc2940851c79483d54c643acd1dadee4ab` | Independent unchanged regression failed before correction and passed afterward |
| Initial maintained authorization server through enrolled MCP | `ebc674204088c3efe7b990bde219315c6f152990` | [Historical Go 1.25.14 / plaintext-device result](result-go1.25.14-ws.json): 23 executed checks at `2026-11-17T21:33:05Z`, race-enabled Go helper exits normally with zero status |
| Private Windows candidate verification | Release worktree files during review, not a committed or native-tested release | A material mutable-file signature race was identified by source review; native custody correction and native acceptance are separate gates |

The initial JWK and release findings concerned pre-commit working source. They
must not be described as findings against an independently pinned vulnerable
release. Corrected authentication source is pinned above.

## 1. JWK case-folding crossed the intended input profile

The initial `providerKeys` implementation rejected forbidden JWK members using
exact lowercase map lookups. Go's JSON struct decoding, including the inspected
`jwkset` parser, accepts case-insensitive matches. Adding each of `D`, `P`, `Q`,
`DP`, `DQ`, `QI`, `OTH`, `K`, `X5U` and `JKU` to an otherwise valid public RSA JWK
therefore passed the original profile check. An independent test-only Go overlay
failed all ten cases before the fix (**0.076s** package result).

The correction permits only exact public JWK member names before library
decoding, and requires canonical lowercase mandatory introspection fields. The
same ten-case overlay passed against `1dd2480` (**1.185s**, `go test -race`). The
committed `TestProviderKeyParsingRejectsAmbiguousAndUnsafeSets` also covers
representative mixed-case/private/URL members and other unsafe key sets.

This was an **input-profile bypass**, not a demonstrated authentication bypass
or SSRF. The reviewed call uses `Private:false`, so private attributes are not
used, and `GetX5U` is nil, so the raw-JSON validator does not fetch that URL. The
document also comes from an operator-pinned HTTPS endpoint. The correction
removes ambiguity without inventing a stronger exploit claim.

## 2. Opaque principals lost a supplied lower lifetime bound

Opaque verification checked a supplied `nbf`, then returned
`AccessClaims.NotBefore = iat`. A currently valid token with `iat = now−60s` and
`nbf = now−5s` consequently produced a principal whose `HasScope` also succeeded
at `now−10s`. This differs from the JWT path's preservation of the token's lower
bound.

The independent `TestFalsifierOpaquePrincipalPreservesNotBefore` overlay failed
before the fix (**0.194s**) and passed unchanged after `1dc9d8c` (**1.146s**), both
under `go test -race`. The implementation now preserves `max(iat, nbf)`.
`TestOpaquePrincipalPreservesTheLaterIssueAndNotBeforeBound` is the committed
regression and checks both orderings of the two timestamps.

This issue required an earlier downstream clock sample or clock rollback. It
was **not** an ordinary forward-time authentication bypass: the existing
verification-time rejection of future `nbf` worked. The correction preserves the
full lifetime contract in the principal used by subsequent operations.

The independent overlay commands used `go test -race -p=2 -count=1 -timeout=20s`
for `./internal/resourceauth`, with the named test supplied through Go's test-only
overlay mechanism. They did not edit the implementation under review. Durable
regressions can be rerun from the integrated source with:

```sh
go test -race -p=2 ./internal/resourceauth \
  -run 'TestProviderKeyParsingRejectsAmbiguousAndUnsafeSets|TestOpaquePrincipalPreservesTheLaterIssueAndNotBeforeBound' \
  -count=1 -timeout=30s
```

## 3. Maintained-provider compatibility was tested, not assumed

The exact inspected `oidc-provider@9.15.0` and `openid-client@6.9.0` packages
performed discovery, authorization code, S256 PKCE, resource selection and
consent interactions. Tokens were issued by the provider. DeviceBridge's
existing JWT verifier accepted the actual JWT signature/profile, but that
provider explicitly rejects JWT access tokens at its introspection and
revocation endpoints with `unsupported_token_type`. The live JWT adapter
correctly denied this unsupported combination.

The explicit opaque mode completed live authenticated introspection → shared
HTTP guard → official Go MCP client → enrolled disposable fixture read. One
independent owner permission was consumed. Actual wrong-resource and revoked
provider tokens each received HTTP 401 without consuming another permission.
The final evidence is valid JSON; static provider notices and development
warnings remain visible on stderr. `go vet` for the bridge helper and the
repository whitespace check passed. [README.md](README.md) records exact
dependencies, commands, source/license inspection and all protocol limits.

The development login selects a disposable identity and the provider uses its
temporary in-memory adapter. This is not real credential authentication, MFA or
production identity policy. The maintained OAuth client obtains the token and
the fixture passes it to the MCP bearer transport; automatic account linking in
ChatGPT/Claude is not established. The device leg is the existing loopback
fixture, not a native Windows installation or OS-protected owner-key proof.

Online introspection is per incoming request. It does not continuously cancel
an already queued/executing operation if the provider later revokes that token.
Original expiry and device revocation still have their separate checks. A
provider's definition of `active`, its human/tenant assertion policy and key
rollover remain operator integration responsibilities.

## 4. Native signature evidence needs custody of the verified files

The first `Verify-WindowsCandidate.ps1` implementation verified hashes in a
Python process, reopened the manifest, separately opened binaries through
`Get-AuthenticodeSignature`, and finally checked hashes again. A mutable bundle
could show pinned bytes to both hash checks but temporarily present a different
validly signed file during signature inspection. An intervening manifest change
could similarly substitute the binary path list. Restoring original bytes
before the last check defeats a before/after-only defense.

This is a **source-level ABA race finding**, not a native exploit reproduction.
The release owner accepted it and began adding native Windows handles that keep
artifact writes/deletion and ancestor-directory replacement unavailable during
verification. Source inspection of a correction is not proof of Windows
sharing, reparse-point, Authenticode or timestamp behavior. Native replacement
tests and real signed-candidate verification remain required. PowerShell was
unavailable in the Linux workspace, and no Windows security restriction was
bypassed.

No second material issue was established in the portable temporary staging
scope after reviewing canonical Windows paths, link/reparse/hard-link denial,
externally trusted manifest hashes, bounded exact inventory, explicit current
revision and known rollback target, preserved high-water marks and fail-closed
missing/locked state. This remains private artifact preparation, not an
installer, customer release authorization or production updater.

## Later complete TLS fixture run

The explicit loopback WSS implementation subsequently received independent
source review with no material objection. The updated maintained-provider
experiment ran on Go **1.27.4** at **2026-11-17T21:48:22Z** and passed all 23
checks, now covering verified TLS on both MCP and enrolled-device legs. The
current [result.json](result.json) records its Go version and WSS transport;
the earlier result remains separately preserved above. [ADR-0019](../../../docs/adr/0019-loopback-enrolled-device-tls.md)
records source reuse, transport policy, negative tests and the new Windows-only
protected-handle integration test's compile-only status. Neither this rerun nor
cross-compilation establishes native Windows or public service acceptance.
