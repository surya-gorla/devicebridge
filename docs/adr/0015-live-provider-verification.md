# ADR 0015: pinned provider verification and live token status

Date: 18 November 2026 (Asia/Kolkata)

Status: implemented private integration component; not production acceptance.

## Decision

Adapt the existing `resourceauth.Verifier` and `HTTPGuard`, retaining one account-authority path. `RemoteVerifier` accepts an operator-selected token profile and pinned HTTPS issuer, resource audience and introspection endpoint. JWT mode additionally pins a JWKS endpoint. Token data can never select an endpoint, client credential, profile or alternate verifier.

The `jwt` profile verifies the existing RS256 `at+jwt` contract first, then performs authenticated RFC 7662 introspection on every request. Its response must exactly agree with the signed issuer, human subject, single resource audience, client ID, token ID, expiry and scope set. The existing signed `tenant_id` and `principal_type=user` policy remains required.

The explicit `opaque` profile uses authenticated HTTPS introspection as its authority, as permitted by RFC 7662. It requires `active`, `iss`, `sub`, `aud`, `exp`, `iat`, `client_id`, `scope`, `token_type=Bearer`, `tenant_id` and `principal_type=user`. The last two are trusted-provider policy extensions, not standardized claims. Expiry must follow issuance and be no more than one hour later; future issuance/not-before and expired tokens fail. An opaque token need not expose a JWT ID: a SHA-256 digest supplies an internal stable token identifier. The account identifier is derived from the pinned issuer and validated subject. There is no automatic fallback between token profiles.

Opaque mode was added after inspecting the maintained `oidc-provider` implementation: its structured-token middleware rejects JWT access tokens at introspection and revocation endpoints. Requiring both JWT signatures and live introspection from that provider would create a non-working integration. The provider's normal opaque-token response and configured extra claims support the explicit introspection profile. Executed maintained-provider interoperability is recorded separately in its fixture evidence; unit fixtures alone do not establish that claim.

An independent lifetime review reproduced loss of a supplied `nbf` lower bound when the principal retained only `iat`. This did not permit a future token during ordinary forward-clock verification, but an earlier downstream clock sample could then precede the original `nbf`. The final principal preserves `max(iat, nbf)`; its regression checks both orderings and denies scope before that bound.

## Bounds and failure behavior

Provider HTTP uses a cloned TLS transport, certificate validation, at least TLS 1.2, a three-second total deadline, no proxy, redirects, cookies or compression, a 16 KiB response-header ceiling and a 64 KiB body ceiling. An operator may supply a transport with a trusted local test CA, but not disable TLS verification. Only configured HTTPS endpoints on the pinned issuer authority are accepted.

Sixteen verification requests may be in flight. Excess requests fail closed rather than queueing without bound. Introspection success is not cached. Provider errors, malformed or ambiguous JSON, inactive status, cancellation and shutdown return denial without returning raw provider bodies, tokens or credentials. Parsing rejects duplicate JSON names case-insensitively and requires exact lowercase security claim names.

JWT keys have a configurable one-second to five-minute lifetime, default one minute. Refresh is serialized. Expired keys are discarded when refresh fails; there is no stale-key fallback. A one-second retry backoff limits failed refreshes. Unknown key IDs do not force network refresh, so operators must publish rotation overlap for at least the configured cache period. Key documents contain at most 32 keys. Accepted signing keys are public RS256/RSA keys with `use=sig`, an optional `verify` operation and the existing modulus/exponent constraints. Private, URL-bearing, case-alias and unrecognized JWK members are refused before maintained-library parsing.

Remote account status is checked when an HTTP request is authenticated. This does not claim that every in-flight operation can be recalled instantly after account revocation. The relay independently rechecks the original principal's expiry and current device enrollment/revocation before dispatch and before returning a result. A separate one-use owner permission remains enforced on the device. The HTTP guard narrows effective authority to its configured advertised scopes.

## Reuse review

The existing broker, official MCP Go SDK integration, `golang-jwt/jwt/v5` access-token verifier and enrollment coordinator are kept. No authorization server or second JWT verifier is introduced.

The actual downloaded source, license and relevant parser tests were inspected for:

| Component | Pin | Decision |
| --- | --- | --- |
| `github.com/MicahParks/jwkset` | v0.11.4; upstream commit `949178fb84d8f27166a84f4b4df5b7705bdcf4bd` | **ADAPT** public JWK parsing; Apache-2.0. Wrap with the stricter DeviceBridge document/member policy. |
| `github.com/MicahParks/keyfunc/v3` | v3.9.2; upstream commit `23955c1115302a3dac32814c0611f6ac13ac63d2` | **REJECT unchanged** default network/cache lifecycle for this contract; not added as a dependency. |

`jwkset` module checksum: `h1:sm6pqlEpa1YDu82Hoxho/O+Y291lPcksNImVIsV74gg=`. Go-module checksum: `h1:U2oRhRaLgDCLjtpGL2GseNKGmZtLs/3O7p+OZaL5vo0=`. `Private=false` in that library alone is insufficient to reject private input members; our wrapper rejects them explicitly. The review found case-folded member variants that the original wrapper missed; the final allowlist rejects them, with regressions.

Sources: [jwkset](https://github.com/MicahParks/jwkset), [keyfunc](https://github.com/MicahParks/keyfunc), [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662), [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068), [oidc-provider structured-token middleware](https://github.com/panva/node-oidc-provider/blob/v9.15.0/lib/shared/reject_structured_tokens.js).

## Executed verification

Toolchain: checksum-verified Go 1.25.14, Linux amd64, `GOTOOLCHAIN=local`, `GOMAXPROCS=2`, `GOMEMLIMIT=512MiB`. The memory value is a runtime soft limit, not a capacity result.

```sh
go test -race -count=1 -timeout=90s ./internal/resourceauth
go test -race -count=1 -timeout=60s github.com/MicahParks/jwkset -run 'Test(UnmarshalRSA|MarshalRSA|NewJWKFromRawJSON|JWK_Validate_Padding)'
```

Results: resourceauth **PASS**, 3.899 seconds after adding explicit opaque mode and concurrency tests; selected upstream parser tests **PASS**, 1.032 seconds. Tests exercise real RSA signatures and TLS, rotation, stale-key denial, provider outage/redirect/oversize/duplicate JSON, live revocation, profile/identity/audience/scope/time mismatch, cancellation and a full 16-request concurrency bound. Combined final-source suite results are recorded in the launch validation record.

No public deployment, real owner production account login, production client registration, customer data access or customer demand is established by these tests. Choosing a production provider, configuring human-account/tenant claims, consent and redirect policy, protecting its resource-server credential and proving the complete supported client flow remain release gates.
