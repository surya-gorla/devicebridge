# Maintained OAuth provider → enrolled-device MCP experiment

This isolated experiment runs **oidc-provider 9.15.0** and **openid-client 6.9.0**, then uses the existing DeviceBridge verifier, HTTP guard, official Go MCP SDK and enrolled-device relay. It performs the authorization-code flow with S256 PKCE, explicit resource selection and a consent interaction over local HTTPS. The provider issues the tokens; the test does not hand-sign replacement JWTs or patch the provider.

**Executed result: PASS, 23 checks**, including a race-enabled Go **1.27.4** probe that exits normally with status zero. The current sanitized machine-readable evidence is [result.json](result.json), checked at **2026-11-17T21:48:22Z**. Identity and MCP traffic use loopback HTTPS, and the enrolled-device leg uses explicit loopback WSS. Both use the temporary trusted certificate with ordinary certificate and hostname verification. The earlier Go 1.25.14 result with a plaintext loopback device leg is retained as [historical evidence](result-go1.25.14-ws.json).

## The compatibility finding

The maintained provider issues RFC 9068-shaped JWT access tokens, but its `reject_structured_tokens` middleware explicitly refuses JWTs at both the introspection and revocation endpoints. This is also observed at runtime: both calls return `unsupported_token_type`. Enabling JWT **introspection responses** does not make JWT access tokens introspectable.

The existing pinned Go JWT verifier successfully verifies a provider-issued JWT's signature, issuer, audience and required claims. The live JWT mode then correctly denies it because the provider does not support the required introspection. That failure stays in the experiment as a checked compatibility result.

The supported control uses the explicitly configured `OpaqueAccessToken` mode. It authenticates introspection to the pinned provider, validates the live identity/resource/lifetime/scope profile, and reaches an enrolled disposable file fixture through the shared HTTP guard and official MCP client. The approved read consumes exactly one independent owner permission. A separately issued token for a different resource gets HTTP 401; revoking the original token at the provider also makes the next MCP read receive HTTP 401, without consuming another permission.

This establishes a concrete maintained-provider protocol path. It does not establish that any arbitrary provider's JWT and introspection formats are interchangeable.

## What was actually exercised

| Area | Observed behavior |
| --- | --- |
| Discovery and transport | Maintained client fetches the live provider metadata over verified loopback HTTPS; endpoints stay on the pinned issuer origin |
| Authorization and consent | Provider's disposable login interaction and explicit consent form precede code issuance; declining consent yields no code |
| Client request binding | Wrong state is rejected by the maintained client before a token request; wrong PKCE verifier, client, redirect URI and changed resource are rejected |
| Request restrictions | An unregistered redirect does not receive a redirect; an unconfigured resource is refused; consumed authorization code cannot be reused |
| Introspection | Configured resource-server credentials return live opaque-token metadata; an unauthorized client sees inactive; wrong credentials fail |
| Provider claim profile | Normal `extraTokenClaims` configuration supplies the fixed fixture's human/tenant assertions and `nbf`; no client-supplied tenant/account input is accepted |
| JWT compatibility | Actual provider JWT signature verifies in existing Go code; provider's JWT introspection and revocation are unsupported and remain denied |
| DeviceBridge opaque path | Live provider → existing remote verifier → shared HTTPS guard → official MCP client → verified WSS with enrolled Ed25519 proof → independently approved file read |
| Revocation and audience | Actual wrong-resource token and actual revoked token fail at the HTTP boundary before device permission consumption |
| Cleanup/race | Go probe is built with `-race`; normal zero exit and absence of a race diagnostic are checked after listeners, fixture and temporary databases close |

Actual opaque introspection fields were:

```text
active aud client_id exp iat iss nbf principal_type scope sub tenant_id token_type
```

There was **no `jti`** in the opaque response. DeviceBridge's explicit opaque mode derives its local token identifier from the opaque token rather than assuming a JWT claim exists. The response's `token_type` was `Bearer`.

The JWT header contained `alg`, `kid`, `typ`; the payload contained `aud`, `client_id`, `exp`, `iat`, `iss`, `jti`, `nbf`, `principal_type`, `scope`, `sub`, `tenant_id`. The report records field names and outcomes only, never tokens, secrets, keys, grants, account identifiers or file contents.

## Reuse and source review

| Dependency | Exact inspected implementation | Decision |
| --- | --- | --- |
| `oidc-provider@9.15.0` | `lib/actions/introspection.js`, `revocation.js`, `interaction.js`, `grants/authorization_code.js`, `shared/reject_structured_tokens.js`, `models/formats/jwt.js`, `opaque.js`, `helpers/defaults.js`, `LICENSE.md`, `THIRD-PARTY-NOTICES.md` | **KEEP as a disposable protocol provider.** Do not remove its JWT rejection or substitute a hand-written authorization server. |
| `openid-client@6.9.0` | `build/index.js` discovery, authorization-code grant/state validation, introspection/revocation; `LICENSE.md` | **KEEP as the protocol client.** State and code-exchange security checks use its maintained implementation. |
| Existing DeviceBridge components | `resourceauth`, `pairing`, `devicemcp`, `pairedlink`, `opauth`, `demodevice` | **KEEP.** The Go helper wires the existing implementation and generates only disposable fixture keys/state. It adds no product authentication path or device runner. |

Both direct Node dependencies are MIT. Their actual tarballs were checked against official registry SHA-512 integrity before source inspection and installation. The maintained provider includes its own MIT third-party notices. The fixture imports the packages without copying their implementation. `package-lock.json` pins all resolved runtime dependencies and integrity values; `node_modules` is excluded from version control.

Direct package integrity:

```text
oidc-provider@9.15.0
sha512-iK12JdGBWRNMz8pAG6r3p//bvKOEmb4OBOApSQSflfoex9ar5xjeaYn9XrJHf6EFj/+Q/O478wM6BLGd9lVu+Q==

openid-client@6.9.0
sha512-2IvamJR8PAnWHngaCsGGA8TYfcLI2egvuqa9cOQYHIISwIUhxJwwwcCnkgVX95fzZ6J0TAna0aVGUMOxnPeRqg==
```

Primary upstream references:

- https://github.com/panva/node-oidc-provider/tree/v9.15.0
- https://github.com/panva/openid-client/tree/v6.9.0
- https://oidc-provider.dev/configuration/features/resource-indicators/
- https://oidc-provider.dev/configuration/features/introspection/
- https://oidc-provider.dev/changelog/

## Reproduce

The current complete TLS run used Node **24.22.1**, npm **11.9.0**, OpenSSL **3.5.7**, Python **3.12**, and Go **1.27.4** in a Linux workspace. The initial protocol/bridge evidence used Go **1.25.14** and remains historical. Node must support `tls.setDefaultCACertificates` (Node 24.5 or later). OpenSSL generates a temporary one-day certificate with the loopback IP SAN; the test process trusts only that certificate without disabling verification or changing the machine's trust store. The WSS client receives that root explicitly through `pairedlink.TLSClientConfig` and accepts only the fixed literal-loopback endpoint.

Install locked dependencies once:

```sh
cd experiments/identity/oidc-provider
npm ci --ignore-scripts --no-audit --no-fund
```

Run the complete probe from that directory with the intended Go executable on PATH, or set `GO` to its absolute path:

```sh
GOTOOLCHAIN=local GOMAXPROCS=2 GOMEMLIMIT=512MiB npm test
```

The executed workspace used the dedicated shared `GOMODCACHE` and `GOCACHE`. `run.py` builds a transient race-enabled Go binary outside the repository, runs the fixture, then removes the binary. The transient binary uses `-buildvcs=false`: the first build failed obtaining VCS status in the subprocess environment, while direct git commands worked. This is test build metadata, not a signed/release build or a disabled authorization gate.

To exercise only maintained-provider protocol controls without compiling the DeviceBridge bridge:

```sh
npm run protocol
```

That mode explicitly reports the bridge as **not run**. A protocol-only pass must not be represented as the complete integration pass.

Additional verification:

```sh
go vet ./experiments/identity/oidc-provider/bridgeprobe
git diff --check
```

Both passed. The complete probe was rerun after adding clean child-exit/race detection, and again with the explicit WSS device path on Go 1.27.4; the latest run is saved to `result.json`. During development, an initial control token became inactive because testing a consumed-code replay invalidated that authorization grant; the replay test now uses a separate disposable grant so it cannot invalidate the later positive control.

## Limits that remain

The built-in development login accepts the disposable fixture identity; it is **not proof of real credential authentication, MFA, human identity assurance, tenant onboarding or production IdP policy**. The provider's in-memory development adapter is deliberately temporary and prints its normal warnings. Its production adapter, interactions and policy are not being deployed here.

The maintained OAuth client obtains the token, then the Go probe passes that token to the MCP client's bearer transport. Automatic account linking in a real ChatGPT/Claude client, CIMD/DCR, live user consent UX and platform interoperability are still separate tests. The fixture's programmatic device approval is not a real user's Windows enrollment experience.

No personal device, customer data, real account, payment, external provider deployment or public endpoint is used. The device remains the existing marked disposable fixture. The WSS result proves certificate-verified loopback device transport; it does not establish public endpoint operation, certificate renewal/distribution, real reverse-proxy or reconnect behavior, or OS-protected owner-key custody. No native Windows execution, installer signing/update/rollback, crash durability of the IdP, remote-account revocation during an already in-flight device operation, real traffic cost or commercial demand is established by these results. [ADR-0019](../../../docs/adr/0019-loopback-enrolled-device-tls.md) records the TLS component's separate negative tests and Windows compile-only boundary.
