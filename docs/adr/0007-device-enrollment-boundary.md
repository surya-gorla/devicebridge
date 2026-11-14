# ADR-0007 - Device enrollment and owner authorization (synthetic Go core)

**Date:** 2026-11-14
**Status:** Local-only implementation. Public customer access is BLOCKED.

## Independent trust boundaries

DeviceBridge has three independently verified parties: (1) the AI client via
OAuth to the MCP resource server, (2) the human owner authenticated by an
external identity provider, and (3) the specific computer proving possession
of its own Ed25519 private key. An AI-client login never automatically
authorizes access to every file on a user's computer.

## Reuse-before-build decisions

- Go standard library Ed25519, crypto/rand and SHA-256 for public-key proof.
- Existing pinned go.etcd.io/bbolt for durable enrollment and revocation.
- TokenVerifier adapter for a standards-compliant external identity provider.
  DeviceBridge deliberately does not implement a homegrown OAuth server.
- For desktop installation, prefer standard browser Authorization Code + PKCE.
  A user-code pairing pattern is tested locally but is NOT claimed to fully
  implement RFC 8628. RFC 10027 warns about phishing in cross-device flows
  and recommends avoiding them for same-device scenarios.

References:
- https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization
- https://www.rfc-editor.org/rfc/rfc8628
- https://www.rfc-editor.org/rfc/rfc10027.html
- https://pkg.go.dev/go.etcd.io/bbolt

## Local state-machine design

```text
Unenrolled device generates an Ed25519 keypair (private key NEVER sent)
        |
        v
Coordinator receives public key + sanitized display name
        |
        +-- issues a 256-bit device secret + 60-bit display code
        +-- issues a 256-bit random challenge + five-minute expiry
        |
        v
Authenticated HUMAN owner: verify issuer, audience, expiry, scope
        |
        +-- inspect matching device name and 64-bit public-key fingerprint
        +-- explicitly approve using devices:manage scope
        |
        v
Device signs its device secret + server challenge using Ed25519
        |
        v
Coordinator verifies signature, owner approval, expiry, unique public key
        |
        +-- commit device ID, exact owner/tenant and key in bbolt
        +-- remove pending device-secret/code hashes atomically
        |
        v
Later connection: server one-use challenge -> device-signed proof
        |
        +-- verify public key and nonrevocation -> device identity
```

Device secrets and pairing display codes are only stored as SHA-256 hashes.
An issued code alone is never enough to complete registration. The broker
never receives the device private key. The VerifiedOwner type has private
fields and is constructed only after the caller supplies a valid
TokenVerifier; externally passed Owner{Tenant,User} cannot directly approve
or revoke devices.

## Verified limits and negative tests

- Pairing sessions expire in five minutes, max 128 pending per coordinator.
- Display code has 60 bits of randomness; individual authenticated owners
  are limited to 10 code attempts per five-minute window.
- Max 32 active devices per owner; unique keys cannot re-enroll.
- Separate devices:manage and devices:list authorization scopes.
- Strict token issuer/audience, expiry and not-before checks at adapter seam.
- Revocation and enrolled-device identities persist across process restart.
- Wrong device key, wrong fingerprint, wrong owner, expired/guessed code,
  replayed enrollment or connection signature, database corruption rejected.
- 1,000 cross-account/tenant access-denial tests and 64 competing enrollment
  completion attempts passed Go race tests.
- Reproducible no-network synthetic demo: go run ./cmd/pairing-lab.

## Explicit production blockers

1. An actual IdP has not been selected, configured or validated. The sample
   lab has only a FAKE owner verifier and cannot authenticate customers.
2. No true browser consent screen; phishing is still possible, especially
   for out-of-band code transfers. RFC 10027 mitigations require a new review.
3. Device private keys are ephemeral in the test. Actual installers need OS
   secure storage, recovery and key rotation.
4. The returned device identity is not yet bound to an authenticated
   WebSocket. The broker must reject all legacy/shared-token-only access
   and close live sessions when a device is revoked.
5. Device-challenge issuance must not be public without rate limiting:
   repeatedly replacing the challenge could cause denial of service.
6. Local bbolt is not a multi-instance account database. Rollback of an
   older valid snapshot remains an unresolved privileged-access threat.
7. No new file access is authorized by enrollment: each physical device must
   still independently enforce a separately scoped operation grant.
8. No real Windows runtime, shared-host stress or paid cloud tests occurred.

**Next:** Attach cryptographic device identity to the local synthetic
WebSocket handshake on the SAME connection; test a revoked live session,
other-tenant access and reconnect with no fallback to shared tokens.
## Local transport follow-up

ADR-0008 now tests the enrolled device's Ed25519 proof **on the same
loopback WebSocket** and revocation-triggered disconnection. No real
OAuth, OS credential store, file operations or public deployment were
enabled by this follow-up.
