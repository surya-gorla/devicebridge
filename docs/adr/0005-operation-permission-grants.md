# ADR-0005 — One-use, owner-signed operation grants (synthetic only)

**Status:** Implemented; follow-up ADR-0006 adds durable synthetic device state. NOT real customer pairing or production authorization.
**Date:** 2026-11-14
**Context:** DeviceBridge local MCP client → loopback broker → synthetic device.

## Decision

Use existing maintained components instead of inventing cryptographic signatures:

- Go standard library: Ed25519 asymmetric signing and verification
- golang-jwt/jwt/v5 v5.3.1: JWT encoding, validation, enforced EdDSA algorithm, signature and issuer/audience/expiry checks
- Our small domain-specific policy: bind every signed grant to exactly one tenant, owner, device, workspace, operation, file path and random one-use ID

The broker is **not** entrusted with the owner's private signing key. A real owner-approval process must authenticate the owner before issuing a grant. The device is the final enforcement point and must already have a securely enrolled, pinned owner public key.

## Restrictions tested

A grant lasts at most 60 seconds and can be used once. The verifier rejects:

- Missing or forged signatures, wrong signing algorithm, wrong token purpose/type
- Wrong tenant/owner/device/workspace, wrong resource audience or issuer
- Other tool operation or a different file path
- Expired, not-yet-valid, overlong lifetime, malformed or oversized grants
- Replay under concurrent requests, even when 64 calls race together
- Locally revoked owner authority
- Unbounded file paths and platform-specific path separators
- Full replay cache (fail closed rather than silently evicting unexpired grants)

The signed grant is **not** a replacement for local OS workspace restrictions or for OAuth between the AI client and the MCP gateway.

## High-risk gaps before any customer deployment

1. **No real owner consent, pairing UI or account login** is implemented. A signer object is a primitive, not an approval workflow.
2. **Historical gap addressed for the synthetic device:** ADR-0006 replaces the memory-only device cache with a transactional on-disk database. Production still needs trustworthy anti-rollback, immediate revocation and owner re-approval flows.
3. **No keychain/TPM credential storage**, rotation, secure enrollment, OS installer or account recovery.
4. Grant size and valid path policies are checked in the Go package, but must still be enforced on the device and at broker boundaries.
5. Real OAuth 2.1 access tokens must use a separate issuer, audience, scopes and code path from these operation grants.
6. The high-value device should not trust the broker to claim the user's consent or substitute a public key.

## References and research

- golang-jwt/jwt/v5: https://pkg.go.dev/github.com/golang-jwt/jwt/v5
- Go Ed25519: https://pkg.go.dev/crypto/ed25519
- OWASP authorization guidance (deny by default, validate every request):
  https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
- RFC 9449 replay identifiers and proof of possession:
  https://www.rfc-editor.org/rfc/rfc9449.html
- RFC 9421 message integrity, signatures and expiry:
  https://www.rfc-editor.org/rfc/rfc9421.html

**Do not claim:** RFC 9449 or RFC 9421 compliance. We are using existing JWT/Ed25519 primitives plus application-specific verification, not implementing those RFC protocols.

## Historical next step — completed locally

The initial task to integrate the signed grant in a device-enforced synthetic
demo was completed. See ADR-0006 and the updated reproducible
scripts/demo/approval-smoke.sh for restart/crash verification. This does not
constitute production pairing or authenticated customer consent.

## First integration verification

The follow-up local Go demo now passes the signed grant to a separate,
outbound-connected synthetic device and calls VerifyAndConsume **on the device
before touching files**. The owner key is created in a separate owner-demo
program; the cloud-like broker never receives it. CLI smoke and negative
tests are recorded in
benchmarks/reports/owner-grants-three-process-2026-11-14.md.

All original production blockers above still apply. A local command-line
approval is not a real verified human consent interaction.
