# ADR-0012 — Canonical fingerprint for durable operations

**Status:** draft, independently tested standard-library reference; not wired to MCP, device execution, jobs, or the ledger. **Not production authorization.**
**Date:** 2026-11-16. Related: ADR-0003, ADR-0005, ADR-0009, ADR-0011, and issues #3 and #5.

## Problem

A remote MCP client, server, or broker can retry a request after a disconnect. A
persistent job record and a credit reservation need to distinguish (A) an
identical retransmission of the *same* operation from (B) a different request
reusing the same operation ID. Without a stable canonical definition, different
languages may hash different interpretations of the same request or a malicious
request may exploit ambiguous field boundaries.

The current synthetic Go broker uses random request IDs and signed owner grants;
the Python reference ledger already rejects an existing operation ID with a
different SHA-256 fingerprint but intentionally does **not** build that
fingerprint from untrusted MCP JSON. This ADR fills only the canonicalization
and test-data gap. It does not authorize any new operation.

## Reuse-first decision

Use Go and Python **standard libraries**, not custom cryptography, to define a
versioned SHA-256 envelope fingerprint. The independent Go and Python tests
consume identical JSON vectors to prevent accidental cross-language drift.
Existing owner/device enrollment, JWT authorization, durable bbolt replay
checking, and workspace boundaries remain the authoritative security layers.
No new dependency or hosted component is introduced.

## V1 encoding

A request has bounded tenant, owner, device, workspace, operation, workspace-
relative path and a raw owner-signed one-use operation JWT. Only `read` and
`list` are allowed, mirroring `opauth` and `demorpc`. The exact valid IDs
and path constraints match the current enrolled-device scheme. A real trusted
call site must derive identity from verified account and enrollment state,
**never** from the client's arbitrary JSON.

A valid approval must be a bounded three-segment base64url JWT representation.
**Structural validation does not verify its signature** or human consent.
Use the actual owner's separately verified one-use approval grant; retain
and retry the original grant for the same job, not a newly minted substitute.

The deterministic fingerprint is SHA-256 over these eight UTF-8 fields, each
preceded by a four-byte unsigned big-endian byte length, in this order:

1. `devicebridge:operation-fingerprint:v1` (version/domain)
2. tenant ID
3. owner ID
4. physical enrolled device ID
5. approved workspace ID
6. operation (`read` or `list`)
7. canonical relative file path (`.` permitted only for `list`)
8. lowercase hex SHA-256 of the exact owner grant JWT bytes

Return the final digest as 64 lowercase hexadecimal characters. The raw signed
JWT never appears in the digest encoding itself or stored ledger fingerprint.
There are no timestamps, transport message IDs, retry counters, or payment
state in the digest; those belong to durable state keyed separately by a
random, globally unique **operation ID**.

The domain separator prevents accidental reuse with other JWT, device proof,
or billing hashes. Length-prefix framing eliminates concatenation ambiguity.
This is **not** a MAC, signature, or substitute for owner-signed grants.

## Safety and validation boundaries

- `internal/opcontract/fingerprint.go` is **not** connected to a public HTTP or
  MCP route. It cannot grant device access or charge a credit.
- The one-use signed grant is validated independently **on the device before
  file access**, not by this package. Its hash only binds the idempotency
  operation to the exact original grant.
- The ledger must atomically reserve and settle by trusted owner identity,
  operation ID and fingerprint. Identical retries must never dispatch an
  already dispatched/unknown operation, and must never charge again.
- Unknown results require authenticated device reconciliation. A new approval
  with a different signature must not silently overwrite an older reservation.
- Normalized or ambiguous paths, traversal, Windows separators, control
  characters, **invalid UTF-8 bytes**, unrecognized operations, missing/wrong physical
  device IDs, and malformed JWT representations are denied before fingerprinting.
  Invalid UTF-8 must be rejected in Go rather than silently converted through JSON
  replacement characters into a different Python/JSON fingerprint; valid distinct
  Unicode byte sequences deliberately remain distinct filesystem paths.
- No user PII, tokens, personal paths, or customer files are in fixtures.

## Tested evidence and gates

Isolated Linux amd64 with Go 1.23.2: `GOTOOLCHAIN=local go test -race -count=3 ./...`,
`GOTOOLCHAIN=local go vet ./...`, and `go test -cover ./...` pass for the
independent standard-library-only package (historical 96.6% statement coverage).
The updated exact GitHub Go source files were independently copied into the isolated
Go 1.23.2 test module and verified by matching their Git blob SHA-1 identifiers;
`go test -race -count=3 ./opcontract ./oauthmeta` (all tests, including the 23 shared
synthetic Go/Python fingerprint vectors, after transferring and Git-blob-verifying
the exact fixture JSON) and `go vet ./opcontract ./oauthmeta` **passed**. Isolated
coverage is 96.6% for `opcontract` and 93.0% for `oauthmeta`. This isolated result
**does not** validate the Go 1.25+ whole repository or a production approval workflow.
`finance/test_operation_fingerprint.py` cross-checks shared approved vectors
using an independent Python SHA-256 framing implementation; negative cases
are exercised in Go.

### Full repository validation on approved Windows-hosted Linux (2026-11-17)

Using an official Go **1.25.14 Linux/amd64 Docker image** on the owner's
approved Windows computer, with no container internet access, read-only source,
limited CPU/memory and unmodified Windows security settings:

- `go test -race -count=1 ./...`: **PASS** on clean `development` and on
  a disposable worktree combining the exact five draft branches (#33, #35,
  this #38, #41 and #45).
- `go vet ./...`: **PASS** on clean `development` and on the same combined
  draft worktree.
- `go test -race -count=10 ./internal/pairedlink ./internal/pairing ./internal/opauth ./internal/resourceauth ./internal/oauthmeta ./internal/opcontract`:
  **PASS** on the combined worktree, including the full opcontract golden and
  negative vector tests. A formatting-only refinement to #33/#41 was later
  matched byte-for-byte against the Linux gofmt output; no opcontract source
  changed.
- Go format check: no opcontract formatting violations.
- The independent Python test suite on the combined tree, including shared
  fingerprint cross-language vectors, previously passed **28/28** tests.

The Go 1.25+/race/vet and isolated code-review entry gates for this reference
package are therefore satisfied. This evidence **does not** exercise a
production IdP, remote file operation, job ledger integration, third-party
MCP client, signed-grant issuer, or payment processing.

**Not yet demonstrated:** the integrated MCP/ledger state machine, real
IdP/client interoperability, cross-device recovery, production billing and
persistent operation reconciliation. This package remains a helper only:
**do not expose, execute or bill customer data** based on its fingerprint alone.
