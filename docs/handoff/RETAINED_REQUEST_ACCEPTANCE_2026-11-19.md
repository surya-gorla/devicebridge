# Native and intended-client acceptance contract — 19 November 2026

This packet prepares host-specific verification of the retained-request workflow.
It delegates no ordinary feature development. The [scope decision](../product/FIRST_RELEASE_DECISION_V1_2026-11-19.md)
and [runtime guide](../runtime/RETAINED_REQUEST_WORKFLOW.md) define the intended behavior.
Issue [#62](https://github.com/surya-gorla/devicebridge/issues/62) remains the queue.

**Current state: BLOCKED for native execution and real-client acceptance.** The
prior automatic approval review rejected source transfer to the Windows device
because trusted destination-specific authorization was absent. This run did not
retry that transfer, use an alternate route, access the Mac, change security
policy or execute a Windows binary. This document grants no missing authority.

## Source and prerequisites

Use the exact source revision and artifact hashes in the accompanying dated
validation receipt. Do not substitute an older passing source or the branch's
latest head. The packet identifies the three-binary **0.0.4 / sequence 4** private
Windows amd64 candidate; it is unsigned and not a customer release.

Native checks require an authorized Windows x64 host, ordinary user rights,
already approved Python 3.12+, Git, Go **1.27.4**, and the exact module cache.
The source checkout and its destination must already be explicitly authorized
and present. A private disposable OS-temporary output directory must not exist
yet. No administrator rights, security exclusions, script-policy changes,
compiler allow-list changes, paid service or installer is required by this test.
Missing tooling or an execution denial is **BLOCKED**, not permission to bypass.

## Bounded native command

The existing source-bound runner performs offline checks with a 600-second total
bound, per-command timeouts, clean verified Git-blob snapshots, module validation,
the entire native Go suite, vet, release tests and two reproducible builds:

```powershell
python -I scripts/release/check_private_release.py --repo $DbApprovedCheckout --revision $DbExactSourceRevision --output $DbNewTempOutput --go $DbApprovedGoExecutable
```

Inputs are operator-selected existing absolute tool/source paths and the exact
40-character revision from the validation receipt. The output is a new directory
under the OS temporary directory, outside the source. The runner performs no
fetch, tool installation, public publication, signing or candidate-program
launch. It writes `CHECK-RESULT.json`; never upload raw tool output containing
credentials, private file contents or personal paths.

The native Go suite must include and pass the new
`TestWindowsRetainedRequestApprovalAndFileProtection`, the two
`TestRetainedRequest...` integration cases, and
`TestPrivateRuntimeTunnelResourceContract`, alongside the existing Windows
key, file, path, state and runtime suites. A cross-compiled test executable or
"no tests to run" does not satisfy these requirements.

The runner now parses the actual `go test -json` stream and retains bounded
package/top-level-test names and action counts. It requires an executed PASS for
each of those four named tests and their packages. A missing, skipped or failed
required test, malformed/incomplete stream or nonzero command fails the gate.
Raw test output, artifact paths, attribute values and dynamic subtest labels are
discarded. The receipt itself therefore supplies checkable native test identities
without forwarding potentially private diagnostic output. Portable parser tests
are preparation evidence only; they do not manufacture a native PASS.

| Test ID | Required positive result | Required negative result | Consequence of failure |
| --- | --- | --- | --- |
| native-request-custody | Protected request round trip and actual owner-purpose signing succeed | Existing file, wrong key/purpose/root and hard-link request cannot produce approval | Block native request acceptance; fix portable/native implementation in the principal stream |
| native-prepared-handoff | Retained request precedes approval; the actual native runtime returns only the chosen synthetic diagnostic | No grant, wrong scope/account, duplicate content replay and revoked device denied | Block the first workflow |
| native-unknown-recovery | Retained ID returns `unknown` after dispatched disconnect | Recovery/duplicate/status cannot dispatch another operation or relabel success | Block release; preserve state and original evidence |
| native-existing-boundaries | Current DPAPI/ACL/reparse/path/state and one-use suites pass | Missing/replaced/corrupt/locked authority fails closed | Block release; no weakening or reinitialization |
| native-reproducibility | Two native ZIPs match each other and the exact Linux-built candidate | Modified source/artifact or different toolchain cannot be reported equivalent | Classify normalization/toolchain/source mismatch before changing code |
| native-signed-lifecycle | Later, an authorized publisher-signed artifact passes installation/update/rollback | Unsigned/tampered/wrong-publisher artifact denied | Remains BLOCKED until actual signing authority and signed artifacts exist |

The existing `scripts/release/smoke_private_update.py` can test the old and new
verified private candidate directories in a fresh temporary application. Use the
exact version 0.0.3 and 0.0.4 manifest pins in the validation receipt, the explicit
`--allow-unsigned-private-test` acknowledgement, `--require-native-windows` and
`--check-native-signature-denial`. This test stages files and synthetic state
sentinels; it does not launch the candidate or prove real protected-store
migration. Successful private staging is not signed installation acceptance.

## Machine-readable receipt

Return one redacted record per gate with this shape. Actual observations replace
the placeholders; never prefill PASS:

```json
{
  "source_revision": "EXACT_40_HEX_FROM_VALIDATION",
  "artifact_hash": "EXACT_64_HEX_FROM_VALIDATION",
  "environment": {"os": "windows", "arch": "amd64", "go": "go1.27.4"},
  "test_id": "native-request-custody",
  "command": "check_private_release.py with the recorded exact inputs",
  "result": "PASS|FAIL|BLOCKED",
  "observed_at": "ACTUAL_ISO8601_TIMESTAMP",
  "evidence_path": "relative/path/to/redacted-receipt.json",
  "blocker": null
}
```

Also retain candidate manifest/ZIP/PE hashes, clean source tree, tool versions,
executed test names, exits and skip counts. The source-bound runner's underlying
receipt uses `source_commit`; map that exact value to `source_revision`. Record
the precise denied phase for BLOCKED. FAIL means the permitted check executed
and contradicted acceptance. Do not replace a failed result with a compile pass.

## Recovery and rollback

These tests create new disposable fixtures and outputs. They must not touch a
real installation, credentials, personal workspace or production authority DB.
Keep a failed run's redacted receipt and hashes; do not automatically delete or
overwrite unexpected partial output, keys, permission history or journal state.
Stop the bounded child if necessary through the test runner's timeout. Cleanup
is limited to this run's confirmed disposable resources after evidence is kept.
Use the private staging tool's explicitly pinned rollback flow for its own fresh
test app. It does not authorize restoring an old live security database.

## Intended ChatGPT/provider acceptance: separate gate

The private profile is **not a remote tunnel integration**. The synthetic
compatibility experiment proves that changed audience/Host/Origin cannot be
accepted as a shortcut. Before any live-client run, an explicitly reviewed
transport/resource profile, approved provider issuance/account policy, usable
separate owner-grant delivery, target ChatGPT custom-MCP access and the necessary
Platform tunnel permissions must exist. A runtime API credential or tunnel
account is not available merely because documentation describes it.

Once that integration is legitimately implemented and authorized, the human or
authorized local verifier must prove: the real client discovers tools; its actual
login maps to the expected account; one explicit request is owner-approved; only
the enrolled Windows executor returns the chosen exported evidence; interruption
uses the same recovery identity; wrong identity/scope/expired grant/replay and
revocation are denied. Capture redacted client/tool outcome receipts, source and
artifact pins, not login tokens, grant strings or file contents.

That gate currently includes **unimplemented remote-profile/client delivery**, not
unfinished local-agent feature work. The principal engineering stream must
resolve it after the decisive account/provider/client evidence is available.
Native verification alone cannot turn this candidate into a commercially
launchable product or establish willingness to pay.
