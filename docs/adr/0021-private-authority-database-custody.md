# ADR-0021: Private authority database custody

Date: 18 November 2026. Status: implemented for the private runtime; changed-source Windows execution remains unverified.

## Problem and evidence

The composed service's `pairing.db` and `operations.db`, and the device's `permissions.db`, are authority state. At source `d02b83f9fec7a679c45b8503ef75440aed3effe6`, their bbolt callbacks opened leaves with ordinary `os.Root.OpenFile`. Windows mode predicates accepted all Windows mode bits, while live checks covered pathname identity and size but not leaf ownership, DACL or hard-link count.

The private parent is created with an explicit protected current-user ACE that has no inheritance flags. That is insufficient to establish the child file's DACL. Microsoft's [new-object DACL algorithm](https://learn.microsoft.com/en-us/windows/win32/secauthz/dacl-for-a-new-object) uses the creator token's default DACL when neither an explicit descriptor nor inheritable ACEs are supplied. Its [file security documentation](https://learn.microsoft.com/en-us/windows/win32/fileio/file-security-and-access-rights) distinguishes a child's access checks from its parent's descriptor. Both were read on 18 November 2026. This is a guarantee gap; it does not prove that every observed token's default DACL exposes data.

The [baseline receipt](../../experiments/launch/2026-11-18/authority-storage-baseline.json) pins the source, added regression blob, command and raw output. A Linux fixture completed an approved HTTPS/MCP/WSS read after each of the three authority files gained an external hard-link alias. All three negative assertions failed. This is executed evidence of the single-link contract failure, not a native Windows DACL reproduction.

## Reuse decision

**KEEP bbolt 1.5.0**, pinned by the existing module checksum to upstream commit `e7a8b2dd498494a3766ba24dd94d3509e5588485`, under its existing MIT notice. Inspecting [`db.go`](https://github.com/etcd-io/bbolt/blob/e7a8b2dd498494a3766ba24dd94d3509e5588485/db.go), [`bolt_windows.go`](https://github.com/etcd-io/bbolt/blob/e7a8b2dd498494a3766ba24dd94d3509e5588485/bolt_windows.go) and [`tx.go`](https://github.com/etcd-io/bbolt/blob/e7a8b2dd498494a3766ba24dd94d3509e5588485/tx.go) established that `Options.OpenFile` can supply the exact read/write descriptor before locking, initialization and mapping. bbolt retains that descriptor for writes, growth, sync and close. Its copy helpers also use the callback; these stores do not expose them, and strict callbacks reject any invocation beyond the expected initial open rather than replacing custody. No dependency fork or new database implementation is needed.

**ADAPT the existing keycustody native helpers** for a read/write database descriptor. They already traverse and pin non-reparse parent components, create with an explicit owner-only protected DACL, and validate the opened object's exact owner/DACL/type/link count. Existing key reads remain read-only; the 64 KiB key-envelope and 512 KiB private marker/config limits are unchanged.

**BUILD only the small `statefile` adapter** joining these existing helpers to the three stores. On POSIX it checks effective owner, private modes, single-link regular files and retained descriptors. It supplies no alternate authorization path, schema, ACL engine, backup protocol or content cache.

**REJECT parent-only protection and post-creation permission repair.** Neither establishes protection at first creation, and silently changing an existing authority file would obscure potentially exposed replay/revocation history.

## Contract

`statefile.Options{RequirePrivateCustody: true}` is mandatory in service initialization/start and device initialization/`RunDevice`. It is hardcoded, with no configuration, environment or request opt-out. The portable runtime fixture selects it for its permission store too; bounded Linux measurements therefore include the same three store guards, while continuing to use explicitly ephemeral keys and a non-`RunDevice` control.

The optional library argument preserves older isolated lab constructors. Their default does not establish native Windows file privacy and is not the composed runtime's contract. This change does not qualify those labs for deployment.

Explicit creation uses exclusive native creation with the descriptor supplied in that call. Ordinary opens never include creation or permission repair. The Windows leaf is read/write with read sharing only: competing writes and deletion are denied, while pathname attribute checks remain possible. Parent handles stay pinned for the DB lifetime. The guard borrows bbolt's file descriptor and releases its own parents only after bbolt closes the file, including failed opens/locks/initialization. The DB-specific size policy does not borrow the much smaller key/marker cap. The journal retains its existing 16 MiB cap; pairing/replay keep their existing practical size policy rather than acquiring a newly claimed retention limit.

Each existing guarded transaction checks custody before and after the bbolt action, in addition to its original identity/size/schema checks. An observed ownership, DACL, link or identity failure becomes sticky for the live store. Restoring metadata does not resume it. A failed post-check returns failure even if bbolt committed; the caller must not infer that no effect occurred. Ordinary startup does not recreate deleted state, and initialization still refuses the existing runtime directory.

## Validation and limits

The regression follows the actual ownerclient/provider-fixture/MCP/WSS path and requires denial for each aliased authority database, continued denial after the test removes the alias, and zero consumed grants. Additional store controls cover missing-state startup, competing opens, existing aliases, broad protection without automatic repair, changed-then-restored live protection, malformed files, failure cleanup, and bbolt read/write growth beyond 512 KiB. Native variants use the existing protected directory helper and explicit ACL mutations; they are prepared and cross-compiled, not executed by this work. The native handle control also checks denial of competing writers and file/parent replacement.

Executed on Linux with Go 1.27.4, `GOTOOLCHAIN=local`, `GOMAXPROCS=2` and `GOMEMLIMIT=512MiB` for the code accompanying this ADR:

```sh
go test -race -p=2 ./internal/statefile ./internal/keycustody ./internal/pairing ./internal/opauth ./internal/operationlog ./internal/runtimehost -count=1 -timeout=90s
go vet ./internal/statefile ./internal/keycustody ./internal/pairing ./internal/opauth ./internal/operationlog ./internal/runtimehost
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go test -c -o <existing-isolated-output-directory>/ ./internal/statefile ./internal/keycustody ./internal/runtimehost
git diff --check
```

All passed. Race-test package times were 2.195, 1.101, 2.955, 1.950, 1.415 and 5.065 seconds respectively. The Windows command compiled three test binaries only. A separate source review covered creation, callback/descriptor lifetime, mandatory composition and denial tests; it did not rerun these tests or execute Windows. The initial new store fixture used an invalid journal device identifier; its failure was corrected in test data to the existing `dev_` plus 32-hex contract, without changing production validation.

Native sharing is not a universal protection against owner `WRITE_DAC`, kernel/admin interference or every privileged mutation between checks. Live exact-DACL checks are sampled transaction boundaries. A valid older backup restored after restart is not detected by this process-local custody mechanism. No rollback prevention, authenticated migration, Windows native acceptance, signed release, public service or customer-readiness claim follows from these changes. The [private-runtime validation record](../release/PRIVATE_RUNTIME_VALIDATION_2026-11-18.md) records final combined-source commands and outcomes separately.
