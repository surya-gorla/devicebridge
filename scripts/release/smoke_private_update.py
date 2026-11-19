#!/usr/bin/env python3
"""Exercise private file staging/recovery in a newly created OS-temp app only.

Candidate executables never run. Synthetic sentinels are not protected keys or
authorization databases. No public installation or signing bypass is provided.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

import candidate as c

# Fixed combined verified-file budget for two private three-binary candidates.
# This test-only bound does not change the candidate verifier's file limits.
MAX_INPUT_BYTES = 96 << 20
CRASH_EXIT = 73
SENTINELS = {
    "persistent-fixture/config.json": b'{"profile":"read-only","fixture":true}\n',
    "persistent-fixture/consumed.bin": b"synthetic consumed permission; never a real grant\n",
    "persistent-fixture/revoked.bin": b"synthetic revoked device; never an enrolled identity\n",
    "persistent-fixture/outcomes.bin": b"synthetic unknown outcome; never a real operation\n",
    "persistent-fixture/key-marker.bin": b"synthetic marker; no private key or DPAPI data\n",
}

# This fixed child executes only the already-trusted local staging module. The
# fault seams terminate the actual process without finally/atexit cleanup.
CRASH_CODE = r'''
import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import candidate as c
mode, bundle, pin, app, current = sys.argv[2:]
if mode == "during-copy":
    original_put = c.put
    def interrupted_put(root, name, body):
        original_put(root, name, body)
        if Path(root) == Path(app) / "versions" / pin:
            os._exit(73)
    c.put = interrupted_put
else:
    original_replace = c.os.replace
    def interrupted_replace(source, destination):
        if Path(destination) == Path(app) / "state.json":
            if mode == "before-pointer": os._exit(73)
            original_replace(source, destination)
            if mode == "after-pointer": os._exit(73)
        else:
            original_replace(source, destination)
    c.os.replace = interrupted_replace
c.stage(bundle, pin, app, current)
sys.exit(74)
'''


def require_denied(action, exception=c.CandidateError, reason=None):
    try:
        action()
    except exception as exc:
        c.require(reason is None or reason in str(exc), "denial occurred at an unexpected boundary")
        return
    raise c.CandidateError("a required negative case was accepted")


def persistent_unchanged(app):
    c.require(all(c.read_file(app, name, 1024) == body for name, body in SENTINELS.items()),
              "synthetic persistent state changed")


def new_app(root, owner):
    c.initialize_app(root)
    c.put(root, "SMOKE-OWNER.json", c.canonical({"schema": 1, "owner": owner}))
    for name, body in SENTINELS.items():
        c.put(root, name, body)


def assert_active(app, pin, sequence, version):
    state = c.decode(c.read_file(app, "state.json", 16384))
    c.require(state["active"] == pin and state["max_sequence"] == sequence and
              state["max_version"] == version, "unexpected private active state or high-water")
    c.verify(app / "versions" / pin, pin)
    persistent_unchanged(app)
    return state


def recover_owned_child(app, work, owner, child, before, after, target):
    """Supervised test recovery, never a general stale-lock recovery command.

    Only this process's fresh app and confirmed terminated child are eligible.
    Preserve the authoritative state bytes and every recorded version. Retain
    pending metadata; quarantine an unrecorded copy instead of trusting it.
    """
    c.require(child.returncode == CRASH_EXIT, "owned fault child did not reach its checkpoint")
    app = c.private_app(app)
    c.require(app.parent == work and c.decode(c.read_file(app, "SMOKE-OWNER.json", 1024)) ==
              {"schema": 1, "owner": owner}, "recovery is restricted to this smoke's fresh app")
    raw = c.read_file(app, "state.json", 16384)
    c.require(raw in (before, after), "recovery refuses an unexpected authoritative state")
    state = c.decode(raw)
    for pin in state["known"]:
        c.verify(app / "versions" / pin, pin)
    persistent_unchanged(app)
    lock = c.ordinary(app / ".candidate-lock")
    c.require(lock.st_size == 0 and lock.st_nlink == 1, "unexpected interrupted-operation lock")
    orphan = app / "versions" / target
    if target not in state["known"] and orphan.exists():
        c.ordinary(orphan, directory=True)
        orphan.rename(app / ("quarantined-" + uuid.uuid4().hex))
    # The child has exited; this test owns the app. Never clear an unrelated or
    # possibly live lock. No history, sentinel, or existing version is restored.
    (app / ".candidate-lock").unlink()
    c.require(c.read_file(app, "state.json", 16384) == raw, "recovery rewrote authoritative state")
    return state["active"]


def native_signature_denial(bundle, pin):
    c.require(sys.platform == "win32", "native signature denial requires Windows")
    powershell = shutil.which("powershell.exe") or shutil.which("pwsh.exe")
    c.require(powershell is not None, "an already-approved PowerShell installation is required")
    # An unapproved digest is a negative policy input, not an invented signing
    # certificate. No certificate is created, imported, trusted, or signed with.
    result = subprocess.run([powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-File",
        str(Path(__file__).with_name("Verify-WindowsCandidate.ps1")), "-Bundle", str(bundle),
        "-ManifestSHA256", pin, "-AllowedSignerSHA256", "0" * 64],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)
    output = " ".join((result.stdout + result.stderr).decode(errors="replace").split())
    reached_gate = any(message in output for message in (
        "Candidate signature is unsigned, invalid or untrusted.",
        "Candidate signer is not on the explicit approved certificate list."))
    c.require(result.returncode != 0 and reached_gate,
              "native verifier did not demonstrate the required signature denial")


def run(initial, initial_pin, update, update_pin, *, allow_unsigned_private_test=False,
        require_native_windows=False, check_native_signature_denial=False):
    c.require(allow_unsigned_private_test is True, "explicit unsigned private-test acknowledgement required")
    c.require(not require_native_windows or sys.platform == "win32", "this acceptance mode requires native Windows")
    c.require(not check_native_signature_denial or sys.platform == "win32", "native signature denial requires Windows")
    first = c.verify(initial, initial_pin)
    second = c.verify(update, update_pin)
    c.require(first["target"]["arch"] == second["target"]["arch"], "smoke inputs must have the same target architecture")
    c.require(second["sequence"] > first["sequence"] and c.version(second["version"]) > c.version(first["version"]),
              "smoke requires an explicitly pinned newer private candidate")
    c.require(sum(item["bytes"] for manifest in (first, second) for item in manifest["files"]) <= MAX_INPUT_BYTES,
              "smoke input byte budget exceeded")
    initial = c.safe_root(initial); update = c.safe_root(update)
    started = time.monotonic()
    checks = []
    owner = uuid.uuid4().hex
    with tempfile.TemporaryDirectory(prefix="devicebridge-private-update-smoke-") as temporary:
        work = c.private_app(temporary)
        app = work / "application"; app.mkdir()
        new_app(app, owner)
        c.stage(initial, initial_pin, app)
        assert_active(app, initial_pin, first["sequence"], first["version"])
        checks.append("initial-file-stage")
        before = c.read_file(app, "state.json", 16384)
        c.require(c.stage(initial, initial_pin, app, initial_pin)["duplicate"] is True, "duplicate stage changed behavior")
        c.require(c.read_file(app, "state.json", 16384) == before, "duplicate stage changed state")
        checks.append("duplicate-stage-preserves-state")
        require_denied(lambda: c.stage(update, update_pin, app, "f" * 64), reason="expectation")
        c.require(c.read_file(app, "state.json", 16384) == before, "rejected expectation changed state")
        checks.append("wrong-current-denied")
        tampered = work / "tampered"
        c.copy_verified_bundle(update, tampered, second)
        executable = tampered / second["binaries"][0]
        body = bytearray(executable.read_bytes()); body[-1] ^= 1; executable.write_bytes(body)
        require_denied(lambda: c.stage(tampered, update_pin, app, initial_pin), reason="digest or size")
        c.require(c.read_file(app, "state.json", 16384) == before, "tampered input changed state")
        checks.append("tampered-update-denied")
        require_denied(lambda: c.verify(initial, initial_pin, customer_release=True), reason="customer release")
        checks.append("customer-release-remains-denied")
        c.stage(update, update_pin, app, initial_pin)
        assert_active(app, update_pin, second["sequence"], second["version"])
        checks.append("upgrade-preserves-synthetic-state")
        before = c.read_file(app, "state.json", 16384)
        require_denied(lambda: c.stage(initial, initial_pin, app, update_pin), reason="downgrade")
        c.require(c.read_file(app, "state.json", 16384) == before, "unauthorized rollback changed state")
        checks.append("unauthorized-rollback-denied")
        c.stage(initial, initial_pin, app, update_pin, initial_pin)
        assert_active(app, initial_pin, second["sequence"], second["version"])
        checks.append("exact-rollback-retains-high-water-and-synthetic-state")

        for fault in ("unknown-rollback", "missing-state", "corrupt-state"):
            with tempfile.TemporaryDirectory(prefix="negative-", dir=work) as nested:
                isolated = Path(nested); new_app(isolated, owner)
                c.stage(update, update_pin, isolated)
                before = c.read_file(isolated, "state.json", 16384)
                if fault == "unknown-rollback":
                    require_denied(lambda: c.stage(initial, initial_pin, isolated, update_pin, initial_pin), reason="previously staged")
                    c.require(c.read_file(isolated, "state.json", 16384) == before, "unknown rollback changed state")
                else:
                    state_path = isolated / "state.json"
                    if fault == "missing-state": state_path.unlink()
                    else: state_path.write_bytes(b'{"schema":1}\n')
                    exception = FileNotFoundError if fault == "missing-state" else c.CandidateError
                    require_denied(lambda: c.stage(initial, initial_pin, isolated, update_pin, initial_pin), exception)
                    c.require(not state_path.exists() if fault == "missing-state" else
                              state_path.read_bytes() == b'{"schema":1}\n', "invalid state was silently replaced")
                    require_denied(lambda: c.initialize_app(isolated), reason="empty")
                persistent_unchanged(isolated)
                checks.append(fault + "-denied")

        for mode in ("during-copy", "before-pointer", "after-pointer"):
            with tempfile.TemporaryDirectory(prefix="interrupted-", dir=work) as nested:
                isolated = Path(nested); new_app(isolated, owner)
                c.stage(initial, initial_pin, isolated)
                before = c.read_file(isolated, "state.json", 16384)
                state = c.decode(before)
                state.update({"active": update_pin, "max_sequence": second["sequence"], "max_version": second["version"],
                              "known": [initial_pin, update_pin]})
                after = c.canonical(state)
                child = subprocess.run([sys.executable, "-I", "-c", CRASH_CODE, str(Path(c.__file__).parent),
                    mode, str(update), update_pin, str(isolated), initial_pin],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=False)
                c.require(child.returncode == CRASH_EXIT and not child.stdout and not child.stderr,
                          "fault child failed before its intended interruption")
                expected_state = after if mode == "after-pointer" else before
                c.require(c.read_file(isolated, "state.json", 16384) == expected_state,
                          "interruption exposed an unexpected active state")
                current = update_pin if mode == "after-pointer" else initial_pin
                require_denied(lambda: c.stage(update, update_pin, isolated, current), FileExistsError)
                persistent_unchanged(isolated)
                current = recover_owned_child(isolated, work, owner, child, before, after, update_pin)
                c.stage(update, update_pin, isolated, current)
                assert_active(isolated, update_pin, second["sequence"], second["version"])
                checks.append("owned-child-recovery-" + mode)
        if check_native_signature_denial:
            native_signature_denial(initial, initial_pin)
            checks.append("native-unapproved-signature-denied")
        persistent_unchanged(app)
    return {"schema": 1, "kind": "private-file-stage-recovery-smoke", "passed": True,
        "checks": checks, "check_count": len(checks), "seconds": round(time.monotonic() - started, 3),
        "native_windows": sys.platform == "win32", "host_os": platform.system(),
        "python_version": platform.python_version(), "target_arch": first["target"]["arch"],
        "initial_manifest_sha256": initial_pin, "update_manifest_sha256": update_pin,
        "initial_source_commit": first["source_commit"], "update_source_commit": second["source_commit"],
        "initial_version": first["version"], "update_version": second["version"],
        "packager_sha256": hashlib.sha256(Path(c.__file__).read_bytes()).hexdigest(),
        "smoke_script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "candidate_executables_run": False, "synthetic_state_only": True,
        "native_signature_denial_checked": check_native_signature_denial,
        "signed_installation_accepted": False, "customer_release_authorized": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("initial-bundle", "initial-manifest-sha256", "update-bundle", "update-manifest-sha256"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--allow-unsigned-private-test", action="store_true")
    parser.add_argument("--require-native-windows", action="store_true")
    parser.add_argument("--check-native-signature-denial", action="store_true")
    args = parser.parse_args()
    try:
        result = run(args.initial_bundle, args.initial_manifest_sha256, args.update_bundle, args.update_manifest_sha256,
            allow_unsigned_private_test=args.allow_unsigned_private_test, require_native_windows=args.require_native_windows,
            check_native_signature_denial=args.check_native_signature_denial)
        print(json.dumps(result, sort_keys=True)); return 0
    except (c.CandidateError, OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
        # Deliberately omit exceptions, paths, child output and fixture contents.
        print(json.dumps({"kind": "private-file-stage-recovery-smoke", "passed": False,
            "error": "private_smoke_failed_or_blocked", "customer_release_authorized": False}, sort_keys=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
