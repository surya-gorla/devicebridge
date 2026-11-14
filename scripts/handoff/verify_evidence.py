#!/usr/bin/env python3
"""Check the Mac->Windows evidence handoff without trusting the manifest paths.

Uses only Python standard library. No device connections or network access.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BUNDLE = ROOT / "benchmarks" / "evidence" / "mac-2026-11-14"


class EvidenceError(Exception):
    pass


def verify(bundle: Path) -> dict:
    bundle = bundle.resolve()
    manifest_path = bundle / "manifest.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise EvidenceError("manifest missing or is a symlink")
    try:
        payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise EvidenceError("manifest unreadable or invalid JSON") from exc
    if payload.get("schema") != 1:
        raise EvidenceError("unsupported manifest schema")
    records = payload.get("artifacts")
    if not isinstance(records, list) or len(records) != payload.get("record_count"):
        raise EvidenceError("record count mismatch")
    seen: set[str] = set()
    total_bytes = 0
    for entry in records:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise EvidenceError("malformed artifact entry")
        relative = Path(entry["path"])
        if (relative.is_absolute() or ".." in relative.parts
                or not relative.parts or relative.parts[0] != "artifacts"):
            raise EvidenceError(f"unsafe artifact path {entry['path']!r}")
        if relative.as_posix() in seen:
            raise EvidenceError(f"duplicate artifact {relative}")
        seen.add(relative.as_posix())
        target = bundle / relative
        if target.is_symlink() or not target.is_file():
            raise EvidenceError(f"artifact absent or symlinked: {relative}")
        resolved = target.resolve()
        if not resolved.is_relative_to(bundle):
            raise EvidenceError(f"artifact escaped bundle: {relative}")
        body = target.read_bytes()
        expected_size = entry.get("archived_size_bytes")
        expected_hash = entry.get("archived_sha256")
        if len(body) != expected_size:
            raise EvidenceError(f"size mismatch: {relative}")
        if hashlib.sha256(body).hexdigest() != expected_hash:
            raise EvidenceError(f"SHA256 mismatch: {relative}")
        total_bytes += len(body)
    if total_bytes != payload.get("archived_bytes"):
        raise EvidenceError("total bytes mismatch")
    actual = {
        p.relative_to(bundle).as_posix()
        for p in (bundle / "artifacts").rglob("*") if p.is_file()
    }
    if seen != actual:
        missing = sorted(seen - actual)
        extra = sorted(actual - seen)
        raise EvidenceError(
            f"artifact set mismatch: missing={missing[:3]}, extra={extra[:3]}"
        )
    return {"artifacts_verified": len(seen), "bytes_verified": total_bytes,
            "original_revision": payload.get("original_repository_revision")}


def main() -> int:
    try:
        summary = verify(DEFAULT_BUNDLE)
    except EvidenceError as exc:
        print(f"HANDOFF_EVIDENCE_FAILED: {exc}", file=sys.stderr)
        return 1
    print(
        "HANDOFF_EVIDENCE_VERIFIED: "
        f"{summary['artifacts_verified']} artifacts, "
        f"{summary['bytes_verified']} bytes, "
        f"source revision {summary['original_revision']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
