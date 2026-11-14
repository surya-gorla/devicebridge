#!/usr/bin/env python3
"""Collect *only* known DeviceBridge text evidence for a portable Git handoff.

No environment variables, credentials, local user files, compiler binaries,
Docker image layers or cache directories are copied. Fail closed on signs of
secrets. Do not run as an automated archival task on production customer logs.
"""
from __future__ import annotations

import getpass
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "benchmarks" / "evidence" / "mac-2026-11-14"
RAW_SOURCE = ROOT / "benchmarks" / "reports" / "raw"
TEMP_ROOT = Path("/tmp")
TEMP_DIRECTORIES = {
    "devicebridge-resource-bench",
    "db-socket-lab",
    "devicebridge-scoped-demo",
}
SOURCE_PREFIXES = ("devicebridge-", "db-")
EXTENSIONS = {".txt", ".json", ".jsonl", ".log", ".out", ".err", ".md", ".sh"}
MAX_BYTES_PER_FILE = 2 * 1024 * 1024
REDACTED_EMAIL = "<EMAIL_REDACTED>"
ANSI_PATTERN = re.compile(r"\x1b\[[0-9;]*m")
MAIL_PATTERN = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")

# Only signatures of *actual sensitive values*, not generic words such as "token"
# in security discussions or source logs.
SENSITIVE_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\b(?:ghp_|gho_|ghu_|ghs_|github_pat_)[A-Za-z0-9_]{14,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{16,}"),
    re.compile(r"(?i)\b(?:API_KEY|CLIENT_SECRET|ACCESS_TOKEN|PASSWORD|DEVICEBRIDGE_BROKER_TOKEN)\s*[:=]\s*[\"']?[A-Za-z0-9._+/-]{16,}"),
    re.compile(r"(?i)-----BEGIN (?:OPENSSH|RSA|EC|DSA) PRIVATE KEY-----"),
]


def portable_name(path: Path) -> str:
    """No local usernames or absolute paths in the manifest."""
    if path.is_relative_to(RAW_SOURCE):
        return "artifacts/ignored-raw/" + path.relative_to(RAW_SOURCE).as_posix()
    return "artifacts/temporary/" + path.relative_to(TEMP_ROOT).as_posix()


def is_selected(path: Path) -> bool:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES_PER_FILE:
        return False
    return (
        path.suffix.lower() in EXTENSIONS
        or path.name.startswith("Dockerfile")
        or path.name.endswith("-stop")
        or path.name == "devicebridge-local-cargo-lock"
    )


def selected_files() -> list[Path]:
    sources: set[Path] = set()
    if RAW_SOURCE.is_dir():
        sources.update(p for p in RAW_SOURCE.rglob("*") if is_selected(p))
    for item in TEMP_ROOT.iterdir():
        if not item.name.startswith(SOURCE_PREFIXES):
            continue
        if item.is_file() and is_selected(item):
            sources.add(item)
        elif item.is_dir() and item.name in TEMP_DIRECTORIES:
            sources.update(p for p in item.rglob("*") if is_selected(p))
    return sorted(sources, key=portable_name)


def shasum(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sanitize(text: str) -> tuple[str, list[str]]:
    replacements = []
    hostname = platform.node()
    user = getpass.getuser()
    home = str(Path.home())
    if str(ROOT) in text:
        text = text.replace(str(ROOT), "<REPOSITORY_ROOT>")
        replacements.append("repository-root")
    if home in text:
        text = text.replace(home, "<MAC_HOME>")
        replacements.append("mac-home")
    text, home_count = re.subn(r"/Users/[^/\s]+", "<MAC_HOME>", text)
    if home_count:
        replacements.append("user-home-path")
    if hostname and hostname in text:
        text = text.replace(hostname, "<MAC_HOSTNAME>")
        replacements.append("mac-hostname")
    if user and user in text:
        text = text.replace(user, "<MAC_USERNAME>")
        replacements.append("mac-username")
    text, mail_count = MAIL_PATTERN.subn(REDACTED_EMAIL, text)
    if mail_count:
        replacements.append("email-address")
    text, ansi_count = ANSI_PATTERN.subn("", text)
    if ansi_count:
        replacements.append("terminal-ansi")
    return text, sorted(set(replacements))


def version(command: list[str]) -> str:
    try:
        proc = subprocess.run(
            command, capture_output=True, text=True, timeout=8, check=False
        )
        return proc.stdout.strip().split("\n")[0][:200] if proc.returncode == 0 else "not available"
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
        return "not available"


def main() -> None:
    if not (ROOT / ".git").is_dir():
        raise SystemExit("Run inside the real DeviceBridge Git checkout")
    files = selected_files()
    if not files:
        raise SystemExit("No recognized local DeviceBridge test artifacts found")
    records: list[dict] = []
    safe_bytes: dict[str, bytes] = {}
    # Audit everything before writing the first artifact.
    for source in files:
        original = source.read_bytes()
        if b"\x00" in original:
            raise SystemExit(f"Refusing binary artifact: {source.name}")
        try:
            decoded = original.decode("utf-8")
        except UnicodeDecodeError:
            raise SystemExit(f"Refusing non-UTF8 artifact: {source.name}")
        for signature in SENSITIVE_PATTERNS:
            if signature.search(decoded):
                raise SystemExit(
                    f"Potential secret in {source.name}; manual review required. "
                    "Nothing will be published automatically."
                )
        cleaned, redactions = sanitize(decoded)
        if any(p.search(cleaned) for p in SENSITIVE_PATTERNS):
            raise SystemExit(f"Sensitive content remains in {source.name}")
        rel = portable_name(source)
        if rel in safe_bytes:
            raise SystemExit(f"Duplicate archival destination: {rel}")
        encoded = cleaned.encode("utf-8")
        safe_bytes[rel] = encoded
        records.append({
            "path": rel,
            "source": (
                "benchmarks/reports/raw/" + source.relative_to(RAW_SOURCE).as_posix()
                if source.is_relative_to(RAW_SOURCE)
                else "/tmp/" + source.relative_to(TEMP_ROOT).as_posix()
            ),
            "original_size_bytes": len(original),
            "archived_size_bytes": len(encoded),
            "original_sha256": shasum(original),
            "archived_sha256": shasum(encoded),
            "redactions": redactions,
        })
    OUT.mkdir(parents=True, exist_ok=True)
    for rel, contents in safe_bytes.items():
        destination = OUT / rel
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(contents)
    metadata = {
        "schema": 1,
        "archival_reason": "Private GitHub migration from Mac to Windows",
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "original_repository_revision": version(["git", "-C", str(ROOT), "rev-parse", "HEAD"]),
        "platform": "macOS ARM64; raw local test evidence, NOT Agent37 provider output",
        "tool_versions": {
            "go": version(["go", "version"]),
            "rust": version(["rustc", "--version"]),
            "cargo": version(["cargo", "--version"]),
            "python": version(["python3", "--version"]),
            "docker_cli": version(["docker", "--version"]),
        },
        "record_count": len(records),
        "archived_bytes": sum(len(b) for b in safe_bytes.values()),
        "artifacts": records,
    }
    (OUT / "manifest.json").write_text(
        json.dumps(metadata, indent=2, ensure_ascii=True) + "\n", encoding="utf-8"
    )
    print(
        f"Collected {len(records)} sanitized evidence files "
        f"({metadata['archived_bytes']} bytes) into "
        "benchmarks/evidence/mac-2026-11-14/"
    )
    print("Excluded: .git, binary builds, Docker image layers, toolchain downloads,")
    print("caches, secrets, customer data, and files unrelated to DeviceBridge.")
    print("Use scripts/handoff/verify_evidence.py to verify the manifest.")


if __name__ == "__main__":
    main()
