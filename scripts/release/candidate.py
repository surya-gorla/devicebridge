#!/usr/bin/env python3
"""Offline private Windows candidates. No signing, execution or public release.

Python 3.12+ standard library; Go and git must already be trusted local tools.
The temporary-app commands only copy files and update private metadata.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import uuid
import zipfile

MAX_FILE = 128 << 20
MAX_TOTAL = 256 << 20
MAX_FILES = 128
HEX = re.compile(r"[a-f0-9]{64}\Z")
VERSION = re.compile(r"(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\Z")
SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\Z")
RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
RUNTIME_TOOLS = ("candidate.py", "WindowsCandidate.Common.ps1", "Verify-WindowsCandidate.ps1", "Start-PrivateRuntime.ps1")


class CandidateError(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise CandidateError(reason)


def canonical(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n").encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def decode(data):
    require(len(data) <= 65536, "metadata exceeds bound")
    try:
        return json.loads(data, object_pairs_hook=unique_object)
    except (ValueError, UnicodeError) as exc:
        raise CandidateError("invalid JSON metadata") from exc


def relative(name):
    require(isinstance(name, str) and 0 < len(name) <= 240 and "\\" not in name, "unsafe relative path")
    parts = PurePosixPath(name).parts
    require(parts and "/".join(parts) == name, "noncanonical path")
    for part in parts:
        require(SEGMENT.fullmatch(part) and not part.endswith((".", " ")) and
                part.split(".")[0].lower() not in RESERVED, "unsafe Windows path")
    return name


def ordinary(path, directory=False):
    info = path.lstat()
    require(not stat.S_ISLNK(info.st_mode) and not (getattr(info, "st_file_attributes", 0) & 0x400), "link or reparse path denied")
    require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode), "unexpected file type")
    return info


def safe_root(path):
    path = Path(os.path.abspath(path))
    for component in reversed((path, *path.parents)):
        ordinary(component, directory=True)
    return path


def read_file(root, name, maximum=MAX_FILE):
    relative(name)
    root = safe_root(root)
    target = root / name
    for parent in reversed(target.parents):
        if parent == root or root in parent.parents:
            ordinary(parent, directory=True)
    before = ordinary(target)
    require(before.st_size <= maximum and before.st_nlink == 1, "file exceeds bound or has hard links")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    descriptor = os.open(target, flags)
    with os.fdopen(descriptor, "rb") as stream:
        opened = os.fstat(stream.fileno())
        require(stat.S_ISREG(opened.st_mode) and os.path.samestat(before, opened), "file identity changed")
        data = stream.read(maximum + 1)
        require(len(data) <= maximum and len(data) == opened.st_size, "file changed or exceeds bound")
    require(os.path.samestat(before, ordinary(target)), "file identity changed")
    return data


def version(value):
    require(isinstance(value, str) and VERSION.fullmatch(value), "invalid numeric release version")
    return tuple(map(int, value.split(".")))


def sequence(value):
    require(type(value) is int and 1 <= value <= 2147483647, "invalid release sequence")
    return value


def config_check(config):
    require(isinstance(config, dict) and set(config) == {"schema", "version", "sequence", "go_version", "goarch", "binaries"}, "invalid build config")
    require(config["schema"] == 1 and config["goarch"] in {"amd64", "arm64"}, "unsupported build target")
    require(re.fullmatch(r"go1\.[0-9]+\.[0-9]+", config["go_version"] or ""), "pin an exact Go version")
    version(config["version"]); sequence(config["sequence"])
    binaries = config["binaries"]
    require(isinstance(binaries, list) and 1 <= len(binaries) <= 8, "invalid binary count")
    seen = set()
    for item in binaries:
        require(isinstance(item, dict) and set(item) == {"name", "package"}, "invalid binary entry")
        require(re.fullmatch(r"[a-z][a-z0-9-]{0,60}\.exe", item["name"] or "") and
                re.fullmatch(r"\./cmd/[a-z][a-z0-9-]{0,60}", item["package"] or ""), "invalid entrypoint")
        relative(item["name"])
        require(item["name"] not in seen, "duplicate binary")
        seen.add(item["name"])
    return config


def command(args, cwd, env=None):
    result = subprocess.run(args, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180, check=False)
    require(result.returncode == 0, "local build command failed; no candidate published")
    require(len(result.stdout) <= MAX_TOTAL, "build command output exceeds bound")
    return result.stdout


def verified_source(repo, revision):
    """Check checkout identity/ordinary status; this is not byte equivalence."""
    require(isinstance(revision, str) and re.fullmatch(r"[a-f0-9]{40}", revision), "exact source commit required")
    repo = safe_root(repo)
    git_env = {name: value for name, value in os.environ.items() if not name.upper().startswith("GIT_")}
    git_env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_NO_REPLACE_OBJECTS": "1"})
    git = ["git", "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false"]
    head = command([*git, "rev-parse", "--verify", "HEAD^{commit}"], repo, git_env).decode().strip()
    require(head == revision, "source checkout differs from explicit pin")
    require(not command([*git, "status", "--porcelain"], repo, git_env).strip(), "source checkout must be clean")
    return repo


def source_snapshot(repo, revision, output):
    """Extract only the pinned Git blobs for tests, rejecting archive rewriting.

    Working-tree index flags and ignored files cannot enter this fresh snapshot.
    No source is fetched. Local/committed export attributes that transform or
    omit a blob cause denial rather than a claim of exact executed source.
    """
    repo = verified_source(repo, revision)
    output = Path(os.path.abspath(output))
    temporary = Path(tempfile.gettempdir()).resolve()
    require(output != temporary and output.is_relative_to(temporary) and not output.exists(), "source snapshot requires a new OS temporary directory")
    safe_root(output.parent)
    env = {name: value for name, value in os.environ.items() if not name.upper().startswith("GIT_")}
    env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_NO_REPLACE_OBJECTS": "1"})

    def source_name(name):
        require(isinstance(name, str) and 0 < len(name) <= 1024 and "\\" not in name, "unsafe source path")
        parts = PurePosixPath(name).parts
        require(parts and "/".join(parts) == name, "noncanonical source path")
        for part in parts:
            require(part not in {".", ".."} and part.lower() != ".git" and
                    re.fullmatch(r"[A-Za-z0-9_.-]{1,101}", part) and not part.endswith(".") and
                    part.split(".")[0].lower() not in RESERVED, "unsafe source path")
        return name

    tree = command(["git", "rev-parse", revision + "^{tree}"], repo, env).decode().strip()
    require(re.fullmatch(r"[a-f0-9]{40}", tree), "invalid source tree")
    expected = {}
    prefixes = {}
    for entry in command(["git", "ls-tree", "-rz", "--full-tree", revision], repo, env).split(b"\0"):
        if not entry: continue
        info, raw_name = entry.split(b"\t", 1)
        mode, kind, blob = info.decode().split()
        name = source_name(raw_name.decode("utf-8"))
        require(mode in {"100644", "100755"} and kind == "blob" and re.fullmatch(r"[a-f0-9]{40}", blob), "source link or special entry denied")
        parts = name.split("/")
        for length in range(1, len(parts) + 1):
            prefix = "/".join(parts[:length]); folded = prefix.lower()
            require(folded not in prefixes or prefixes[folded] == prefix, "source tree contains Windows case aliases")
            prefixes[folded] = prefix
        require(len(prefixes) <= 20000, "source path inventory exceeds bound")
        expected[name] = blob
    require(expected and len(expected) <= 10000, "source inventory exceeds bound")
    archive = command(["git", "-c", "core.autocrlf=false", "-c", "core.eol=lf", "archive", "--format=tar", revision], repo, env)
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        seen = set(); total = 0
        for member in tar.getmembers():
            name = source_name(member.name.rstrip("/"))
            require(member.isdir() or member.isfile(), "source archive contains a link or special file")
            if member.isdir():
                require(prefixes.get(name.lower()) == name, "source archive directory differs from pinned path inventory")
                continue
            require(name in expected and name not in seen, "source archive inventory differs from pinned tree")
            total += member.size
            require(member.size <= MAX_FILE and total <= MAX_TOTAL, "source snapshot exceeds bound")
            with tar.extractfile(member) as stream:
                body = stream.read()
            blob = hashlib.sha1(b"blob " + str(len(body)).encode() + b"\0" + body).hexdigest()
            require(blob == expected[name], "source archive bytes differ from pinned Git blob")
            seen.add(name)
        require(seen == set(expected), "source archive omitted a pinned Git blob")
        output.mkdir(mode=0o700)
        tar.extractall(output, filter="data")
    return {"source_commit": revision, "source_tree": tree, "source_files": len(expected),
            "git_blob_bytes_verified": True, "customer_release_authorized": False}


def json_stream(data):
    decoder = json.JSONDecoder(object_pairs_hook=unique_object)
    text = data.decode()
    while text.strip():
        value, offset = decoder.raw_decode(text.lstrip())
        yield value
        text = text.lstrip()[offset:]


def put(root, name, data):
    relative(name)
    require(len(data) <= MAX_FILE, "artifact exceeds bound")
    target = root / name
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with target.open("xb") as stream:
        stream.write(data)


def pe_check(data, arch):
    require(len(data) >= 64 and data[:2] == b"MZ", "binary is not a Windows PE")
    offset = int.from_bytes(data[60:64], "little")
    require(64 <= offset <= len(data) - 6 and data[offset:offset + 4] == b"PE\x00\x00", "invalid PE header")
    require(int.from_bytes(data[offset + 4:offset + 6], "little") == {"amd64": 0x8664, "arm64": 0xaa64}[arch], "wrong PE architecture")


def checksums(manifest_data, files):
    lines = [("manifest.json", digest(manifest_data)), *((item["path"], item["sha256"]) for item in files)]
    return "".join(f"{sha}  {name}\n" for name, sha in sorted(lines)).encode()


def seal(bundle, config, commit):
    files = []
    for path in sorted(bundle.rglob("*"), key=lambda path: path.relative_to(bundle).as_posix()):
        if path.is_file():
            name = path.relative_to(bundle).as_posix()
            body = read_file(bundle, name)
            files.append({"path": name, "sha256": digest(body), "bytes": len(body)})
    manifest = {"schema": 1, "kind": "private-windows-candidate", "customer_release_authorized": False,
                "source_commit": commit, "version": config["version"], "sequence": config["sequence"],
                "target": {"os": "windows", "arch": config["goarch"], "go_version": config["go_version"], "cgo": False},
                "binaries": ["bin/" + item["name"] for item in config["binaries"]], "files": files}
    data = canonical(manifest)
    put(bundle, "manifest.json", data)
    put(bundle, "CHECKSUMS.sha256", checksums(data, files))
    return digest(data)


def build(repo, revision, config_path, output, go):
    config = config_check(decode(Path(config_path).read_bytes()))
    repo = Path(repo).resolve()
    commit = command(["git", "rev-parse", "--verify", revision + "^{commit}"], repo).decode().strip()
    require(re.fullmatch(r"[a-f0-9]{40}", commit), "invalid source commit")
    output = Path(os.path.abspath(output))
    require(not output.exists() and not output.with_suffix(".zip").exists(), "candidate output already exists")
    safe_root(output.parent)
    env = os.environ.copy()
    env.update({"GOTOOLCHAIN": "local", "GOENV": "off", "GOWORK": "off", "GOFLAGS": "", "GOPROXY": "off", "GOSUMDB": "off",
                "GOOS": "windows", "GOARCH": config["goarch"], "GOAMD64": "v1", "GOARM64": "v8.0", "GOEXPERIMENT": "", "CGO_ENABLED": "0"})
    require(command([go, "env", "GOVERSION"], repo, env).decode().strip() == config["go_version"], "local Go version differs from pin")
    with tempfile.TemporaryDirectory(prefix="devicebridge-candidate-source-") as temporary:
        source = Path(temporary) / "source"; source.mkdir()
        runtime = any(item["name"] == "devicebridge.exe" for item in config["binaries"])
        archive_paths = ["go.mod", "go.sum", "cmd", "internal"]
        if runtime:
            archive_paths.extend("scripts/release/" + name for name in RUNTIME_TOOLS)
        # Do not inherit checkout line endings from the host's Git defaults.
        archive = command(["git", "-c", "core.autocrlf=false", "-c", "core.eol=lf", "archive", "--format=tar",
                           commit, *archive_paths], repo)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            total = 0
            for member in tar.getmembers():
                require(member.isfile() or member.isdir(), "source archive contains a link or special file")
                relative(member.name.rstrip("/"))
                total += member.size
                require(member.size <= MAX_FILE and total <= MAX_TOTAL, "source archive exceeds bound")
            tar.extractall(source, filter="data")
        command([go, "mod", "verify"], source, env)
        staged = Path(temporary) / "bundle"; staged.mkdir()
        for item in config["binaries"]:
            destination = staged / "bin" / item["name"]; destination.parent.mkdir(exist_ok=True)
            command([go, "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-buildid=", "-o", str(destination), item["package"]], source, env)
            pe_check(read_file(staged, "bin/" + item["name"]), config["goarch"])
        modules = set(command([go, "list", "-buildvcs=false", "-mod=readonly", "-deps", "-f", "{{if .Module}}{{.Module.Path}}{{end}}",
                              *[item["package"] for item in config["binaries"]]], source, env).decode().split())
        records = []
        for module in json_stream(command([go, "list", "-m", "-json", *sorted(modules)], source, env)):
            if module.get("Main"):
                continue
            require(not module.get("Replace") and module.get("Version") and module.get("Sum") and module.get("GoModSum"), "unpinned or replaced dependency")
            module_dir = Path(module["Dir"])
            notices = []
            for path in sorted(module_dir.iterdir(), key=lambda path: path.name):
                if path.name.upper().startswith(("LICENSE", "NOTICE", "COPYING", "PATENTS")) and path.is_file():
                    name = "notices/" + digest((module["Path"] + "@" + module["Version"]).encode())[:16] + "-" + path.name
                    put(staged, name, read_file(module_dir, path.name, 256 << 10)); notices.append(name)
            require(notices, "dependency license notice missing; manual review required")
            records.append({"module": module["Path"], "version": module["Version"], "sum": module["Sum"], "go_mod_sum": module["GoModSum"], "notices": notices})
        goroot = Path(command([go, "env", "GOROOT"], source, env).decode().strip())
        put(staged, "notices/Go-LICENSE", read_file(goroot, "LICENSE", 256 << 10))
        put(staged, "metadata/dependencies.json", canonical(records))
        put(staged, "metadata/build-config.json", canonical(config))
        put(staged, "metadata/go.mod", (source / "go.mod").read_bytes())
        put(staged, "metadata/go.sum", (source / "go.sum").read_bytes())
        if runtime:
            for name in RUNTIME_TOOLS:
                put(staged, "tools/release/" + name, read_file(source, "scripts/release/" + name, 256 << 10))
        put(staged, "PRIVATE-CANDIDATE.txt", b"Private preparation only. No customer release authorization.\nNo native acceptance, signing, install service, or DeviceBridge distribution license is asserted.\n")
        manifest_sha = seal(staged, config, commit)
        verify(staged, manifest_sha)
        # Publish only after all local checks succeed. No files run here.
        shutil.copytree(staged, output)
    zip_path = output.with_suffix(".zip")
    with zipfile.ZipFile(zip_path, "x", compression=zipfile.ZIP_STORED) as archive:
        for path in sorted(output.rglob("*"), key=lambda path: path.relative_to(output).as_posix()):
            if path.is_file():
                item = zipfile.ZipInfo(path.relative_to(output).as_posix(), (1980, 1, 1, 0, 0, 0))
                item.create_system = 3; item.external_attr = (stat.S_IFREG | 0o644) << 16
                archive.writestr(item, path.read_bytes())
    return {"source_commit": commit, "manifest_sha256": manifest_sha, "archive_sha256": digest(zip_path.read_bytes()), "customer_release_authorized": False}


def verify(bundle, expected, customer_release=False, *, _reseal_binaries=False):
    require(isinstance(expected, str) and HEX.fullmatch(expected), "trusted manifest SHA256 required")
    bundle = safe_root(bundle)
    data = read_file(bundle, "manifest.json", 65536)
    require(digest(data) == expected, "manifest does not match trusted SHA256")
    manifest = decode(data)
    require(isinstance(manifest, dict) and set(manifest) == {"schema", "kind", "customer_release_authorized", "source_commit", "version", "sequence", "target", "binaries", "files"}, "invalid candidate manifest")
    require(manifest["schema"] == 1 and manifest["kind"] == "private-windows-candidate" and manifest["customer_release_authorized"] is False, "unsupported release policy")
    require(not customer_release, "private candidate has no customer release authorization")
    require(re.fullmatch(r"[a-f0-9]{40}", manifest["source_commit"] or ""), "invalid source pin")
    version(manifest["version"]); sequence(manifest["sequence"])
    target = manifest["target"]
    require(isinstance(target, dict) and set(target) == {"os", "arch", "go_version", "cgo"} and target["os"] == "windows" and target["arch"] in {"amd64", "arm64"} and target["cgo"] is False, "invalid Windows target")
    require(re.fullmatch(r"go1\.[0-9]+\.[0-9]+", target["go_version"] or ""), "invalid Go pin")
    files = manifest["files"]
    require(isinstance(files, list) and 1 <= len(files) <= MAX_FILES, "invalid artifact count")
    binaries = manifest["binaries"]
    require(isinstance(binaries, list) and 1 <= len(binaries) <= 8 and all(isinstance(name, str) for name in binaries) and len(set(binaries)) == len(binaries), "invalid binary set")
    seen = set(); total = 0
    for item in files:
        require(isinstance(item, dict) and set(item) == {"path", "sha256", "bytes"}, "invalid artifact record")
        name = relative(item["path"])
        require(name.lower() not in seen and name not in {"manifest.json", "CHECKSUMS.sha256"}, "duplicate artifact")
        seen.add(name.lower())
        require(type(item["bytes"]) is int and 0 <= item["bytes"] <= MAX_FILE and HEX.fullmatch(item["sha256"] or ""), "invalid artifact bounds")
        body = read_file(bundle, name)
        if not (_reseal_binaries and name in binaries):
            require(len(body) == item["bytes"] and digest(body) == item["sha256"], "artifact digest or size mismatch")
        total += len(body); require(total <= MAX_TOTAL, "candidate exceeds total bound")
    for name in binaries:
        require(isinstance(name, str) and re.fullmatch(r"bin/[a-z][a-z0-9-]{0,60}\.exe", name) and name.lower() in seen, "invalid binary path")
        pe_check(read_file(bundle, name), target["arch"])
    require({name for name in seen if name.startswith("bin/")} == set(binaries), "unlisted executable")
    actual = set()
    for path in bundle.rglob("*"):
        if path.is_dir(): ordinary(path, directory=True)
        else:
            ordinary(path)
            actual.add(path.relative_to(bundle).as_posix().lower())
    require(actual == seen | {"manifest.json", "checksums.sha256"}, "unexpected or absent bundle file")
    require(read_file(bundle, "CHECKSUMS.sha256", 32768) == checksums(data, files), "checksum index differs")
    required = {"metadata/build-config.json", "metadata/dependencies.json", "metadata/go.mod", "metadata/go.sum", "notices/go-license", "private-candidate.txt"}
    if "bin/devicebridge.exe" in binaries:
        required.update("tools/release/" + name.lower() for name in RUNTIME_TOOLS)
    require(required <= seen, "build provenance or license notices missing")
    build_config = config_check(decode(read_file(bundle, "metadata/build-config.json", 32768)))
    require(build_config["version"] == manifest["version"] and build_config["sequence"] == manifest["sequence"] and
            build_config["goarch"] == target["arch"] and build_config["go_version"] == target["go_version"] and
            ["bin/" + item["name"] for item in build_config["binaries"]] == binaries, "build config and manifest disagree")
    dependencies = decode(read_file(bundle, "metadata/dependencies.json", 65536))
    require(isinstance(dependencies, list) and len(dependencies) <= 64, "invalid dependency inventory")
    module_names = set()
    for dependency in dependencies:
        require(isinstance(dependency, dict) and set(dependency) == {"module", "version", "sum", "go_mod_sum", "notices"}, "invalid dependency record")
        require(isinstance(dependency["module"], str) and 0 < len(dependency["module"]) <= 200 and dependency["module"] not in module_names and
                isinstance(dependency["version"], str) and 0 < len(dependency["version"]) <= 100, "invalid dependency pin")
        module_names.add(dependency["module"])
        for key in ("sum", "go_mod_sum"):
            require(re.fullmatch(r"h1:[A-Za-z0-9+/]{43}=", dependency[key] or ""), "missing module integrity pin")
        require(isinstance(dependency["notices"], list) and dependency["notices"] and all(
            isinstance(name, str) and name.startswith("notices/") and name.lower() in seen for name in dependency["notices"]), "dependency notice missing")
    return manifest


def reseal_private(bundle, original_sha256, output):
    """Hash a signing copy; this function does NOT attest that signing occurred.

    Only listed binary bytes may differ from the pinned original manifest.
    The native verifier still checks real signatures and approved certificate
    pins on the resulting immutable bundle before it can report signed status.
    """
    manifest = verify(bundle, original_sha256, _reseal_binaries=True)
    require(not any(item["path"] == "metadata/signing-parent.json" for item in manifest["files"]), "signing copy already resealed")
    config = decode(read_file(bundle, "metadata/build-config.json"))
    output = Path(os.path.abspath(output))
    require(not output.exists(), "reseal output already exists")
    safe_root(output.parent)
    with tempfile.TemporaryDirectory(prefix="devicebridge-private-reseal-") as temporary:
        staged = Path(temporary)
        for item in manifest["files"]:
            put(staged, item["path"], read_file(bundle, item["path"]))
        put(staged, "metadata/signing-parent.json", canonical({"original_manifest_sha256": original_sha256,
            "signature_verified": False, "note": "Resealing is not signature verification or release authorization."}))
        pin = seal(staged, config, manifest["source_commit"])
        verify(staged, pin)
        shutil.copytree(staged, output)
    return {"manifest_sha256": pin, "signature_verified": False, "customer_release_authorized": False}


def signature_policy(status, signer_sha256, timestamped, allowed):
    """Policy only. Native observations MUST come from the PowerShell verifier."""
    require(status == "Valid", "Windows signature is not valid")
    require(HEX.fullmatch(signer_sha256 or "") and signer_sha256 in allowed, "Windows signer is not approved")
    require(timestamped is True, "timestamped signature required")


def atomic_json(path, payload):
    temporary = path.with_name(".pending-" + uuid.uuid4().hex)
    with temporary.open("xb") as stream:
        stream.write(canonical(payload)); stream.flush(); os.fsync(stream.fileno())
    os.replace(temporary, path)


def copy_verified_bundle(source, destination, manifest):
    destination.mkdir(mode=0o700)
    for name in [*(item["path"] for item in manifest["files"]), "manifest.json", "CHECKSUMS.sha256"]:
        put(destination, name, read_file(source, name))


def private_app(root):
    root = safe_root(root)
    temp = Path(tempfile.gettempdir()).resolve()
    require(root != temp and root.is_relative_to(temp), "private staging requires an isolated OS temporary directory")
    return root


def initialize_app(root):
    root = private_app(root)
    require(not list(root.iterdir()), "private app initialization requires an empty directory")
    put(root, "PRIVATE-APP.json", canonical({"schema": 1, "kind": "private-candidate-stage"}))
    atomic_json(root / "state.json", {"schema": 1, "active": None, "max_sequence": 0, "max_version": "0.0.0", "known": []})


@contextlib.contextmanager
def app_lock(root):
    lock = root / ".candidate-lock"
    descriptor = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.close(descriptor)
        yield
    finally:
        lock.unlink()


def private_state(root):
    """Read existing staging authority. Never initialize or recover it."""
    require(decode(read_file(root, "PRIVATE-APP.json", 1024)) == {"schema": 1, "kind": "private-candidate-stage"}, "not an initialized private app")
    state = decode(read_file(root, "state.json", 16384))
    require(isinstance(state, dict) and set(state) == {"schema", "active", "max_sequence", "max_version", "known"} and state["schema"] == 1, "private app state invalid")
    known = state["known"]
    require(isinstance(known, list) and len(known) <= 8 and all(isinstance(x, str) and HEX.fullmatch(x) for x in known) and len(set(known)) == len(known), "private history invalid")
    require(type(state["max_sequence"]) is int and 0 <= state["max_sequence"] <= 2147483647, "private high-water invalid")
    version(state["max_version"])
    require((state["active"] is None and not known and state["max_sequence"] == 0) or state["active"] in known, "private active state invalid")
    return state


def active_private(root, expected):
    """Inspect the exact active runtime; no execution, locking, or state repair.

    The native foreground launcher separately holds the app lock and native
    custody handles across this check, signature verification and process life.
    This portable read alone is not an execution authorization or TOCTOU guard.
    """
    require(isinstance(expected, str) and HEX.fullmatch(expected), "trusted active manifest SHA256 required")
    root = private_app(root)
    state = private_state(root)
    require(state["active"] == expected, "active revision differs from explicit expectation")
    manifest = verify(root / "versions" / expected, expected)
    require(manifest["sequence"] <= state["max_sequence"] and version(manifest["version"]) <= version(state["max_version"]), "private high-water differs from active release")
    config = decode(read_file(root / "versions" / expected, "metadata/build-config.json", 32768))
    require({"name": "devicebridge.exe", "package": "./cmd/devicebridge"} in config["binaries"], "active release has no reviewed foreground runtime")
    return {"active": expected, "source_commit": manifest["source_commit"], "version": manifest["version"],
            "sequence": manifest["sequence"], "arch": manifest["target"]["arch"], "executable": "bin/devicebridge.exe",
            "executed": False, "customer_release_authorized": False}


def stage(bundle, expected, root, expected_current=None, authorize_rollback_to=None):
    manifest = verify(bundle, expected)
    root = private_app(root)
    with app_lock(root):
        state = private_state(root)
        known = state["known"]
        require(expected_current == state["active"], "active revision differs from explicit expectation")
        if state["active"]:
            current = verify(root / "versions" / state["active"], state["active"])
            require(manifest["target"]["arch"] == current["target"]["arch"], "candidate target differs from active application")
        if expected == state["active"]:
            return {"active": expected, "duplicate": True, "executed": False}
        rollback = manifest["sequence"] <= state["max_sequence"] or version(manifest["version"]) < version(state["max_version"])
        if rollback:
            require(authorize_rollback_to == expected and expected in known, "downgrade requires exact previously staged rollback authorization")
        else:
            require(authorize_rollback_to is None, "rollback authorization does not match an upgrade")
        if expected not in known:
            require(len(known) < 8, "private version capacity reached")
            (root / "versions").mkdir(exist_ok=True, mode=0o700)
            safe_root(root / "versions")
            destination = root / "versions" / expected
            require(not destination.exists(), "unrecorded version directory requires investigation")
            copy_verified_bundle(bundle, destination, manifest)
            verify(destination, expected)
            known.append(expected)
        else:
            verify(root / "versions" / expected, expected)
        state.update({"active": expected, "max_sequence": max(state["max_sequence"], manifest["sequence"]),
                      "max_version": max(state["max_version"], manifest["version"], key=version)})
        atomic_json(root / "state.json", state)
        return {"active": expected, "rollback": rollback, "executed": False, "customer_release_authorized": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    build_args = commands.add_parser("build")
    for name in ("repo", "revision", "config", "output", "go"):
        build_args.add_argument("--" + name, required=True)
    verify_args = commands.add_parser("verify")
    verify_args.add_argument("--bundle", required=True); verify_args.add_argument("--manifest-sha256", required=True)
    verify_args.add_argument("--customer-release", action="store_true")
    source_args = commands.add_parser("verify-source")
    source_args.add_argument("--repo", required=True); source_args.add_argument("--revision", required=True)
    snapshot_args = commands.add_parser("source-snapshot")
    for name in ("repo", "revision", "output"):
        snapshot_args.add_argument("--" + name, required=True)
    reseal_args = commands.add_parser("reseal-private")
    for name in ("bundle", "original-manifest-sha256", "output"):
        reseal_args.add_argument("--" + name, required=True)
    init_args = commands.add_parser("init-private-app"); init_args.add_argument("--app-root", required=True)
    active_args = commands.add_parser("active-private")
    active_args.add_argument("--app-root", required=True); active_args.add_argument("--manifest-sha256", required=True)
    stage_args = commands.add_parser("stage-private")
    for name in ("bundle", "manifest-sha256", "app-root"):
        stage_args.add_argument("--" + name, required=True)
    stage_args.add_argument("--expected-current"); stage_args.add_argument("--authorize-rollback-to")
    args = parser.parse_args()
    try:
        if args.action == "build": result = build(args.repo, args.revision, args.config, args.output, args.go)
        elif args.action == "verify":
            value = verify(args.bundle, args.manifest_sha256, args.customer_release)
            result = {"manifest_sha256": args.manifest_sha256, "files_verified": len(value["files"]), "customer_release_authorized": False}
        elif args.action == "verify-source":
            verified_source(args.repo, args.revision)
            result = {"source_commit": args.revision, "source_clean": True, "customer_release_authorized": False}
        elif args.action == "source-snapshot": result = source_snapshot(args.repo, args.revision, args.output)
        elif args.action == "reseal-private": result = reseal_private(args.bundle, args.original_manifest_sha256, args.output)
        elif args.action == "init-private-app": initialize_app(args.app_root); result = {"private_app_initialized": True}
        elif args.action == "active-private": result = active_private(args.app_root, args.manifest_sha256)
        else: result = stage(args.bundle, args.manifest_sha256, args.app_root, args.expected_current, args.authorize_rollback_to)
        print(json.dumps(result, sort_keys=True)); return 0
    except (CandidateError, OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError, tarfile.TarError) as exc:
        reason = str(exc) if isinstance(exc, CandidateError) else "private candidate operation failed"
        print("CANDIDATE_DENIED: " + reason, file=sys.stderr); return 1


if __name__ == "__main__":
    raise SystemExit(main())
