#!/usr/bin/env python3
"""Bounded offline checks of pinned Git blobs on approved native Windows.

No source fetch, tool installation, signing, candidate launch, upload or release.
The explicit new OS-temporary output is retained for local artifact review.
"""
from __future__ import annotations

import argparse
import filecmp
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

_spec = importlib.util.spec_from_file_location('candidate', Path(__file__).with_name('candidate.py'))
c = importlib.util.module_from_spec(_spec)
# Load these explicitly selected source bytes rather than an ignored .pyc.
exec(compile(Path(c.__file__).read_bytes(), c.__file__, 'exec'), c.__dict__)


class CheckFailure(c.CandidateError):
    def __init__(self, result, reason):
        super().__init__(reason)
        self.result = result


def verified_source(repo, revision):
    return c.verified_source(repo, revision)


def bind_bootstrap(snapshot):
    # Initial trust in the Python/bootstrap pair is a separate prerequisite.
    # This guard detects a stale/outside legitimate copy or hidden source edit;
    # a self-executing script cannot establish its own initial authenticity.
    for actual, relative in [(Path(__file__), 'scripts/release/check_private_release.py'),
                             (Path(c.__file__), 'scripts/release/candidate.py')]:
        expected = snapshot / relative
        c.require(expected.is_file() and actual.read_bytes().replace(b'\r\n', b'\n') == expected.read_bytes(),
                  'bootstrap tools differ from pinned source snapshot')


def run(repo, revision, output, go):
    started = time.monotonic()
    result = {'kind': 'private-native-release-check', 'passed': False, 'checks': [],
              'candidate_programs_launched': False, 'signature_verified': False,
              'runtime_process_acceptance': False, 'customer_release_authorized': False}
    phase = 'native-platform'
    owned_output = None
    try:
        c.require(sys.platform == 'win32', 'native Windows checks require Windows')
        phase = 'source-identity'
        repo = verified_source(repo, revision)
        result['source_commit'] = revision
        phase = 'output-policy'
        output = Path(os.path.abspath(output))
        temporary = Path(tempfile.gettempdir()).resolve()
        c.require(output.is_relative_to(temporary) and output != temporary and not output.is_relative_to(repo),
                  'check output must be a new isolated OS temporary directory outside source')
        c.safe_root(output.parent)
        c.require(not output.exists(), 'check output already exists')
        env = {name: value for name, value in os.environ.items() if not name.upper().startswith('GIT_')}
        env.update({'GOTOOLCHAIN': 'local', 'GOENV': 'off', 'GOWORK': 'off', 'GOFLAGS': '',
                    'GOPROXY': 'off', 'GOSUMDB': 'off', 'GOTELEMETRY': 'off', 'CGO_ENABLED': '0',
                    'GOOS': 'windows', 'GOAMD64': 'v1', 'GOARM64': 'v8.0', 'GOEXPERIMENT': '',
                    'GOMAXPROCS': '2', 'GOMEMLIMIT': '512MiB',
                    'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_NO_REPLACE_OBJECTS': '1'})
        phase = 'source-snapshot'
        with tempfile.TemporaryDirectory(prefix='devicebridge-native-source-') as scratch:
            source = Path(scratch) / 'source'
            result['execution_source'] = c.source_snapshot(repo, revision, source)
            phase = 'bootstrap-binding'
            bind_bootstrap(source)
            config = c.config_check(c.decode(c.read_file(source, 'scripts/release/candidate.json', 32768)))
            env['GOARCH'] = config['goarch']

            def execute(name, args, timeout=180):
                nonlocal phase
                phase = name
                remaining = 600 - (time.monotonic() - started)
                c.require(remaining > 0, 'local check time bound reached')
                before = time.monotonic()
                record = {'check': name, 'status': 'started'}
                result['checks'].append(record)
                try:
                    completed = subprocess.run(args, cwd=source, env=env, capture_output=True,
                                               timeout=min(timeout, remaining), check=False)
                except subprocess.TimeoutExpired:
                    record.update(status='timeout', seconds=round(time.monotonic() - before, 3))
                    raise
                except OSError:
                    record.update(status='could_not_start', seconds=round(time.monotonic() - before, 3))
                    raise
                record.update(exit_code=completed.returncode, seconds=round(time.monotonic() - before, 3),
                              status='passed' if completed.returncode == 0 else 'failed')
                # Never forward raw tool output: errors may contain local paths.
                c.require(len(completed.stdout) + len(completed.stderr) <= 8 << 20, 'local check output exceeds bound')
                c.require(completed.returncode == 0, 'local native check failed or was blocked')
                if name == 'release-tests':
                    text = completed.stderr.decode('utf-8', errors='replace')
                    count = re.search(r'Ran ([0-9]+) tests? in ', text)
                    skipped = re.search(r'OK \(skipped=([0-9]+)\)', text)
                    c.require(count is not None, 'release test summary unavailable')
                    record.update(tests_discovered=int(count[1]), tests_skipped=int(skipped[1]) if skipped else 0)
                return completed.stdout

            host = json.loads(execute('native-toolchain', [go, 'env', '-json', 'GOVERSION', 'GOHOSTOS', 'GOHOSTARCH'], 30))
            c.require(host == {'GOVERSION': config['go_version'], 'GOHOSTOS': 'windows', 'GOHOSTARCH': config['goarch']},
                      'native host or Go version differs from candidate pin')
            output.mkdir(mode=0o700); owned_output = output
            execute('go-mod-verify', [go, 'mod', 'verify'], 60)
            execute('native-go-tests', [go, 'test', '-count=1', '-timeout=120s', './...'])
            execute('native-go-vet', [go, 'vet', './...'])
            execute('release-tests', [sys.executable, '-I', '-W', 'error::ResourceWarning', '-m',
                'unittest', 'discover', '-s', 'scripts/release', '-p', 'test_*.py', '-v'])
            builds = []
            for label in ('first', 'second'):
                raw = execute('candidate-' + label, [sys.executable, '-I', str(source / 'scripts/release/candidate.py'),
                    'build', '--repo', str(repo), '--revision', revision, '--config', 'scripts/release/candidate.json',
                    '--output', str(output / label), '--go', go])
                builds.append(json.loads(raw))
            phase = 'candidate-comparison'
            c.require(builds[0] == builds[1] and filecmp.cmp(output / 'first.zip', output / 'second.zip', shallow=False),
                      'candidate bytes differ between local builds')
            manifest = c.verify(output / 'first', builds[0]['manifest_sha256'])
            c.verify(output / 'second', builds[1]['manifest_sha256'])
            phase = 'source-final-check'
            verified_source(repo, revision)
            result.update(passed=True, go_version=config['go_version'], target='windows/' + config['goarch'],
                          build=builds[0], identical_zip_bytes=True, files_verified=len(manifest['files']),
                          binaries=manifest['binaries'])
        phase = 'receipt'
        c.put(output, 'CHECK-RESULT.json', c.canonical(result))
        return result
    except (c.CandidateError, OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError) as exc:
        result.update(passed=False, failed_phase=phase, error='native_release_check_failed_or_blocked')
        if owned_output is not None and not (owned_output / 'CHECK-RESULT.json').exists():
            try:
                c.put(owned_output, 'CHECK-RESULT.json', c.canonical(result))
            except (OSError, c.CandidateError):
                result['receipt_written'] = False
        reason = str(exc) if isinstance(exc, c.CandidateError) else 'native release check failed or blocked'
        raise CheckFailure(result, reason) from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('repo', 'revision', 'output', 'go'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args()
    try:
        result = run(args.repo, args.revision, args.output, args.go)
    except CheckFailure as exc:
        print(json.dumps(exc.result, sort_keys=True)); return 1
    print(json.dumps(result, sort_keys=True)); return 0


if __name__ == '__main__':
    raise SystemExit(main())
