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


GO_PACKAGE = 'github.com/surya-gorla/devicebridge'
REQUIRED_NATIVE_GO_TESTS = (
    (GO_PACKAGE + '/cmd/devicectl', 'TestWindowsRetainedRequestApprovalAndFileProtection'),
    (GO_PACKAGE + '/internal/runtimehost', 'TestRetainedRequestThroughAuthenticatedRuntime'),
    (GO_PACKAGE + '/internal/runtimehost', 'TestRetainedRequestDisconnectRecoveryKeepsUnknownWithoutReplay'),
    (GO_PACKAGE + '/internal/runtimehost', 'TestPrivateRuntimeTunnelResourceContract'),
)
GO_ACTIONS = {'start', 'run', 'pause', 'cont', 'pass', 'bench', 'fail', 'output', 'skip', 'attr', 'artifacts'}
GO_TERMINAL = {'pass', 'fail', 'skip'}


def go_test_summary(data):
    """Keep bounded public package/top-level test identities and action counts.

    Output, attributes, artifact paths and dynamic subtest labels never enter
    the receipt. This consumes go test -json, not text scraped from test logs.
    """
    c.require(isinstance(data, bytes) and 0 < len(data) <= 8 << 20 and data.endswith(b'\n'),
              'native Go JSON stream unavailable or exceeds bound')
    packages, tests = {}, {}
    subtests = {action: 0 for action in ('run', 'pass', 'fail', 'skip')}
    builds = {'build-output': 0, 'build-fail': 0}
    fields = {'Time', 'Action', 'Package', 'Test', 'Elapsed', 'Output', 'OutputType',
              'FailedBuild', 'Key', 'Value', 'Path', 'ImportPath'}
    lines = data.splitlines()
    c.require(len(lines) <= 100000, 'native Go JSON event count exceeds bound')
    for line in lines:
        try:
            event = c.decode(line)
        except (RecursionError, OverflowError):
            raise c.CandidateError('invalid native Go JSON structure') from None
        c.require(isinstance(event, dict) and set(event) <= fields, 'invalid native Go JSON event')
        for key in fields - {'Elapsed'}:
            c.require(key not in event or isinstance(event[key], str), 'invalid native Go JSON field')
        if 'Elapsed' in event:
            value = event['Elapsed']
            c.require(type(value) in (int, float) and 0 <= value <= 600,
                      'invalid native Go JSON elapsed value')
        action = event.get('Action')
        if action in builds:
            c.require('Package' not in event and 'Test' not in event and
                      0 < len(event.get('ImportPath', '')) <= 512, 'invalid native Go build event')
            builds[action] += 1
            continue
        c.require(action in GO_ACTIONS, 'invalid native Go JSON action')
        package = event.get('Package', '')
        c.require(len(package) <= 240 and re.fullmatch(re.escape(GO_PACKAGE) + r'(?:/[A-Za-z0-9_-]+)*', package),
                  'invalid native Go package identity')
        if action == 'start':
            c.require(package not in packages and 'Test' not in event and len(packages) < 256,
                      'invalid native Go package start')
            packages[package] = {'package': package, 'actions': {'start': 1}}
            continue
        c.require(package in packages, 'native Go package did not start')
        record = packages[package]
        c.require(not any(record['actions'].get(key, 0) for key in GO_TERMINAL),
                  'native Go package already finished')
        name = event.get('Test')
        if name is not None:
            c.require(0 < len(name) <= 4096 and all(ord(char) >= 32 and ord(char) != 127 for char in name),
                      'invalid native Go test identity')
            top = name.split('/', 1)[0]
            c.require(re.fullmatch(r'(?:Test|Example|Fuzz|Benchmark)[A-Za-z0-9_]{0,191}', top),
                      'invalid native Go top-level test identity')
            if '/' in name:
                c.require((package, top) in tests, 'native Go subtest has no parent')
                if action in subtests:
                    subtests[action] += 1
                continue
            key = (package, name)
            if action == 'run':
                c.require(key not in tests and len(tests) < 4096, 'invalid native Go test start')
                tests[key] = {'package': package, 'test': name, 'actions': {'run': 1}}
                continue
            c.require(key in tests, 'native Go test did not run')
            record = tests[key]
            if action != 'output':
                c.require(not any(record['actions'].get(key, 0) for key in GO_TERMINAL),
                          'native Go test already finished')
        else:
            c.require(action in GO_TERMINAL | {'output'}, 'invalid native Go package action')
        record['actions'][action] = record['actions'].get(action, 0) + 1
    c.require(packages and all(sum(item['actions'].get(key, 0) for key in GO_TERMINAL) == 1
                              for item in [*packages.values(), *tests.values()]),
              'native Go JSON stream is incomplete')
    counts = {action: sum(item['actions'].get(action, 0) for item in tests.values())
              for action in ('run', 'pass', 'fail', 'skip')}
    required = [{'package': package, 'test': name,
                 'actions': dict(tests.get((package, name), {}).get('actions', {}))}
                for package, name in REQUIRED_NATIVE_GO_TESTS]
    passed = all(item['actions'].get('run') == 1 and item['actions'].get('pass') == 1 and
                 not any(item['actions'].get(key, 0) for key in ('fail', 'skip')) for item in required)
    passed = passed and all(packages[package]['actions'].get('pass') == 1
                            for package, _ in REQUIRED_NATIVE_GO_TESTS if package in packages)
    passed = passed and not counts['fail'] and not subtests['fail'] and not builds['build-fail']
    passed = passed and all(not item['actions'].get('fail', 0) for item in packages.values())
    return {'schema': 1, 'events': len(lines), 'packages': [packages[key] for key in sorted(packages)],
            'tests': [tests[key] for key in sorted(tests)], 'test_counts': counts,
            'subtest_counts': subtests, 'build_actions': builds,
            'required_tests': required, 'required_tests_passed': passed}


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
                if name == 'native-go-tests':
                    try:
                        summary = go_test_summary(completed.stdout)
                    except c.CandidateError:
                        record.update(status='failed', go_test_metadata_valid=False)
                        if completed.returncode == 0:
                            raise
                    else:
                        record.update(go_test_metadata_valid=True, go_tests=summary)
                        if not summary['required_tests_passed']:
                            record['status'] = 'failed'
                            c.require(completed.returncode != 0, 'required native Go tests did not execute and pass')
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
            execute('native-go-tests', [go, 'test', '-json', '-count=1', '-timeout=120s', './...'])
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
