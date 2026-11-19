import importlib.util
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location('candidate', Path(__file__).with_name('candidate.py'))
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
smoke_spec = importlib.util.spec_from_file_location('smoke_private_update', Path(__file__).with_name('smoke_private_update.py'))
smoke = importlib.util.module_from_spec(smoke_spec)
smoke_spec.loader.exec_module(smoke)
check_spec = importlib.util.spec_from_file_location('check_private_release', Path(__file__).with_name('check_private_release.py'))
check = importlib.util.module_from_spec(check_spec)
check_spec.loader.exec_module(check)


def pe():
    body = bytearray(128)
    body[:2] = b'MZ'; body[60:64] = (64).to_bytes(4, 'little')
    body[64:70] = b'PE\0\0\x64\x86'
    return bytes(body)


NATIVE_REQUIRED_CASES = (
    ('github.com/surya-gorla/devicebridge/cmd/devicectl', 'TestWindowsRetainedRequestApprovalAndFileProtection'),
    ('github.com/surya-gorla/devicebridge/internal/runtimehost', 'TestRetainedRequestThroughAuthenticatedRuntime'),
    ('github.com/surya-gorla/devicebridge/internal/runtimehost', 'TestRetainedRequestDisconnectRecoveryKeepsUnknownWithoutReplay'),
    ('github.com/surya-gorla/devicebridge/internal/runtimehost', 'TestPrivateRuntimeTunnelResourceContract'),
)


def native_go_json(overrides=None):
    """Synthetic Go events; never an observation of native test execution."""
    overrides = overrides or {}
    events = []
    for package in sorted({package for package, _ in NATIVE_REQUIRED_CASES}):
        events.append({'Action': 'start', 'Package': package})
        found = False
        for key in NATIVE_REQUIRED_CASES:
            if key[0] != package or overrides.get(key, 'pass') is None:
                continue
            found = True
            name = key[1]
            def event(action, **extra):
                events.append({'Action': action, 'Package': package, 'Test': name, **extra})
            event('run')
            event('output', Output='PRIVATE_DIAGNOSTIC C:\\Users\\PRIVATE_OWNER\\secret.txt')
            event('attr', Key='PRIVATE_KEY', Value='PRIVATE_VALUE')
            event('artifacts', Path='C:\\Users\\PRIVATE_OWNER\\artifact')
            subtest = name + '/PRIVATE_DYNAMIC_LABEL'
            events.append({'Action': 'run', 'Package': package, 'Test': subtest})
            events.append({'Action': 'pass', 'Package': package, 'Test': subtest})
            event(overrides.get(key, 'pass'))
        events.append({'Action': 'pass' if found else 'skip', 'Package': package})
    return b''.join(c.canonical(event) for event in events)


class NativeGoMetadataTests(unittest.TestCase):
    def test_required_native_metadata_records_execution_and_pass_without_output(self):
        self.assertEqual(check.REQUIRED_NATIVE_GO_TESTS, NATIVE_REQUIRED_CASES)
        summary = check.go_test_summary(native_go_json())
        self.assertTrue(summary['required_tests_passed'])
        self.assertEqual(summary['test_counts'], {'run': 4, 'pass': 4, 'fail': 0, 'skip': 0})
        self.assertEqual(summary['subtest_counts'], {'run': 4, 'pass': 4, 'fail': 0, 'skip': 0})
        self.assertEqual(len(summary['packages']), 2)
        self.assertEqual({(item['package'], item['test']) for item in summary['required_tests']}, set(NATIVE_REQUIRED_CASES))
        serialized = json.dumps(summary)
        for private in ['PRIVATE_', 'Users', 'Output', 'Path', 'Value']:
            self.assertNotIn(private, serialized)
        for item in summary['tests']:
            self.assertEqual(set(item), {'package', 'test', 'actions'})
            self.assertEqual(item['actions']['run'], 1)
            self.assertEqual(item['actions']['pass'], 1)

    def test_missing_skipped_failed_and_no_tests_are_not_native_acceptance(self):
        first = NATIVE_REQUIRED_CASES[0]
        cases = [{first: None}, {first: 'skip'}, {first: 'fail'}, {key: None for key in NATIVE_REQUIRED_CASES}]
        for overrides in cases:
            with self.subTest(overrides=overrides):
                summary = check.go_test_summary(native_go_json(overrides))
                self.assertFalse(summary['required_tests_passed'])
        skipped = check.go_test_summary(native_go_json({first: 'skip'}))
        self.assertEqual(skipped['test_counts']['skip'], 1)
        failed = check.go_test_summary(native_go_json({first: 'fail'}))
        self.assertEqual(failed['test_counts']['fail'], 1)
        events = [json.loads(line) for line in native_go_json().splitlines()]
        for event in events:
            if 'Test' not in event and event['Action'] == 'pass':
                event['Action'] = 'skip'
        self.assertFalse(check.go_test_summary(b''.join(c.canonical(event) for event in events))['required_tests_passed'])

    def test_malformed_incomplete_or_unsafe_go_metadata_is_denied(self):
        package, name = NATIVE_REQUIRED_CASES[0]
        prefix = c.canonical({'Action': 'start', 'Package': package})
        cases = [b'PRIVATE_DIAGNOSTIC\n', b'[]\n', native_go_json().rstrip(b'\n'),
                 b'{"Action":"start","Action":"pass"}\n',
                 c.canonical({'Action': 'start', 'Package': 'C:\\Users\\PRIVATE_OWNER'}),
                 prefix + c.canonical({'Action': 'pass', 'Package': package, 'Test': name}),
                 prefix + c.canonical({'Action': 'run', 'Package': package, 'Test': 'PRIVATE_TEST'}),
                 prefix + c.canonical({'Action': 'output', 'Package': package, 'Output': {'secret': 'PRIVATE'}}),
                 prefix + c.canonical({'Action': 'output', 'Package': package, 'PrivatePath': 'PRIVATE'}),
                 prefix + c.canonical({'Action': 'pass', 'Package': package, 'Elapsed': float('nan')}),
                 prefix + c.canonical({'Action': 'output', 'Package': package, 'Output': 'x' * 65536}),
                 b'{"Output":' + b'[' * 2000 + b']' * 2000 + b'}\n']
        for index, stream in enumerate(cases):
            with self.subTest(case=index), self.assertRaises(check.c.CandidateError):
                check.go_test_summary(stream)


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='devicebridge-release-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def bundle(self, name='candidate', version='1.0.0', sequence=1, runtime=False):
        root = self.root / name; root.mkdir()
        config = {'schema': 1, 'version': version, 'sequence': sequence,
                  'go_version': 'go1.25.14', 'goarch': 'amd64',
                  'binaries': [{'name': 'device-agent.exe', 'package': './cmd/device-agent'}]}
        c.put(root, 'bin/device-agent.exe', pe())
        if runtime:
            config['binaries'].append({'name': 'devicebridge.exe', 'package': './cmd/devicebridge'})
            c.put(root, 'bin/devicebridge.exe', pe())
            for name in c.RUNTIME_TOOLS:
                c.put(root, 'tools/release/' + name, b'Synthetic packaging fixture; never executed.\n')
        c.put(root, 'metadata/build-config.json', c.canonical(config))
        c.put(root, 'metadata/dependencies.json', b'[]\n')
        c.put(root, 'metadata/go.mod', b'module synthetic\n')
        c.put(root, 'metadata/go.sum', b'')
        c.put(root, 'notices/Go-LICENSE', b'synthetic fixture notice; not a real binary\n')
        c.put(root, 'PRIVATE-CANDIDATE.txt', b'synthetic private candidate\n')
        return root, c.seal(root, config, 'a' * 40)

    def app(self):
        root = self.root / 'isolated-app'; root.mkdir()
        c.initialize_app(root)
        return root

    def test_verify_requires_out_of_band_pin_and_rejects_customer_release(self):
        root, pin = self.bundle()
        self.assertEqual(c.verify(root, pin)['sequence'], 1)
        with self.assertRaisesRegex(c.CandidateError, 'trusted SHA256'): c.verify(root, 'b' * 64)
        with self.assertRaisesRegex(c.CandidateError, 'customer release'): c.verify(root, pin, customer_release=True)

    def test_tampered_binary_and_manifest_are_denied(self):
        root, pin = self.bundle()
        (root / 'bin/device-agent.exe').write_bytes(pe() + b'tampered')
        with self.assertRaisesRegex(c.CandidateError, 'digest or size'): c.verify(root, pin)
        (root / 'manifest.json').write_bytes(b'{}\n')
        with self.assertRaisesRegex(c.CandidateError, 'trusted SHA256'): c.verify(root, pin)

    def test_unknown_signer_unsigned_and_no_timestamp_are_denied(self):
        # Executed policy tests with explicit observations, not Authenticode or
        # invented certificates. The native script obtains its own observations.
        allowed = ['a' * 64]
        c.signature_policy('Valid', 'a' * 64, True, allowed)
        for status, signer, timestamp in [('NotSigned', '', False), ('Valid', 'b' * 64, True), ('HashMismatch', 'a' * 64, True), ('Valid', 'a' * 64, False)]:
            with self.assertRaises(c.CandidateError): c.signature_policy(status, signer, timestamp, allowed)

    def test_paths_links_extra_files_and_wrong_architecture_are_denied(self):
        for path in ['../outside', '/absolute', 'bin\\outside.exe', 'bin/a:stream', 'bin/CON.exe', 'bin/../test.exe', 'bin/test.exe.']:
            with self.subTest(path=path), self.assertRaises(c.CandidateError): c.relative(path)
        root, pin = self.bundle()
        (root / 'unlisted.exe').write_bytes(pe())
        with self.assertRaisesRegex(c.CandidateError, 'unexpected'): c.verify(root, pin)
        (root / 'unlisted.exe').unlink()
        try:
            (root / 'link').symlink_to(self.root, target_is_directory=True)
        except OSError:
            pass
        else:
            with self.assertRaises(c.CandidateError): c.verify(root, pin)
        with self.assertRaisesRegex(c.CandidateError, 'architecture'): c.pe_check(pe(), 'arm64')

    def test_private_upgrade_exact_rollback_and_high_water(self):
        app = self.app()
        first, pin1 = self.bundle('one', '1.0.0', 1)
        second, pin2 = self.bundle('two', '1.1.0', 2)
        c.stage(first, pin1, app)
        with self.assertRaisesRegex(c.CandidateError, 'expectation'): c.stage(second, pin2, app, 'f' * 64)
        c.stage(second, pin2, app, pin1)
        for authorization in [None, 'f' * 64]:
            with self.assertRaisesRegex(c.CandidateError, 'downgrade'): c.stage(first, pin1, app, pin2, authorization)
        result = c.stage(first, pin1, app, pin2, pin1)
        self.assertTrue(result['rollback']); self.assertFalse(result['executed'])
        state = json.loads((app / 'state.json').read_text())
        self.assertEqual(state['max_sequence'], 2); self.assertEqual(state['max_version'], '1.1.0')
        self.assertEqual(c.stage(first, pin1, app, pin1)['duplicate'], True)
        with self.assertRaisesRegex(c.CandidateError, 'downgrade'): c.stage(second, pin2, app, pin1)

    def test_active_runtime_requires_exact_pin_and_does_not_change_state(self):
        app = self.app(); bundle, pin = self.bundle(runtime=True)
        c.stage(bundle, pin, app)
        before = (app / 'state.json').read_bytes()
        active = c.active_private(app, pin)
        self.assertEqual(active['executable'], 'bin/devicebridge.exe')
        self.assertEqual(active['active'], pin)
        self.assertEqual(active['arch'], 'amd64')
        self.assertFalse(active['executed']); self.assertFalse(active['customer_release_authorized'])
        with self.assertRaisesRegex(c.CandidateError, 'expectation'): c.active_private(app, 'f' * 64)
        self.assertEqual((app / 'state.json').read_bytes(), before)
        self.assertFalse((app / '.candidate-lock').exists())
        # Read-only active checks also work while the native launcher holds the
        # shared update lock; the mutating stage path still refuses that lock.
        with c.app_lock(app):
            self.assertEqual(c.active_private(app, pin), active)
            with self.assertRaises(FileExistsError): c.stage(bundle, pin, app, pin)

    def test_active_runtime_rejects_missing_binary_or_wrong_package(self):
        app = self.app(); bundle, pin = self.bundle()
        c.stage(bundle, pin, app)
        with self.assertRaisesRegex(c.CandidateError, 'foreground runtime'): c.active_private(app, pin)
        other, _ = self.bundle('misnamed-runtime', '1.1.0', 2, runtime=True)
        config = c.decode((other / 'metadata/build-config.json').read_bytes())
        config['binaries'][-1]['package'] = './cmd/broker-go'
        (other / 'metadata/build-config.json').write_bytes(c.canonical(config))
        (other / 'manifest.json').unlink(); (other / 'CHECKSUMS.sha256').unlink()
        other_pin = c.seal(other, config, 'a' * 40)
        c.stage(other, other_pin, app, pin)
        with self.assertRaisesRegex(c.CandidateError, 'foreground runtime'): c.active_private(app, other_pin)

    def test_active_runtime_missing_corrupt_or_tampered_state_stays_denied(self):
        app = self.app(); bundle, pin = self.bundle(runtime=True)
        c.stage(bundle, pin, app)
        state_file = app / 'state.json'; original = state_file.read_bytes()
        state_file.unlink()
        with self.assertRaises(OSError): c.active_private(app, pin)
        self.assertFalse(state_file.exists())
        for body in [b'{}\n', c.canonical(dict(c.decode(original), max_sequence=0)),
                     c.canonical(dict(c.decode(original), max_version='0.0.0'))]:
            state_file.write_bytes(body)
            with self.assertRaises(c.CandidateError): c.active_private(app, pin)
            self.assertEqual(state_file.read_bytes(), body)
        state_file.write_bytes(original)
        active_binary = app / 'versions' / pin / 'bin/devicebridge.exe'
        active_binary.write_bytes(active_binary.read_bytes() + b'changed')
        with self.assertRaisesRegex(c.CandidateError, 'digest or size'): c.active_private(app, pin)
        self.assertEqual(state_file.read_bytes(), original)

    def test_active_runtime_cli_returns_only_metadata_and_generic_failure(self):
        app = self.app(); bundle, pin = self.bundle(runtime=True)
        c.stage(bundle, pin, app)
        command = [sys.executable, '-I', str(Path(c.__file__)), 'active-private', '--app-root', str(app), '--manifest-sha256']
        success = subprocess.run(command + [pin], capture_output=True, timeout=10, check=False)
        self.assertEqual(success.returncode, 0); self.assertEqual(success.stderr, b'')
        self.assertEqual(json.loads(success.stdout)['active'], pin)
        failure = subprocess.run(command + ['f' * 64], capture_output=True, timeout=10, check=False)
        self.assertEqual(failure.returncode, 1); self.assertEqual(failure.stdout, b'')
        self.assertNotIn(str(self.root).encode(), success.stdout + failure.stderr)

    def test_default_config_packages_three_reviewed_entrypoints(self):
        config = c.config_check(c.decode(Path(c.__file__).with_name('candidate.json').read_bytes()))
        self.assertEqual(config['binaries'], [
            {'name': 'device-agent.exe', 'package': './cmd/device-agent'},
            {'name': 'devicectl.exe', 'package': './cmd/devicectl'},
            {'name': 'devicebridge.exe', 'package': './cmd/devicebridge'}])

    @unittest.skipIf(sys.platform == 'win32', 'portable platform-denial control only; native checks run separately')
    def test_local_ci_entrypoint_rejects_non_windows_before_side_effects(self):
        output = self.root / 'must-not-be-created'
        result = subprocess.run([sys.executable, '-I', check.__file__, '--repo', str(self.root),
            '--revision', 'a' * 40, '--output', str(output), '--go', 'must-not-run'],
            capture_output=True, timeout=10, check=False)
        self.assertEqual(result.returncode, 1); self.assertEqual(result.stderr, b'')
        body = json.loads(result.stdout)
        self.assertFalse(body['passed']); self.assertFalse(body['customer_release_authorized'])
        self.assertNotIn(str(self.root).encode(), result.stdout); self.assertFalse(output.exists())

    def test_runtime_bundle_cannot_omit_its_shared_verification_tools(self):
        bundle, _ = self.bundle(runtime=True)
        config = c.decode((bundle / 'metadata/build-config.json').read_bytes())
        (bundle / 'tools/release/WindowsCandidate.Common.ps1').unlink()
        (bundle / 'manifest.json').unlink(); (bundle / 'CHECKSUMS.sha256').unlink()
        pin = c.seal(bundle, config, 'a' * 40)
        with self.assertRaisesRegex(c.CandidateError, 'provenance or license notices missing'): c.verify(bundle, pin)

    def native_launcher(self, app, pin, config, *options):
        powershell = shutil.which('powershell')
        self.assertIsNotNone(powershell, 'native acceptance requires an already-approved Windows PowerShell')
        result = subprocess.run([powershell, '-NoProfile', '-NonInteractive', '-File',
            str(Path(c.__file__).with_name('Start-PrivateRuntime.ps1')), '-AppRoot', str(app),
            '-ManifestSHA256', pin, '-Config', str(config), '-CheckOnly', *options],
            capture_output=True, timeout=45, check=False)
        self.assertEqual(result.stderr, b'', 'native launcher emitted unexpected diagnostics')
        return result.returncode, json.loads(result.stdout)

    @unittest.skipUnless(sys.platform == 'win32', 'requires native Windows; no execution or signature claim on this host')
    def test_native_launcher_signed_default_and_explicit_unsigned_check(self):
        # Minimal PE headers are packaging fixtures, never executable programs.
        # CheckOnly must not report native runtime or protected-state acceptance.
        app = self.app(); bundle, pin = self.bundle(runtime=True)
        c.stage(bundle, pin, app)
        config = self.root / 'existing-private-config.json'; config.write_bytes(b'{}\n')
        state = (app / 'state.json').read_bytes()
        for options, category in [((), 'launch_policy'), (('-AllowedSignerSHA256', '0' * 64), 'signature')]:
            code, result = self.native_launcher(app, pin, config, *options)
            self.assertEqual(code, 1); self.assertFalse(result['passed'])
            self.assertEqual(result['error'], category + '_failed_or_blocked')
            self.assertFalse(result['candidate_process_started']); self.assertFalse(result['signature_verified'])
            self.assertFalse((app / '.candidate-lock').exists())
        code, result = self.native_launcher(app, pin, config, '-AllowUnsignedPrivateTest')
        self.assertEqual(code, 0); self.assertTrue(result['passed']); self.assertTrue(result['check_only'])
        self.assertTrue(result['unsigned_private_test']); self.assertFalse(result['signature_verified'])
        self.assertFalse(result['candidate_process_started']); self.assertFalse(result['customer_release_authorized'])
        self.assertEqual((app / 'state.json').read_bytes(), state)
        self.assertFalse((app / '.candidate-lock').exists())

    @unittest.skipUnless(sys.platform == 'win32', 'requires native Windows handle sharing and deletion semantics')
    def test_native_custody_prevents_replacement_and_keeps_unconfirmed_lock(self):
        app = self.app(); bundle, pin = self.bundle(runtime=True)
        c.stage(bundle, pin, app)
        state = (app / 'state.json').read_bytes()
        tool_copy = self.root / 'trusted-bootstrap'; tool_copy.mkdir()
        for name in ['WindowsCandidate.Common.ps1', 'candidate.py']:
            shutil.copyfile(Path(c.__file__).with_name(name), tool_copy / name)
        script = self.root / 'native-custody-test.ps1'
        script.write_text(r'''
param([string]$Common, [string]$App, [string]$Bundle, [string]$ManifestSHA256)
$ErrorActionPreference = 'Stop'
. $Common
function Expect-Denied([scriptblock]$Action) {
    $denied = $false
    try { & $Action } catch { $denied = $true }
    if (-not $denied) { throw 'native custody unexpectedly allowed mutation' }
}
$custody = New-CandidateCustody
$lock = $null
try {
    Expect-Denied { [IO.File]::WriteAllBytes($custody.Verifier, [byte[]](1, 2, 3)) }
    Expect-Denied { [IO.Directory]::Move((Split-Path $Common), (Split-Path $Common) + '-renamed') }
    $manifest = Get-PinnedCandidate $custody $Bundle $ManifestSHA256
    $binary = Join-Path $Bundle 'bin/devicebridge.exe'
    Expect-Denied { [IO.File]::WriteAllBytes($binary, [byte[]](1, 2, 3)) }
    Expect-Denied { [IO.File]::Move($binary, $binary + '.renamed') }
    Expect-Denied { [IO.File]::Delete((Join-Path $Bundle 'manifest.json')) }
    Expect-Denied { [IO.Directory]::Move($Bundle, $Bundle + '-renamed') }
    Assert-CandidateIntegrity $custody $Bundle $ManifestSHA256
    Hold-CandidateDirectoryChain $custody $App
    $insideConfig = Join-Path $App 'inside-config.json'
    $outsideConfig = Join-Path (Split-Path $App) 'outside-config.json'
    [IO.File]::WriteAllText($insideConfig, '{}')
    [IO.File]::WriteAllText($outsideConfig, '{}')
    Hold-CandidateFile $custody $insideConfig
    Hold-CandidateFile $custody $outsideConfig
    Expect-Denied { Assert-ConfigOutsideCandidateApp $custody $App $insideConfig }
    Assert-ConfigOutsideCandidateApp $custody $App $outsideConfig
    $lockPath = Join-Path $App '.candidate-lock'
    $lock = [DeviceBridgeCandidateFilePinV2]::CreateAppLock($lockPath)
    Expect-Denied { [IO.File]::Delete($lockPath) }
    Expect-Denied { Invoke-CandidateCheck $custody @('stage-private', '--bundle', $Bundle,
        '--manifest-sha256', $ManifestSHA256, '--app-root', $App, '--expected-current', $ManifestSHA256) }
    # An unconfirmed termination closes a handle without marking it complete.
    # The empty lock must remain and exclude the next launch/stage attempt.
    $lock.Dispose(); $lock = $null
    if (-not [IO.File]::Exists($lockPath)) { throw 'unconfirmed lock disappeared' }
    Expect-Denied { [DeviceBridgeCandidateFilePinV2]::CreateAppLock($lockPath) }
    # Only this no-child test removes its own deliberately retained lock.
    [IO.File]::Delete($lockPath)
    $lock = [DeviceBridgeCandidateFilePinV2]::CreateAppLock($lockPath)
    [DeviceBridgeCandidateFilePinV2]::CompleteAppLock($lock)
    $lock.Dispose(); $lock = $null
    if ([IO.File]::Exists($lockPath)) { throw 'confirmed lock was not removed' }
} finally {
    if ($null -ne $lock) { $lock.Dispose() }
    Close-CandidateCustody $custody
}
'NATIVE_CUSTODY_CHECKS_PASSED'
''', encoding='utf-8')
        powershell = shutil.which('powershell')
        self.assertIsNotNone(powershell, 'already-approved Windows PowerShell is required')
        result = subprocess.run([powershell, '-NoProfile', '-NonInteractive', '-File', str(script),
            '-Common', str(tool_copy / 'WindowsCandidate.Common.ps1'), '-App', str(app),
            '-Bundle', str(bundle), '-ManifestSHA256', pin], capture_output=True, timeout=45, check=False)
        self.assertEqual(result.returncode, 0, 'native custody checks failed or were blocked')
        self.assertEqual(result.stderr, b'')
        self.assertEqual(result.stdout.strip(), b'NATIVE_CUSTODY_CHECKS_PASSED')
        self.assertEqual((app / 'state.json').read_bytes(), state)
        self.assertFalse((app / '.candidate-lock').exists())

    @unittest.skipUnless(sys.platform == 'win32', 'requires native Windows launcher; never repairs lost state')
    def test_native_launcher_does_not_reset_state_or_run_unpinned_candidate(self):
        app = self.app(); bundle, pin = self.bundle(runtime=True)
        c.stage(bundle, pin, app)
        config = self.root / 'existing-private-config.json'; config.write_bytes(b'{}\n')
        for chosen_pin, chosen_config in [(pin, app / 'config.json'), ('f' * 64, config)]:
            code, result = self.native_launcher(app, chosen_pin, chosen_config, '-AllowUnsignedPrivateTest')
            self.assertEqual(code, 1); self.assertFalse(result['candidate_process_started'])
            self.assertFalse((app / '.candidate-lock').exists())
        code, result = self.native_launcher(Path(self.root.anchor), pin, config, '-AllowUnsignedPrivateTest')
        self.assertEqual(code, 1); self.assertEqual(result['error'], 'launch_policy_failed_or_blocked')
        (app / 'state.json').unlink()
        code, result = self.native_launcher(app, pin, config, '-AllowUnsignedPrivateTest')
        self.assertEqual(code, 1); self.assertFalse(result['candidate_process_started'])
        self.assertFalse((app / 'state.json').exists()); self.assertFalse((app / '.candidate-lock').exists())

    @unittest.skipUnless(sys.platform == 'win32', 'requires an actual Windows short-name alias; no policy changes')
    def test_native_config_short_alias_cannot_enter_app(self):
        import ctypes
        from ctypes import wintypes
        app = self.app(); bundle, pin = self.bundle(runtime=True)
        c.stage(bundle, pin, app)
        config = app / 'inside-config.json'; config.write_bytes(b'{}\n')
        get_short = ctypes.WinDLL('kernel32', use_last_error=True).GetShortPathNameW
        get_short.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
        get_short.restype = wintypes.DWORD
        buffer = ctypes.create_unicode_buffer(32768)
        count = get_short(str(app), buffer, len(buffer))
        self.assertTrue(0 < count < len(buffer), 'native short-name query failed or was blocked')
        if buffer.value.casefold() == str(app).casefold():
            self.skipTest('this filesystem exposes no distinct short-name alias; no filesystem policy changed')
        code, result = self.native_launcher(app, pin, Path(buffer.value) / config.name, '-AllowUnsignedPrivateTest')
        self.assertEqual(code, 1); self.assertEqual(result['error'], 'app_custody_failed_or_blocked')
        self.assertFalse(result['candidate_process_started']); self.assertFalse((app / '.candidate-lock').exists())

    def test_rollback_cannot_authorize_unknown_old_bundle(self):
        app = self.app()
        newer, newer_pin = self.bundle('newer', '2.0.0', 5)
        old, old_pin = self.bundle('unknown-old', '1.0.0', 1)
        c.stage(newer, newer_pin, app)
        with self.assertRaisesRegex(c.CandidateError, 'previously staged'): c.stage(old, old_pin, app, newer_pin, old_pin)

    def test_upgrade_cannot_change_active_architecture(self):
        app = self.app(); first, pin1 = self.bundle('one')
        second, _ = self.bundle('arm', '1.1.0', 2)
        config = c.decode((second / 'metadata/build-config.json').read_bytes())
        config['goarch'] = 'arm64'
        (second / 'metadata/build-config.json').write_bytes(c.canonical(config))
        body = bytearray(pe()); body[68:70] = (0xaa64).to_bytes(2, 'little')
        (second / 'bin/device-agent.exe').write_bytes(body)
        (second / 'manifest.json').unlink(); (second / 'CHECKSUMS.sha256').unlink()
        pin2 = c.seal(second, config, 'b' * 40)
        c.verify(second, pin2)
        c.stage(first, pin1, app)
        before = (app / 'state.json').read_bytes()
        with self.assertRaisesRegex(c.CandidateError, 'target differs'):
            c.stage(second, pin2, app, pin1)
        self.assertEqual((app / 'state.json').read_bytes(), before)

    def test_private_smoke_exercises_owned_crashes_and_keeps_release_denied(self):
        first, pin1 = self.bundle('one')
        second, pin2 = self.bundle('two', '1.1.0', 2)
        result = smoke.run(first, pin1, second, pin2, allow_unsigned_private_test=True)
        self.assertTrue(result['passed'])
        self.assertEqual(result['check_count'], 14)
        self.assertFalse(result['candidate_executables_run'])
        self.assertTrue(result['synthetic_state_only'])
        self.assertFalse(result['signed_installation_accepted'])
        self.assertFalse(result['customer_release_authorized'])
        for mode in ['during-copy', 'before-pointer', 'after-pointer']:
            self.assertIn('owned-child-recovery-' + mode, result['checks'])

    def test_private_smoke_rejects_missing_ack_pin_or_newer_version_before_staging(self):
        first, pin1 = self.bundle('one')
        second, pin2 = self.bundle('two', '1.1.0', 2)
        with mock.patch.object(smoke.tempfile, 'TemporaryDirectory', side_effect=AssertionError('unexpected staging')):
            for left, left_pin, right, right_pin, acknowledgement in [
                (first, pin1, second, pin2, False), (first, 'f' * 64, second, pin2, True),
                (first, pin1, first, pin1, True)]:
                with self.subTest(pin=left_pin, acknowledged=acknowledgement), self.assertRaises(smoke.c.CandidateError):
                    smoke.run(left, left_pin, right, right_pin, allow_unsigned_private_test=acknowledgement)
            if sys.platform != 'win32':
                with self.assertRaisesRegex(smoke.c.CandidateError, 'native Windows'):
                    smoke.run(first, pin1, second, pin2, allow_unsigned_private_test=True, require_native_windows=True)

    def test_private_smoke_keeps_fixed_combined_input_boundary(self):
        first, pin1 = self.bundle('one')
        second, pin2 = self.bundle('two', '1.1.0', 2)
        # Isolate only the byte-budget decision. Actual manifest verification
        # and owned staging/recovery have separate real-file coverage.
        class StagingReached(Exception):
            pass
        for total, accepted in [((64 << 20) + 1, True), (96 << 20, True), ((96 << 20) + 1, False)]:
            manifests = [c.verify(first, pin1), c.verify(second, pin2)]
            manifests[0]['files'] = [{'bytes': 32 << 20}]
            manifests[1]['files'] = [{'bytes': total - (32 << 20)}]
            with self.subTest(total=total), \
                    mock.patch.object(smoke.c, 'verify', side_effect=manifests), \
                    mock.patch.object(smoke.tempfile, 'TemporaryDirectory', side_effect=StagingReached) as staging:
                if accepted:
                    with self.assertRaises(StagingReached):
                        smoke.run(first, pin1, second, pin2, allow_unsigned_private_test=True)
                    staging.assert_called_once()
                else:
                    with self.assertRaisesRegex(smoke.c.CandidateError, 'input byte budget exceeded'):
                        smoke.run(first, pin1, second, pin2, allow_unsigned_private_test=True)
                    staging.assert_not_called()

    def test_private_smoke_failed_cli_omits_paths_and_fixture_contents(self):
        first, pin1 = self.bundle('one')
        second, pin2 = self.bundle('two', '1.1.0', 2)
        result = subprocess.run([sys.executable, str(Path(smoke.__file__)), '--initial-bundle', str(first),
            '--initial-manifest-sha256', pin1, '--update-bundle', str(second), '--update-manifest-sha256', pin2],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, b'')
        payload = json.loads(result.stdout)
        self.assertEqual(payload['error'], 'private_smoke_failed_or_blocked')
        self.assertFalse(payload['passed']); self.assertFalse(payload['customer_release_authorized'])
        self.assertNotIn(str(self.root).encode(), result.stdout)

    def test_private_smoke_recovery_refuses_unowned_or_unconfirmed_interruption(self):
        app = self.root / 'owned'; app.mkdir()
        owner = 'synthetic-smoke-owner'
        smoke.new_app(app, owner)
        first, pin1 = self.bundle('one')
        smoke.c.stage(first, pin1, app)
        before = (app / 'state.json').read_bytes()
        (app / '.candidate-lock').write_bytes(b'')
        for work, marker, child in [(self.root, owner, subprocess.CompletedProcess([], 0)),
            (self.root, 'different-owner', subprocess.CompletedProcess([], smoke.CRASH_EXIT)),
            (self.root / 'other', owner, subprocess.CompletedProcess([], smoke.CRASH_EXIT))]:
            with self.subTest(marker=marker), self.assertRaises(smoke.c.CandidateError):
                smoke.recover_owned_child(app, work, marker, child, before, before, 'f' * 64)
            self.assertTrue((app / '.candidate-lock').exists())
            self.assertEqual((app / 'state.json').read_bytes(), before)
        (app / 'state.json').write_bytes(b'{}\n')
        with self.assertRaisesRegex(smoke.c.CandidateError, 'unexpected authoritative state'):
            smoke.recover_owned_child(app, self.root, owner, subprocess.CompletedProcess([], smoke.CRASH_EXIT),
                                      before, before, 'f' * 64)
        self.assertTrue((app / '.candidate-lock').exists())
        self.assertEqual((app / 'state.json').read_bytes(), b'{}\n')

    def test_loss_corruption_and_current_tamper_do_not_reset_history(self):
        app = self.app(); first, pin1 = self.bundle('one'); second, pin2 = self.bundle('two', '1.1.0', 2)
        c.stage(first, pin1, app)
        (app / 'versions' / pin1 / 'bin/device-agent.exe').write_bytes(b'changed')
        with self.assertRaises(c.CandidateError): c.stage(second, pin2, app, pin1)
        self.assertEqual(json.loads((app / 'state.json').read_text())['active'], pin1)
        (app / 'state.json').unlink()
        with self.assertRaises(OSError): c.stage(second, pin2, app, pin1)
        with self.assertRaisesRegex(c.CandidateError, 'empty'): c.initialize_app(app)

    def test_lock_and_capacity_fail_closed(self):
        app = self.app(); first, pin1 = self.bundle()
        (app / '.candidate-lock').write_text('interrupted operation')
        with self.assertRaises(FileExistsError): c.stage(first, pin1, app)
        self.assertEqual(json.loads((app / 'state.json').read_text())['active'], None)
        (app / '.candidate-lock').unlink()
        previous = None
        for number in range(1, 9):
            bundle, pin = self.bundle('version' + str(number), '1.0.' + str(number), number)
            c.stage(bundle, pin, app, previous)
            previous = pin
        ninth, pin9 = self.bundle('ninth', '1.1.0', 9)
        with self.assertRaisesRegex(c.CandidateError, 'capacity'): c.stage(ninth, pin9, app, previous)

    def test_duplicate_json_and_unbounded_metadata_rejected(self):
        with self.assertRaisesRegex(c.CandidateError, 'duplicate'): c.decode(b'{"schema":1,"schema":2}')
        with self.assertRaisesRegex(c.CandidateError, 'bound'): c.decode(b' ' * 65537)

    def test_signing_copy_reseal_never_claims_signed_or_allows_metadata_changes(self):
        root, pin = self.bundle()
        # Synthetic appended bytes exercise resealing, not a real signature.
        (root / 'bin/device-agent.exe').write_bytes(pe() + b'synthetic unsigned append')
        output = self.root / 'resealed'
        result = c.reseal_private(root, pin, output)
        self.assertFalse(result['signature_verified']); self.assertFalse(result['customer_release_authorized'])
        c.verify(output, result['manifest_sha256'])
        with self.assertRaisesRegex(c.CandidateError, 'customer release'): c.verify(output, result['manifest_sha256'], customer_release=True)
        (root / 'metadata/go.mod').write_text('changed source dependencies')
        with self.assertRaisesRegex(c.CandidateError, 'digest or size'): c.reseal_private(root, pin, self.root / 'denied')


class WindowsOrderedPath(type(Path())):
    """Use Windows comparison on real local paths; do not simulate file I/O."""
    def __lt__(self, other):
        return PureWindowsPath(self.as_posix()) < PureWindowsPath(other.as_posix())


class PosixOrderedPath(type(Path())):
    def __lt__(self, other):
        return PurePosixPath(self.as_posix()) < PurePosixPath(other.as_posix())


class BuildReproducibilityTests(unittest.TestCase):
    """Real isolated git archives, synthetic Go output; no downloads/execution.

    The compiler seam isolates packaging from the toolchain. Actual Go builds
    and native Windows acceptance are separate recorded checks.
    """
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='devicebridge-release-repro-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / 'source'; self.repo.mkdir()
        self.git_env = os.environ.copy()
        self.git_env.update({'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_CONFIG_NOSYSTEM': '1'})
        self.git('init', '-q')
        self.git('config', 'core.autocrlf', 'false')
        self.git('config', 'core.eol', 'lf')
        self.sources = {'go.mod': b'module example.invalid/release-fixture\n\ngo 1.27\n',
                        'go.sum': b'fixture integrity record\n',
                        'cmd/device-agent/main.go': b'package main\n\nfunc main() {}\n',
                        'internal/fixture.go': b'package fixture\n'}
        for name, body in self.sources.items():
            c.put(self.repo, name, body)
        (self.repo / '.gitattributes').write_bytes(b'* text=auto\n')
        self.git('add', '.')
        self.git('-c', 'user.name=Release fixture', '-c', 'user.email=fixture@example.invalid',
                 '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Synthetic packaging input')
        self.commit = self.git('rev-parse', 'HEAD').decode().strip()
        self.config = self.root / 'candidate.json'
        self.config.write_bytes(c.canonical({'schema': 1, 'version': '1.0.0', 'sequence': 1,
            'go_version': 'go1.27.4', 'goarch': 'amd64',
            'binaries': [{'name': 'device-agent.exe', 'package': './cmd/device-agent'}]}))
        self.module = self.root / 'module'; self.module.mkdir()
        for notice in ['LICENSE-MIT', 'license-apache']:
            (self.module / notice).write_bytes(b'Synthetic notice fixture, not third-party code.\n')
        self.goroot = self.root / 'go'; self.goroot.mkdir()
        (self.goroot / 'LICENSE').write_bytes(b'Synthetic Go notice fixture.\n')
        self.original_command = c.command
        self.archived_sources = []

    def git(self, *args):
        return subprocess.run(['git', *args], cwd=self.repo, env=self.git_env, check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10).stdout

    def local_command(self, args, cwd, env=None):
        if args[0] == 'git':
            return self.original_command(args, cwd, self.git_env)
        self.assertEqual(args[0], 'synthetic-go')
        if args[1:] == ['env', 'GOVERSION']: return b'go1.27.4\n'
        if args[1:] == ['env', 'GOROOT']: return str(self.goroot).encode() + b'\n'
        if args[1:] == ['mod', 'verify']: return b'all modules verified\n'
        if args[1] == 'build':
            self.archived_sources.append({name: (Path(cwd) / name).read_bytes() for name in self.sources})
            Path(args[args.index('-o') + 1]).write_bytes(pe())
            return b''
        if args[1] == 'list' and '-deps' in args:
            return b'example.invalid/release-fixture\nexample.invalid/dependency\n'
        if args[1:4] == ['list', '-m', '-json']:
            return c.canonical({'Main': True}) + c.canonical({'Path': 'example.invalid/dependency',
                'Version': 'v1.0.0', 'Sum': 'h1:' + 'A' * 43 + '=', 'GoModSum': 'h1:' + 'B' * 43 + '=',
                'Dir': str(self.module)})
        self.fail('unexpected synthetic compiler command')

    def build(self, label, path_order=None):
        native_rglob, native_iterdir = Path.rglob, Path.iterdir
        def rglob(root, pattern):
            return (path_order(path) for path in native_rglob(root, pattern))
        def iterdir(root):
            return (path_order(path) for path in native_iterdir(root))
        with mock.patch.object(c, 'command', side_effect=self.local_command):
            with c.contextlib.ExitStack() as patches:
                if path_order is not None:
                    patches.enter_context(mock.patch.object(Path, 'rglob', rglob))
                    patches.enter_context(mock.patch.object(Path, 'iterdir', iterdir))
                output = self.root / label
                result = c.build(self.repo, self.commit, self.config, output, 'synthetic-go')
        return output, result

    def test_source_archive_ignores_checkout_line_ending_settings(self):
        _, reference = self.build('reference')
        self.assertEqual(self.archived_sources[-1], self.sources)
        for autocrlf in ['true', 'false']:
            with self.subTest(autocrlf=autocrlf, eol='crlf'):
                self.git('config', 'core.autocrlf', autocrlf)
                self.git('config', 'core.eol', 'crlf')
                output, result = self.build('host-' + autocrlf)
                self.assertEqual(self.archived_sources[-1], self.sources)
                for name in ['go.mod', 'go.sum']:
                    self.assertEqual((output / 'metadata' / name).read_bytes(), self.sources[name])
                self.assertEqual(result, reference)

    def test_bundle_bytes_ignore_windows_path_comparison(self):
        native, native_result = self.build('posix-order', path_order=PosixOrderedPath)
        simulated, simulated_result = self.build('windows-order', path_order=WindowsOrderedPath)
        for name in ['metadata/dependencies.json', 'manifest.json', 'CHECKSUMS.sha256']:
            with self.subTest(artifact=name):
                self.assertEqual(c.digest((native / name).read_bytes()), c.digest((simulated / name).read_bytes()))
        with self.subTest(artifact='candidate.zip'):
            self.assertEqual(native_result['archive_sha256'], simulated_result['archive_sha256'])

    def test_runtime_bundle_tools_come_from_pinned_commit_not_working_tree(self):
        config = c.decode(self.config.read_bytes())
        config['binaries'].append({'name': 'devicebridge.exe', 'package': './cmd/devicebridge'})
        self.config.write_bytes(c.canonical(config))
        for name in c.RUNTIME_TOOLS:
            source = 'scripts/release/' + name
            self.sources[source] = Path(c.__file__).with_name(name).read_bytes()
            c.put(self.repo, source, self.sources[source])
        c.put(self.repo, 'cmd/devicebridge/main.go', b'package main\nfunc main() {}\n')
        self.git('add', '.')
        self.git('-c', 'user.name=Release fixture', '-c', 'user.email=fixture@example.invalid',
                 '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Synthetic runtime packaging input')
        self.commit = self.git('rev-parse', 'HEAD').decode().strip()
        # The uncommitted helper must not enter the manifest or staged app.
        (self.repo / 'scripts/release/WindowsCandidate.Common.ps1').write_bytes(b'UNTRUSTED WORKING TREE CHANGE\n')
        output, result = self.build('runtime-tools')
        c.verify(output, result['manifest_sha256'])
        for name in c.RUNTIME_TOOLS:
            self.assertEqual((output / 'tools/release' / name).read_bytes(), self.sources['scripts/release/' + name])

    def test_local_ci_source_gate_rejects_wrong_or_dirty_commit(self):
        self.assertEqual(check.verified_source(self.repo, self.commit), self.repo)
        with self.assertRaisesRegex(check.c.CandidateError, 'explicit pin'):
            check.verified_source(self.repo, 'f' * 40)
        (self.repo / 'go.mod').write_bytes(self.sources['go.mod'] + b'// changed\n')
        with self.assertRaisesRegex(check.c.CandidateError, 'clean'):
            check.verified_source(self.repo, self.commit)

    def test_local_ci_source_gate_ignores_ambient_git_worktree(self):
        shadow = self.root / 'other-clean-worktree'
        self.git('worktree', 'add', '--detach', str(shadow), self.commit)
        git_dir = self.git('-C', str(shadow), 'rev-parse', '--absolute-git-dir').decode().strip()
        (self.repo / 'go.mod').write_bytes(self.sources['go.mod'] + b'// changed real source\n')
        # Both worktrees share the exact commit; ambient Git variables must not
        # make the clean one vouch for the dirty directory used by Go/Python.
        with mock.patch.dict(os.environ, {'GIT_DIR': git_dir, 'GIT_WORK_TREE': str(shadow)}):
            with self.assertRaisesRegex(check.c.CandidateError, 'clean'):
                check.verified_source(self.repo, self.commit)

    def test_local_ci_cannot_use_an_outside_tool_copy_to_vouch_for_source(self):
        output = self.root / 'must-not-be-created'
        # Only the platform selector is substituted: this exercises real Git
        # provenance checks and must stop before any Go or native command.
        with mock.patch.object(check.sys, 'platform', 'win32'):
            with self.assertRaisesRegex(check.c.CandidateError, 'bootstrap tools differ'):
                check.run(self.repo, self.commit, output, 'must-not-run')
        self.assertFalse(output.exists())

    def test_native_test_snapshot_excludes_hidden_edits_and_ignored_inputs(self):
        (self.repo / '.git/info/exclude').write_text('ignored-test.go\n')
        (self.repo / 'ignored-test.go').write_text('package injected\n')
        for flag in ['--assume-unchanged', '--skip-worktree']:
            with self.subTest(flag=flag):
                self.git('update-index', flag, 'go.mod')
                (self.repo / 'go.mod').write_bytes(b'module hidden-change\n')
                # Ordinary clean status alone accepts deliberately hidden inputs.
                self.assertEqual(check.verified_source(self.repo, self.commit), self.repo)
                snapshot = self.root / ('verified-snapshot-' + flag[2:])
                result = c.source_snapshot(self.repo, self.commit, snapshot)
                self.assertTrue(result['git_blob_bytes_verified'])
                self.assertEqual((snapshot / 'go.mod').read_bytes(), self.sources['go.mod'])
                self.assertFalse((snapshot / 'ignored-test.go').exists())
                self.assertFalse((snapshot / '.git').exists())
                self.git('update-index', '--no-assume-unchanged', '--no-skip-worktree', 'go.mod')
                (self.repo / 'go.mod').write_bytes(self.sources['go.mod'])

    def test_native_test_snapshot_rejects_archive_transform_or_omission(self):
        for attribute in ['go.mod text eol=crlf\n', 'go.mod export-ignore\n']:
            with self.subTest(attribute=attribute):
                (self.repo / '.git/info/attributes').write_text(attribute)
                snapshot = self.root / 'denied-snapshot'
                with self.assertRaisesRegex(c.CandidateError, 'pinned Git blob'):
                    c.source_snapshot(self.repo, self.commit, snapshot)
                self.assertFalse(snapshot.exists())

    def test_native_test_snapshot_rejects_windows_case_alias_prefixes(self):
        # Construct real Git trees without trying to create colliding Windows
        # paths. Only checkout-status preflight is replaced for these detached
        # fixture commits; inventory/archive/object reads remain real Git.
        blob = self.git('hash-object', '-w', 'go.mod').decode().strip()
        for index, names in enumerate([['X.go', 'x.go'], ['A/x.go', 'a/y.go'], ['X', 'x/y.go']]):
            env = dict(self.git_env, GIT_INDEX_FILE=str(self.root / ('index-' + str(index))))
            def object_git(*args):
                return subprocess.run(['git', '-c', 'core.ignorecase=false', *args], cwd=self.repo,
                    env=env, capture_output=True, timeout=10, check=True).stdout.decode().strip()
            object_git('read-tree', '--empty')
            for name in names: object_git('update-index', '--add', '--cacheinfo', '100644', blob, name)
            tree = object_git('write-tree')
            commit = object_git('-c', 'user.name=Release fixture', '-c', 'user.email=fixture@example.invalid',
                '-c', 'commit.gpgsign=false', 'commit-tree', tree, '-m', 'Synthetic Windows case collision')
            output = self.root / ('case-snapshot-' + str(index))
            with self.subTest(names=names), mock.patch.object(c, 'verified_source', return_value=self.repo):
                with self.assertRaisesRegex(c.CandidateError, 'Windows case aliases'):
                    c.source_snapshot(self.repo, commit, output)
            self.assertFalse(output.exists())

    def native_check_source(self):
        for name in ['candidate.py', 'check_private_release.py']:
            c.put(self.repo, 'scripts/release/' + name, Path(c.__file__).with_name(name).read_bytes())
        c.put(self.repo, 'scripts/release/candidate.json', self.config.read_bytes())
        self.git('add', '.')
        self.git('-c', 'user.name=Release fixture', '-c', 'user.email=fixture@example.invalid',
                 '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Synthetic native-check metadata fixture')
        self.commit = self.git('rev-parse', 'HEAD').decode().strip()

    def test_local_ci_go_json_gate_requires_named_passes_and_redacts_receipt(self):
        self.native_check_source()
        real_run = subprocess.run
        cases = [('valid', native_go_json(), True),
                 ('missing', native_go_json({NATIVE_REQUIRED_CASES[0]: None}), False),
                 ('skipped', native_go_json({NATIVE_REQUIRED_CASES[0]: 'skip'}), False),
                 ('no-tests', native_go_json({key: None for key in NATIVE_REQUIRED_CASES}), False),
                 ('malformed', b'PRIVATE_DIAGNOSTIC\n', False)]
        for label, stream, accepted in cases:
            def guarded_run(args, **kwargs):
                if args[0] != 'synthetic-go': return real_run(args, **kwargs)
                if args[1] == 'env':
                    return subprocess.CompletedProcess(args, 0, json.dumps({'GOVERSION': 'go1.27.4',
                        'GOHOSTOS': 'windows', 'GOHOSTARCH': 'amd64'}).encode(), b'')
                if args[1:3] == ['mod', 'verify']: return subprocess.CompletedProcess(args, 0, b'', b'')
                if args[1] == 'test':
                    self.assertIn('-json', args)
                    return subprocess.CompletedProcess(args, 0, stream, b'PRIVATE_STDERR')
                # A later deliberate failure proves the valid test gate passed;
                # no real vet, build, candidate launch or Windows operation runs.
                self.assertTrue(accepted)
                self.assertEqual(args[1], 'vet')
                return subprocess.CompletedProcess(args, 9, b'PRIVATE_DIAGNOSTIC', b'')
            output = self.root / ('metadata-' + label)
            with self.subTest(case=label), mock.patch.object(check.sys, 'platform', 'win32'), \
                    mock.patch.object(subprocess, 'run', side_effect=guarded_run):
                with self.assertRaises(check.CheckFailure) as caught:
                    check.run(self.repo, self.commit, output, 'synthetic-go')
            result = caught.exception.result
            self.assertEqual(result['failed_phase'], 'native-go-vet' if accepted else 'native-go-tests')
            record = next(item for item in result['checks'] if item['check'] == 'native-go-tests')
            self.assertEqual(record['status'], 'passed' if accepted else 'failed')
            if label != 'malformed':
                self.assertEqual(record['go_tests']['required_tests_passed'], accepted)
            else:
                self.assertFalse(record['go_test_metadata_valid'])
            for private in ['PRIVATE_', 'Users', 'Output', 'Path']:
                self.assertNotIn(private, json.dumps(result))
            self.assertEqual(c.decode((output / 'CHECK-RESULT.json').read_bytes()), result)

    def test_local_ci_failure_receipt_keeps_phase_exit_or_timeout_without_logs(self):
        self.native_check_source()
        real_run = subprocess.run
        for timeout in [False, True]:
            def guarded_run(args, **kwargs):
                if args[0] != 'synthetic-go': return real_run(args, **kwargs)
                if args[1] == 'env':
                    return subprocess.CompletedProcess(args, 0, json.dumps({'GOVERSION': 'go1.27.4',
                        'GOHOSTOS': 'windows', 'GOHOSTARCH': 'amd64'}).encode(), b'')
                if args[1:3] == ['mod', 'verify']: return subprocess.CompletedProcess(args, 0, b'', b'')
                self.assertEqual(args[1], 'test')
                if timeout: raise subprocess.TimeoutExpired(args, 1, output=b'PRIVATE_DIAGNOSTIC')
                return subprocess.CompletedProcess(args, 7, b'PRIVATE_DIAGNOSTIC', b'PRIVATE_DIAGNOSTIC')
            output = self.root / ('timeout-output' if timeout else 'failed-output')
            # Native selection and compiler responses are deliberate negative
            # fixtures. No Windows command, Go test, candidate or network runs.
            with mock.patch.object(check.sys, 'platform', 'win32'), mock.patch.object(subprocess, 'run', side_effect=guarded_run):
                with self.assertRaises(check.CheckFailure) as caught:
                    check.run(self.repo, self.commit, output, 'synthetic-go')
            result = caught.exception.result
            self.assertFalse(result['passed']); self.assertEqual(result['failed_phase'], 'native-go-tests')
            self.assertEqual(result['checks'][-1]['status'], 'timeout' if timeout else 'failed')
            if not timeout: self.assertEqual(result['checks'][-1]['exit_code'], 7)
            self.assertNotIn('PRIVATE_DIAGNOSTIC', json.dumps(result))
            self.assertEqual(c.decode((output / 'CHECK-RESULT.json').read_bytes()), result)


if __name__ == '__main__':
    unittest.main()
