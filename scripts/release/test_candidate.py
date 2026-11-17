import importlib.util
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location('candidate', Path(__file__).with_name('candidate.py'))
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)


def pe():
    body = bytearray(128)
    body[:2] = b'MZ'; body[60:64] = (64).to_bytes(4, 'little')
    body[64:70] = b'PE\0\0\x64\x86'
    return bytes(body)


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='devicebridge-release-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def bundle(self, name='candidate', version='1.0.0', sequence=1):
        root = self.root / name; root.mkdir()
        config = {'schema': 1, 'version': version, 'sequence': sequence,
                  'go_version': 'go1.25.14', 'goarch': 'amd64',
                  'binaries': [{'name': 'device-agent.exe', 'package': './cmd/device-agent'}]}
        c.put(root, 'bin/device-agent.exe', pe())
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

    def test_rollback_cannot_authorize_unknown_old_bundle(self):
        app = self.app()
        newer, newer_pin = self.bundle('newer', '2.0.0', 5)
        old, old_pin = self.bundle('unknown-old', '1.0.0', 1)
        c.stage(newer, newer_pin, app)
        with self.assertRaisesRegex(c.CandidateError, 'previously staged'): c.stage(old, old_pin, app, newer_pin, old_pin)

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


if __name__ == '__main__':
    unittest.main()
