#!/usr/bin/env python3
"""Offline build-helper/fake tests. Never invokes a native TL compiler."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from build_contract import BUILD_SOURCES, source_bytes, source_stream

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


class BuildContract(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='fetch-live-build-contract-')
        self.addCleanup(self.temp.cleanup)
        self.d = Path(self.temp.name)
        self.repo = self.d / 'repo space;literal$(no-command)'
        self.repo.mkdir()
        self.compiler = self.d / 'compiler space;literal$(no-command)'
        self.compiler.write_text('#!' + sys.executable + '\nimport runpy,sys\n'
                                 'sys.argv.insert(1,"tlc-fixture")\nrunpy.run_path(' +
                                 repr(str(HERE / 'fake.py')) + ',run_name="__main__")\n')
        self.compiler.chmod(0o755)
        self.env = os.environ.copy()
        self.env.update(FL_DIR=str(self.d), FL_CASE='{}', FETCH_LIVE_ROOT=str(self.repo),
                        FL_BUILD_EXPECT='stdin', TL0C=str(self.compiler))
        self.env.pop('TLC', None)
        self.env['FL_ENV_EXPECT'] = json.dumps({k: (hashlib.sha256(self.env[k].encode()).hexdigest()
            if k in self.env else None) for k in ['SHIPPY_REMOTE', 'CARGO_BUILD_RUSTC_WRAPPER', 'RUSTC_WRAPPER', 'TLC', 'TL0C']})
        for relative in set(x for files in BUILD_SOURCES.values() for x in files):
            path = self.repo / 'src-tl' / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(source_bytes(relative))

    def helper(self, role):
        output = self.d / role
        files = [str(self.repo / 'src-tl' / x) for x in BUILD_SOURCES[role]]
        result = subprocess.run(['/usr/bin/env', 'TL0C=' + str(self.compiler), '/bin/sh',
            str(ROOT / 'scripts/build0.sh'), '-o', str(output), *files],
            env=self.env, capture_output=True, timeout=10)
        return result, output

    def test_helper_frames_both_roles_and_publishes_executable(self):
        for role, sources in BUILD_SOURCES.items():
            with self.subTest(role=role):
                result, output = self.helper(role)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, b'')
                self.assertEqual(output.read_bytes(), b'fixture artifact\n')
                self.assertTrue(output.stat().st_mode & 0o111)
                self.assertEqual(list(self.d.glob(role + '.tmp.*')), [])
        events = [json.loads(x) for x in (self.d / 'events').read_text().splitlines()]
        self.assertEqual(events, [{'kind': 'build', 'output': role,
            'sources': [Path(x).name for x in sources]} for role, sources in BUILD_SOURCES.items()])

    def test_legacy_frontend_contract_both_roles_and_unchanged_compiler_env(self):
        env = self.env.copy()
        # Both variables set: TLC is a file-list frontend, TL0C remains
        # inherited for that frontend to use. No reinterpretation/fallback.
        env.update(TLC=str(self.compiler), FL_BUILD_EXPECT='legacy')
        env['FL_ENV_EXPECT'] = json.dumps({k: (hashlib.sha256(env[k].encode()).hexdigest()
            if k in env else None) for k in ['SHIPPY_REMOTE', 'CARGO_BUILD_RUSTC_WRAPPER', 'RUSTC_WRAPPER', 'TLC', 'TL0C']})
        for role, sources in BUILD_SOURCES.items():
            output = self.d / role
            files = [str(self.repo / 'src-tl' / x) for x in sources]
            result = subprocess.run([str(self.compiler), 'build0', *files, '-o', str(output)],
                                    env=env, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, b'')
            self.assertEqual(output.read_bytes(), b'fixture artifact\n')
            self.assertTrue(output.stat().st_mode & 0o111)

    def test_legacy_rejects_stdin_protocol_and_reordered_file_arguments(self):
        env = self.env.copy()
        env['FL_BUILD_EXPECT'] = 'legacy'
        files = [str(self.repo / 'src-tl' / x) for x in reversed(BUILD_SOURCES['grind'])]
        for args, payload in [(['build0'], source_stream(BUILD_SOURCES['grind'])),
                              (['build0', *files, '-o', str(self.d / 'grind')], b'')]:
            result = subprocess.run([str(self.compiler), *args], input=payload,
                                    env=env, capture_output=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b'')

    def test_fake_rejects_unframed_or_reordered_stdin_and_extra_argv(self):
        sources = BUILD_SOURCES['grind']
        for args, payload in [(['build0'], source_stream(sources).replace(b'\x1c', b'')),
                              (['build0'], source_stream(list(reversed(sources)))),
                              (['build0', '-o', 'grind'], source_stream(sources))]:
            result = subprocess.run([str(self.compiler), *args], input=payload,
                                    env=self.env, capture_output=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b'')

    def test_rejected_source_keeps_prior_artifact_and_removes_stage(self):
        (self.repo / 'src-tl/rt.tl').write_text('wrong stream\n')
        output = self.d / 'grind'
        output.write_bytes(b'prior artifact')
        result, output = self.helper('grind')
        self.assertEqual(result.returncode, 1)
        self.assertIn(b'rejected', result.stderr)
        self.assertEqual(output.read_bytes(), b'prior artifact')
        self.assertEqual(list(self.d.glob('grind.tmp.*')), [])


if __name__ == '__main__':
    unittest.main()
