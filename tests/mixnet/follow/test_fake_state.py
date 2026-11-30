#!/usr/bin/python3
"""Offline regression: concurrent stateless helpers must not read follower state."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class FakeStateTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='mf-state-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'helpers').mkdir()
        for name in ('jq', 'genesis', 'fetch', 'build', 'follower'):
            shutil.copyfile(Path(__file__).with_name('fake.py'), self.root / 'helpers' / name)
        (self.root / 'case.json').write_text(json.dumps({'statuses': [3, 4]}))
        self.statepath = self.root / 'state.json'
        self.env = dict(os.environ, MF_FIXTURE=str(self.root))

    def helper(self, name, *args):
        return subprocess.run([sys.executable, '-B', str(self.root / 'helpers' / name), *args],
                              env=self.env, input=b'stream\n', capture_output=True, timeout=5)

    def test_stateless_helpers_ignore_incomplete_state(self):
        # Deterministically expose the exact write_text truncation window. No
        # sleeps or races are needed: stateless helpers must never read it.
        for invalid in ('', '{"followers":'):
            self.statepath.write_text(invalid)
            for name, args in (
                ('jq', ('-r', '.config.epochLength')),
                ('genesis', ()),
                ('fetch', ('http://good', '1', '1')),
                ('build', ('compiler', str(self.root / 'built-follower'))),
            ):
                with self.subTest(state=invalid, helper=name):
                    proc = self.helper(name, *args)
                    self.assertEqual(proc.returncode, 0, proc.stderr.decode())
                    self.assertEqual(proc.stderr, b'')
                    self.assertEqual(self.statepath.read_text(), invalid)

    def test_follower_preserves_counter_and_other_state(self):
        self.statepath.write_text(json.dumps({'followers': 0, 'retained': 'unchanged'}))
        for index, status in enumerate((3, 4)):
            proc = self.helper('follower')
            self.assertEqual(proc.returncode, status, proc.stderr.decode())
            self.assertEqual((self.root / ('stream-' + str(index))).read_bytes(), b'stream\n')
            self.assertEqual(json.loads(self.statepath.read_text()),
                             {'followers': index + 1, 'retained': 'unchanged'})

    def test_follower_rejects_malformed_state_without_reset(self):
        for invalid in ('', '{"followers":'):
            with self.subTest(state=invalid):
                self.statepath.write_text(invalid)
                proc = self.helper('follower')
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(b'JSONDecodeError', proc.stderr)
                self.assertEqual(self.statepath.read_text(), invalid)
                self.assertEqual(list(self.root.glob('stream-*')), [])


if __name__ == '__main__':
    unittest.main()
