#!/usr/bin/env python3
"""FAKE compiler/bootstrap contract only. Never invokes a TL compiler/network."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PORT_SOURCES = ['rt.tl', 'sys.tl', 'fetch_live/config.tl', 'fetch_live/bytes.tl', 'fetch_live/linux.tl',
                'fetch_live/live.tl', 'drivers/fetch_live.tl']


class Bootstrap(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='fetch-live-bootstrap-')
        self.addCleanup(self.temp.cleanup)
        self.d = Path(self.temp.name)
        self.repo = self.d / 'repo space;literal$(no-command)'
        self.cwd = self.d / 'caller space;literal$(no-command)'
        self.cwd.mkdir()
        for relative in ['scripts/node-follow/fetch-live.sh', 'build-fetch-live.sh',
                         'scripts/build0.sh']:
            dest = self.repo / relative
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, dest)
        for relative in PORT_SOURCES:
            dest = self.repo / 'src-tl' / relative
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text('// fixture ' + relative + '\n')
        payload = ('#!' + sys.executable + '\nimport os,json,hashlib\n'
            'for k,v in json.loads(os.environ["FL_ENV_EXPECT"]).items():\n'
            ' assert (hashlib.sha256(os.environ[k].encode()).hexdigest() if k in os.environ else None)==v\n'
            'print(json.dumps({"args":__import__("sys").argv[1:],"root":os.environ["FETCH_LIVE_ROOT"],'
            '"cwd":os.getcwd(),"pid":os.getpid()}))\n')
        self.compiler = self.repo / 'seed/tlc'
        self.compiler.parent.mkdir()
        self.compiler.write_text('#!' + sys.executable + '\nimport os,sys\n'
            'assert sys.argv[1:]==["build0"]\n'
            'data=sys.stdin.buffer.read()\n'
            'from pathlib import Path\n'
            'root=Path(os.environ["FL_FIXTURE_ROOT"])\n'
            'assert data==b"".join((root/"src-tl"/p).read_bytes()+b"\\n\\x1c" for p in ' + repr(PORT_SOURCES) + ')\n'
            'with open(os.environ["FL_BUILDS"],"a") as f: f.write("build\\n")\n'
            'sys.stdout.buffer.write(' + repr(payload.encode()) + ')\n')
        self.compiler.chmod(0o755)
        self.env = os.environ.copy()
        self.env.pop('TL0C', None)
        self.env.update(FL_BUILDS=str(self.d / 'builds'), FL_FIXTURE_ROOT=str(self.repo), FETCH_LIVE_ROOT='/stale/root')
        self.env['FL_ENV_EXPECT'] = json.dumps({k: (hashlib.sha256(self.env[k].encode()).hexdigest()
            if k in self.env else None) for k in ['SHIPPY_REMOTE', 'CARGO_BUILD_RUSTC_WRAPPER', 'RUSTC_WRAPPER']})

    def run_bootstrap(self, success=True):
        self.env['FL_ENV_EXPECT'] = json.dumps({k: (hashlib.sha256(self.env[k].encode()).hexdigest()
            if k in self.env else None) for k in ['SHIPPY_REMOTE', 'CARGO_BUILD_RUSTC_WRAPPER', 'RUSTC_WRAPPER', 'TLC', 'TL0C']})
        args = ['https://fixture.invalid/rpc?a=one two;$(no-command)', 'head', '2']
        process = subprocess.Popen(['/bin/sh', str(self.repo / 'scripts/node-follow/fetch-live.sh'), *args],
            cwd=self.cwd, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = process.communicate(timeout=10)
        if success:
            self.assertEqual(process.returncode, 0, err)
            self.assertEqual(err, b'')
            self.assertEqual(json.loads(out), {'args': args, 'root': str(self.repo),
                                            'cwd': str(self.cwd), 'pid': process.pid})
        else:
            self.assertNotEqual(process.returncode, 0)
            self.assertEqual(out, b'')
        self.assertEqual(list((self.repo / 'target/fetch-live').glob('.build.*')), [])

    def test_cold_warm_dirty_source_and_compiler_cache(self):
        self.run_bootstrap()
        self.run_bootstrap()
        self.assertEqual((self.d / 'builds').read_text().splitlines(), ['build'])
        with (self.repo / 'src-tl/fetch_live/live.tl').open('a') as f:
            f.write('// changed without git or timestamps\n')
        self.run_bootstrap()
        with (self.repo / 'src-tl/fetch_live/bytes.tl').open('a') as f:
            f.write('// kernel changed\n')
        self.run_bootstrap()
        with self.compiler.open('a') as f:
            f.write('# compiler changed\n')
        self.run_bootstrap()
        self.assertEqual(len((self.d / 'builds').read_text().splitlines()), 4)

    def test_failed_rebuild_never_reuses_old_binary(self):
        self.run_bootstrap()
        self.compiler.write_text('#!/bin/sh\ncat >/dev/null\nexit 9\n')
        self.run_bootstrap(success=False)

    def test_explicit_compiler_with_spaces(self):
        other = self.cwd / 'compiler space;literal$(no-command)'
        shutil.copyfile(self.compiler, other)
        other.chmod(0o755)
        self.env['TL0C'] = str(other)
        self.run_bootstrap()


if __name__ == '__main__':
    unittest.main()
