#!/usr/bin/python3
"""Static/mock build contract only. Never invokes seed/tlc or native code."""
import ast
import json
import os
import re
import shlex
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCES = ['rt.tl', 'sys.tl', 'fetch_live/bytes.tl', 'mixnet_follow/checked.tl',
           'mixnet_follow/process.tl', 'mixnet_follow/follow.tl', 'drivers/mixnet_follow.tl']


def composition_contract():
    # Static only: do not execute the inactive gate or invoke a TL compiler.
    canonical = 'src-tl/fetch_live/bytes.tl'
    assert SOURCES.count('fetch_live/bytes.tl') == 1
    assert not (ROOT / 'src-tl/mixnet_follow/bytes.tl').exists()
    for name in ['build-mixnet-follow.sh', 'scripts/mixnet/tl-follow.sh']:
        script = (ROOT / name).read_text()
        assert script.count(canonical) == 1, name
        assert 'mixnet_follow/bytes.tl' not in script, name
    gate = (HERE / 'run.sh').read_text()
    common = shlex.split(re.search(r"^S='([^']+)'$", gate, re.M)[1])
    production = shlex.split(re.search(r'^P="\$S ([^"]+)"$', gate, re.M)[1])
    edges = shlex.split(re.search(r'^E="\$S ([^"]+)"$', gate, re.M)[1])
    assert common + production == ['src-tl/' + s for s in SOURCES]
    assert common + edges == common + ['tests/mixnet/follow/edges.tl']
    helper_names = re.findall(r'\bfn\s+(flb_\w+)\s*\(', (ROOT / canonical).read_text())
    for label, files in [('production', common + production), ('edges', common + edges)]:
        assert files.count(canonical) == 1, label
        text = '\n'.join((ROOT / f).read_text() for f in files)
        names = re.findall(r'\bfn\s+(\w+)\s*\(', text)
        assert all(names.count(n) == 1 for n in helper_names), label
        assert len(re.findall(r'\bconst FL_STR\s*=', text)) == 1, label
    assert 'const MF_CAP = FL_STR;' in (ROOT / 'src-tl/mixnet_follow/checked.tl').read_text()
    local = (HERE / 'native-gate.sh').read_text()
    ci = (ROOT / 'tests/node/mixnet_follow/run.sh').read_text()
    dispatch = (ROOT / 'scripts/test.sh').read_text()
    assert 'MF_ROOT_GO' in local and 'tests/mixnet/follow/run.sh' in local
    assert 'tests/mixnet/follow/run.sh' in ci and 'MF_ROOT_GO=' not in ci
    assert 'timeout --signal=TERM --kill-after=5s 180s' in ci
    assert 'par|mixnet|mixnet_follow|paths|' in dispatch
    assert 'mempool mixnet mixnet_follow par ' in dispatch
    assert 'mixnet_follow) set -- sh tests/node/mixnet_follow/run.sh "$TL0C" ;;' in dispatch
    print('static-composition PASS canonical once; unique helpers/FL_STR; shared CI/local body; shard2 raw compiler dispatch')


def main():
    composition_contract()
    scratch = ROOT / 'target/mixnet-follow-tests'
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='mf-bootstrap-mock-', dir=scratch) as td:
        root = Path(td) / 'fixture root'
        for f in ['build-mixnet-follow.sh', 'scripts/build0.sh', 'scripts/mixnet/tl-follow.sh',
                  *['src-tl/' + s for s in SOURCES]]:
            out = root / f
            out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / f, out)
        # Explicit stand-in validates real build0 argv/framing, emits a shell
        # sentinel (NOT an ELF). This is never accepted by differential --native.
        compiler = root / 'mock-build-contract'
        compiler.write_text('''#!/usr/bin/python3
import json, os, sys
from pathlib import Path
p=Path(os.environ['MOCK_ROOT'])
assert sys.argv[1:]==['build0']
actual=sys.stdin.buffer.read()
expected=b''.join((p/('src-tl/'+x)).read_bytes()+b'\\n\\x1c' for x in json.loads(os.environ['MOCK_SOURCES']))
assert actual==expected
with (p/'calls').open('a') as f: f.write('call\\n')
if os.getenv('MOCK_FAIL')=='1':
    print('partial executable must never cache')
    sys.exit(23)
print('#!/bin/sh')
print('printf "%s\\\\n" "$PWD" "$TLC" "$MIXNET_FOLLOW_ROOT" "$@"')
''')
        ast.parse(compiler.read_text().split('\n', 1)[1])
        compiler.chmod(0o755)
        cwd = root / 'caller'
        cwd.mkdir()
        env = dict(os.environ, TL0C=str(compiler), TLC='file list; literal',
                   MOCK_ROOT=str(root), MOCK_SOURCES=json.dumps(SOURCES))
        def run():
            return subprocess.run(['/bin/sh', str(root / 'scripts/mixnet/tl-follow.sh'),
                                   'space arg', ';literal'], cwd=cwd, env=env,
                                  capture_output=True, timeout=5)
        first=run()
        assert first.returncode == 0, first
        assert first.stdout.splitlines() == [str(cwd).encode(), b'file list; literal', str(root).encode(), b'space arg', b';literal']
        assert run().stdout == first.stdout
        assert (root/'calls').read_text() == 'call\n'
        for i, source in enumerate(SOURCES, 2):
            dep = root / ('src-tl/' + source)
            dep.write_text(dep.read_text()+'\n// mock invalidates content key\n')
            assert run().returncode == 0, source
            assert run().stdout == first.stdout, source
            assert (root/'calls').read_text() == 'call\n' * i, source
        dep = root / 'src-tl/mixnet_follow/checked.tl'
        dep.write_text(dep.read_text()+'// fail partial-cache control\n')
        env['MOCK_FAIL']='1'
        assert run().returncode != 0
        assert len(list((root/'target/mixnet-follow').iterdir())) == 1 + len(SOURCES)
        print('mock-bootstrap PASS cold/warm/cwd/argv/env/all-seven-source-content-invalidation/failed-build')


if __name__ == '__main__':
    main()
