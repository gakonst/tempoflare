#!/usr/bin/env python3
"""Offline black-box shell/TL differential gate. Requires PREBUILT candidate.
Never builds, fetches, activates, or contacts RPC. Agent4 owns execution.
usage: python3 tests/node/fetch_live/differential.py /absolute/fetch-live
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from build_contract import BUILD_SOURCES, ORACLE_BUILD_SOURCES, source_bytes

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CASES = json.loads((HERE / 'cases.json').read_text())


def run_one(case, candidate, real_compiler=None, witness_mode="legacy"):
    with tempfile.TemporaryDirectory(prefix='fetch-live-diff-') as td:
        d = Path(td)
        # Deliberately hostile names: argv must carry these intact. No sh -c.
        repo = d / ('repo' if case.get('env', {}).get('WITNESS') == '1' else 'repo space;literal$(not-a-command)')
        node = repo / 'src-tl/node'
        scripts = repo / 'scripts/node-follow'
        proofs = repo / 'scripts/node-witness'
        for p in [node, scripts, proofs, d / 'bin', d / 'tmp']:
            p.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(HERE / 'reference.sh', scripts / 'fetch-live.sh')
        # Use the real framing/atomic-output helper, but a fake compiler only.
        shutil.copyfile(ROOT / 'scripts/build0.sh', repo / 'scripts/build0.sh')
        for relative in set(x for files in BUILD_SOURCES.values() for x in files):
            path = repo / 'src-tl' / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((ROOT / 'src-tl' / relative).read_bytes() if real_compiler else source_bytes(relative))
        fixture = HERE / 'fake.py'
        def executable(path, text):
            path.write_text(text)
            path.chmod(0o755)
        for name in ['curl', 'sleep', 'tlc-fixture']:
            executable(d / 'bin' / name, '#!' + sys.executable + '\n' +
                       'import runpy, sys\nsys.argv.insert(1, ' + repr(name) + ')\nrunpy.run_path(' + repr(str(fixture)) + ',run_name="__main__")\n')
        # Dependencies remain argv-invoked shell scripts, just like production.
        for name in ['fetch', 'fetch_witness', 'fetch_state', 'fetch_witness_fix']:
            executable(node / (name + '.sh'), '#!/bin/sh\nexec "$FL_PYTHON" "$FL_FAKE" ' + name + ' "$@"\n')
        executable(proofs / 'fetch-proofs.sh', '#!/bin/sh\nexec "$FL_PYTHON" "$FL_FAKE" proofs "$@"\n')
        env = os.environ.copy()  # Never mutate/print inherited wrapper variables.
        env.update(PATH=str(d / 'bin') + ':' + env['PATH'], TMPDIR=str(d / 'tmp'),
                   FETCH_LIVE_ROOT=str(repo), FL_PYTHON=sys.executable,
                   FL_FAKE=str(fixture), FL_CASE=json.dumps(case), FL_DIR=str(d),
                   TLC=str(d / 'bin/tlc-fixture'), PROOFS=str(d / 'proof log'), POLL='0')
        for key in ['BATCH', 'PRE', 'FIN', 'WITNESS', 'EPOCH', 'PROOFS_KEEP']:
            env.pop(key, None)
        env.update(case.get('env', {}))
        assert witness_mode in ['legacy', 'stdin']
        env['FL_BUILD_EXPECT'] = 'oracle' if candidate is None else witness_mode
        if real_compiler:
            env.update(TLC=str(ROOT / 'tests/crypto/tlc.sh'), TL0C=str(real_compiler),
                       CRYPTO_DIR=str(repo / 'src-tl/crypto'), FL_REAL_WITNESS='1')
        if witness_mode == 'stdin':
            env.pop('TLC', None)
            env['TL0C'] = str(real_compiler) if real_compiler else str(d / 'bin/tlc-fixture')
        env['FL_ENV_EXPECT'] = json.dumps({k: (hashlib.sha256(env[k].encode()).hexdigest() if k in env else None)
            for k in ['SHIPPY_REMOTE', 'CARGO_BUILD_RUSTC_WRAPPER', 'RUSTC_WRAPPER', 'TLC', 'TL0C']})
        argv = [case.get('rpc', 'https://fixture.invalid/rpc?a=1&b=two words;$(no)'),
                str(case.get('first', 1)), str(case.get('count', 3))]
        cmd = [str(candidate)] if candidate else ['/bin/sh', str(scripts / 'fetch-live.sh')]
        completed = subprocess.run(cmd + argv, cwd=repo, env=env, capture_output=True,
                                   timeout=case.get('timeout', 20))
        events = [json.loads(x) for x in (d / 'events').read_text().splitlines()] if (d / 'events').exists() else []
        leftovers = sorted(p.name for p in (d / 'tmp').iterdir())
        return {'status': completed.returncode, 'stdout': completed.stdout.decode(),
                'stderr': completed.stderr.decode(), 'events': events, 'leftovers': leftovers}


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    candidate = Path(sys.argv[1]).resolve(strict=True)
    for case in CASES:
        shell = run_one(case, None)
        tl = run_one(case, candidate)
        # Validate the historical recipe explicitly, then translate only its
        # known missing dependency names. Keep candidate source-event fields
        # in the equality check; fake.py also validates its full framed bytes.
        for event in shell['events']:
            if event['kind'] == 'build':
                role = event['output']
                assert event['sources'] == [Path(x).name for x in ORACLE_BUILD_SOURCES[role]]
                event['sources'] = [Path(x).name for x in BUILD_SOURCES[role]]
        for field in ['status', 'stdout', 'stderr', 'events']:
            if shell[field] != tl[field]:
                raise AssertionError((case['name'], field, shell[field], tl[field]))
        if shell['leftovers'] or tl['leftovers']:
            raise AssertionError((case['name'], 'temporary files survived', shell['leftovers'], tl['leftovers']))
        assert tl['status'] == case.get('status', 0), (case['name'], tl)
        if 'expect' in case:
            assert tl['stdout'] == case['expect'], (case['name'], tl['stdout'])
        print('PASS', case['name'])
    print('PASS offline shell/TL differential:', len(CASES), 'cases')


if __name__ == '__main__':
    main()
