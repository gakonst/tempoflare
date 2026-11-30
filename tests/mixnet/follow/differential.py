#!/usr/bin/python3
"""Bounded offline parity harness. --native requires a prebuilt absolute ELF.
No implicit compiler, network, shell fallback, benchmark or production import.
--self-test runs only mock controls and the preserved shell reference.
"""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REFERENCE_SHA256 = '84d211d1f06894d658ab45565887538cf7fbf6d365841e92df1d348a4f2f53bb'
CASES = [
    dict(name='genesis', count='2'),
    dict(name='failover', count='1', rpcs='http://bad,http://good'),
    dict(name='retry', count='1', probe_failures=2),
    dict(name='resume', count='2', snapshot=41),
    dict(name='snapshot-zero', count='1', snapshot=0),
    dict(name='rpc-whitespace', count='1', rpcs=', \thttp://bad,,http://good\n'),
    dict(name='default-count', count='0', omit_count=True, statuses=[7]),
    dict(name='empty-count', count='', statuses=[7]),
    dict(name='empty-every-default', count='1', snapshot=41, empty_every=True),
    dict(name='empty-snapshot', count='1', empty_snapshot=True),
    dict(name='reject', count='2', snapshot=41, statuses=[9, 0]),
    dict(name='follower-error', count='2', statuses=[7]),
    dict(name='fetch-error-ignored', count='2', fetch_status=6),
    dict(name='continuous', count='0', statuses=[0, 7]),
    dict(name='all-rpcs-down', count='1', rpcs='http://bad'),
    dict(name='build', count='1', build=True),
    dict(name='build-fail', count='1', build=True, build_status=6),
]


def fixture(base, case):
    helpers = base / 'helpers'
    helpers.mkdir(parents=True)
    for name in ['curl', 'jq', 'sleep', 'genesis', 'fetch', 'follower', 'build']:
        shutil.copyfile(HERE / 'fake.py', helpers / name)
        (helpers / name).chmod(0o755)
    for name in ['curl', 'sleep']:
        shutil.copyfile(HERE / ('fake-' + name + '.sh'), helpers / name)
    for path, helper in [
        ('src-tl/node/genesis.sh', 'genesis'),
        ('scripts/node-follow/fetch-live.sh', 'fetch'),
        ('scripts/node-follow/build.sh', 'build'),
    ]:
        target = base / path
        target.parent.mkdir(parents=True, exist_ok=True)
        # These actual sh helper contracts exec fixed argv, not sh -c.
        target.write_text('#!/bin/sh\nexec "$MF_FIXTURE/helpers/' + helper + '" "$@"\n')
    script = base / 'scripts/mixnet/tl-follow.sh'
    script.parent.mkdir(parents=True)
    shutil.copyfile(HERE / 'reference.sh', script)
    (base / 'case.json').write_text(json.dumps(case))
    (base / 'genesis.json').write_text('{"config":{"epochLength":12,"chainId":42431}}')
    if 'snapshot' in case:
        (base / 'snap').write_bytes(b'\0'*16 + case['snapshot'].to_bytes(8, 'little') + b'body')
    if case.get('empty_snapshot'):
        (base / 'snap').touch()
    binary = base / 'node-follow'
    if not case.get('build'):
        shutil.copyfile(helpers / 'follower', binary)
        binary.chmod(0o755)
    return script, binary


def run(base, case, native):
    script, binary = fixture(base, case)
    # Deliberately non-root cwd and metacharacter-bearing compiler/env values.
    cwd = base / 'caller'
    cwd.mkdir()
    env = dict(os.environ, MF_FIXTURE=str(base), MIXNET_FOLLOW_ROOT=str(base),
               MF_PROBE_FAILURES=str(case.get('probe_failures', 0)), PATH=str(base / 'helpers') + ':/usr/bin:/bin', TL_FOLLOW_BIN=str(binary),
               TLC='file-list compiler; literal', WRAPPER_MARKER='inherited $;* literal',
               PRE='wrong', EPOCH='wrong', POLL='0.007', BATCH='3', WITNESS='1')
    env.pop('SNAP', None)
    env.pop('SNAP_EVERY', None)
    if 'snapshot' in case or case.get('empty_snapshot'):
        env.update(SNAP=str(base / 'snap'), SNAP_EVERY='17')
    if case.get('empty_every'):
        env['SNAP_EVERY'] = ''
    args = [str(base / 'genesis.json'), case.get('rpcs', 'http://good')]
    if not case.get('omit_count'):
        args.append(case['count'])
    cmd = [native, *args] if native else ['/bin/sh', str(script), *args]
    proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, start_new_session=True)
    try:
        stdout, stderr = proc.communicate(timeout=35)
    except BaseException:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.communicate()
        raise
    norm = lambda b: b.replace(str(base).encode(), b'<FIXTURE>')
    events = [json.loads(x) for x in norm((base / 'events').read_bytes()).splitlines()]
    # Scheduling order of follower startup vs producer I/O is not observable
    # policy; compare ordered probes/build/sleeps and ordered producer events.
    traces = {}
    for event in events:
        kind = event['kind']
        traces.setdefault(kind, []).append(event)
    streams = [norm(p.read_bytes()) for p in sorted(base.glob('stream-*'))]
    return dict(status=proc.returncode, stdout=norm(stdout), stderr=norm(stderr),
                traces=traces, streams=streams, snapshot=(base / 'snap').exists())


def scratch(prefix):
    base = ROOT / 'target/mixnet-follow-tests'
    base.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def self_test():
    assert hashlib.sha256((HERE / 'reference.sh').read_bytes()).hexdigest() == REFERENCE_SHA256
    for p in [HERE / 'fake.py', Path(__file__)]:
        ast.parse(p.read_text())
    with scratch('mf-static-mocks-') as td:
        for case in CASES:
            base = Path(td) / case['name']
            result = run(base, case, None)
            expected = 1 if case['name'] == 'all-rpcs-down' else case.get('build_status', 0)
            if case['name'] in ['follower-error', 'continuous', 'default-count', 'empty-count']:
                expected = 7
            assert result['status'] == expected, (case['name'], result)
            if result['streams']:
                assert all(b'G ignored' not in s for s in result['streams'])
                assert all(b'G\nGG keep\n' in s for s in result['streams'] if s.startswith(b'C 42431\nG'))
                for event in result['traces'].get('fetch', []):
                    assert event['PRE'] == '0' and event['EPOCH'] == '12'
                    assert event['marker'] == 'inherited $;* literal'
                    assert event['TLC'] == 'file-list compiler; literal'
            if case['name'] == 'resume':
                assert result['streams'][0] == b'C 42431\nE 12\nP 17 <FIXTURE>/snap\nU <FIXTURE>/snap\nB 42\n'
            if case['name'] == 'empty-every-default':
                assert b'P 100 <FIXTURE>/snap\n' in result['streams'][0]
            if case['name'] == 'reject':
                assert len(result['streams']) == 2 and not result['snapshot']
                assert result['traces']['fetch'][0]['argv'][1] == '42'
                assert result['traces']['fetch'][1]['argv'][1] == '1'
            if case['name'] == 'continuous':
                assert result['traces']['sleep'] == [dict(kind='sleep', argv=['5'])]
            if case['name'] == 'all-rpcs-down':
                assert len(result['traces']['probe']) == 600
                assert len(result['traces']['sleep']) == 599
            print('mock-control PASS', case['name'])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--native', help='prebuilt ELF, only after explicit root GO')
    args = parser.parse_args()
    if args.self_test:
        self_test()
    elif args.native:
        native = str(Path(args.native).resolve(strict=True))
        assert Path(native).read_bytes()[:4] == b'\x7fELF', 'no script/model may stand in for TL'
        assert hashlib.sha256((HERE / 'reference.sh').read_bytes()).hexdigest() == REFERENCE_SHA256
        with scratch('mf-diff-') as td:
            for case in CASES:
                old = run(Path(td) / (case['name']+'-old'), case, None)
                new = run(Path(td) / (case['name']+'-tl'), case, native)
                assert old == new, (case['name'], old, new)
                print('differential PASS', case['name'])
    else:
        parser.error('select --self-test or --native; nothing builds implicitly')


if __name__ == '__main__':
    main()
