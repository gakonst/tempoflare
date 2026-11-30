#!/usr/bin/env python3
"""Deterministic argv-invoked dependency fixtures; no network/toolchain."""
import hashlib
import json
import os
from pathlib import Path
import sys
import subprocess

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_contract import BUILD_SOURCES, ORACLE_BUILD_SOURCES, source_stream

D = Path(os.environ['FL_DIR'])
CASE = json.loads(os.environ['FL_CASE'])
# Compare inherited wrapper values/absence inside the fixture without ever
# logging them. Only SHA-256 comparisons exist in process environment.
for key, expected in json.loads(os.environ['FL_ENV_EXPECT']).items():
    actual = hashlib.sha256(os.environ[key].encode()).hexdigest() if key in os.environ else None
    assert actual == expected
ARGS = sys.argv[1:]
MODE = Path(sys.argv[0]).name
if MODE == 'fake.py':
    MODE = ARGS.pop(0)
# runpy preserves launcher argv[0].


def event(**kw):
    with (D / 'events').open('a') as f:
        f.write(json.dumps(kw, sort_keys=True) + '\n')


def counter(key):
    p = D / key
    n = int(p.read_text()) if p.exists() else 0
    p.write_text(str(n + 1))
    return n


def result(x):
    return {'jsonrpc': '2.0', 'id': 1, 'result': x}


def hashof(n, new=False):
    return ('new' if new else 'h') + str(n)


if MODE == 'curl':
    # Assert structured URL/header/method, never evaluate shell syntax.
    assert ARGS[-1] == CASE.get('rpc', 'https://fixture.invalid/rpc?a=1&b=two words;$(no)')
    assert ARGS[ARGS.index('-H') + 1] == 'content-type: application/json'
    payload = ARGS[ARGS.index('--data') + 1]
    req = json.loads(Path(payload[1:]).read_text() if payload.startswith('@') else payload)
    event(kind='rpc', request=req, timeout=ARGS[ARGS.index('-m') + 1])
    if counter('curl-attempt') < CASE.get('fail_curl', 0):
        raise SystemExit(22)
    if isinstance(req, list):
        turn = counter('fins-turn')
        items = []
        for item in req:
            h = item['id']
            cert = (h not in CASE.get('missing_cert', []) or turn >= CASE.get('missing_cert_turns', 999999)) and turn >= CASE.get('empty_fins_turns', 0)
            obj = {'id': h, 'result': {'certificate': 'cert' + str(h),
                   'block': {'header': {'parentHash': hashof(h - 1)}}}} if cert else {'id': h, 'error': {'message': 'consensus subservice was not available'}}
            items.append(obj)
        print(json.dumps(list(reversed(items))))  # Exercise id sort.
    elif req['method'] == 'eth_blockNumber':
        turn = counter('head-turn')
        heads = CASE.get('heads', [100])
        print(json.dumps(result(hex(heads[min(turn, len(heads) - 1)]))))
    elif req['method'] == 'eth_getBlockByNumber':
        block = req['params'][0]
        h = int(block, 16) if block != 'finalized' else CASE.get('finalized', 0)
        if block == 'finalized':
            print(json.dumps(result({'number': hex(h)})))
        else:
            changed = False
            parent = hashof(h - 1)
            if CASE.get('reorg') and h == 3:
                turn = counter('parent-three')
                parent = 'new2' if turn == 0 else 'h2'
            if CASE.get('reorg') and h == 2:
                changed = True
            if CASE.get('held') and h == 2:
                turn = counter('held-two')
                parent = 'wrong' if turn < 2 else 'h1'
            print(json.dumps(result({'number': hex(h), 'hash': hashof(h, changed),
                                     'parentHash': parent, 'extraData': '0xepoch' + str(h)})))
    else:
        raise AssertionError(req)
elif MODE == 'sleep':
    pass
elif MODE == 'tlc-fixture':
    if ARGS == ['build0']:
        assert os.environ['FL_BUILD_EXPECT'] == 'stdin'
        # Real compiler contract: exactly one verb, framed stdin, ELF stdout.
        payload = sys.stdin.buffer.read()
        matches = [(role, sources) for role, sources in BUILD_SOURCES.items()
                   if payload == source_stream(sources)]
        assert len(matches) == 1, 'wrong source order/content/framing on stdin'
        role, sources = matches[0]
        event(kind='build', sources=[Path(x).name for x in sources], output=role)
        sys.stdout.buffer.write(b'fixture artifact\n')
    else:
        # Both the historical oracle and current TLC mode use file argv,
        # with separately specified exact dependency recipes. Never guess.
        assert len(ARGS) >= 4 and ARGS[0] == 'build0' and ARGS[-2] == '-o'
        output = Path(ARGS[-1])
        expected = os.environ['FL_BUILD_EXPECT']
        assert expected in ['oracle', 'legacy']
        sources = (ORACLE_BUILD_SOURCES if expected == 'oracle' else BUILD_SOURCES)[output.name]
        root = Path(os.environ['FETCH_LIVE_ROOT']) / 'src-tl'
        assert [Path(x).resolve() for x in ARGS[1:-2]] == [root / x for x in sources]
        assert all((root / x).read_bytes() == source_stream([x])[:-2] for x in sources)
        event(kind='build', sources=[Path(x).name for x in sources], output=output.name)
        output.write_text('fixture artifact\n')
        output.chmod(0o755)
elif MODE in ['fetch', 'fetch_witness']:
    rpc, first, count = ARGS
    event(kind=MODE, first=int(first), count=int(count), PRE=os.environ.get('PRE'))
    call = counter('fetch-call')
    for h in range(int(first), int(first) + int(count)):
        print('B', h, hashof(h), 0)
        print('T tx' + str(h))
        if MODE == 'fetch_witness':
            for tag in ['H', 'X', 'Y', 'Z']:
                print(tag, 'internal' + str(h))
            print('W witness' + str(h))
        print('R raw' + str(h))
    if CASE.get('proofs'):
        last = int(first) + int(count) - 1
        with Path(os.environ['PROOFS']).open('a') as f:
            for account in ['a', 'b', 'a']:
                req = {'jsonrpc': '2.0', 'id': 1, 'method': 'eth_getProof', 'params': [account, ['0x1'], hex(last)]}
                f.write('proof_miss ' + json.dumps(req, separators=(',', ':')) + '\n')
    raise SystemExit(CASE.get('fetch_status', 0))
elif MODE == 'fetch_state':
    rpc, source = ARGS
    event(kind='state')
    sys.stdout.write(Path(source).read_text())
elif MODE == 'fetch_witness_fix':
    rpc, state, grind, vectors = ARGS
    if os.environ.get('FL_REAL_WITNESS') == '1':
        # Only real-mode: execute both production-built tools, never a fake ELF.
        state_run = subprocess.run([state], input=b'', capture_output=True, timeout=30)
        assert state_run.returncode == 0, 'real node_state did not execute'
        assert state_run.stdout == b'state blocks=0 matched=0 bad=0 unavailable=0 no_header=0\n'
        # keccak(32 zero bytes) begins 0x29..., so the first G candidate wins.
        addr = '0x' + '00' * 20
        grind_run = subprocess.run([grind], input=('G 1 ' + addr + ' 2\n').encode(),
                                   capture_output=True, timeout=30)
        assert grind_run.returncode == 0, 'real grind did not execute'
        assert grind_run.stdout == ('G 1 ' + addr + ' ' + '00' * 32 + ' 2\n').encode()
        event(kind='real-witness-tools-executed')
    event(kind='fix')
    if CASE.get('fix_failure'):
        print('fixture repair unavailable', file=sys.stderr)
        raise SystemExit(1)
elif MODE == 'proofs':
    lines = sys.stdin.read().splitlines()
    normalized = [json.loads(x.removeprefix('proof_miss ')) for x in lines]
    event(kind='proofs', requests=normalized)
    for req in normalized:
        print('M proof-' + req['params'][0] + '-' + req['params'][2])
    raise SystemExit(CASE.get('proof_status', 0))
else:
    raise AssertionError((MODE, ARGS))
