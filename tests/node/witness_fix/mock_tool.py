#!/usr/bin/python3
"""Offline structured tool fixtures. No shell subprocesses and no network."""
import json
import hashlib
import os
import time
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
cfg = json.loads((HERE / 'config.json').read_text())
name = Path(sys.argv[0]).stem
raw = sys.stdin.buffer.read()
if cfg.get('check_synthetic_env'):
    # Access only three synthetic names. Never iterate, dump, write or hash
    # any real environment (proxy/auth/wrapper settings included).
    keys = (b'WF_FIXTURE_ENV_ABSENT', b'WF_FIXTURE_ENV_EMPTY', b'WF_FIXTURE_ENV_LITERAL')
    literal = "literal = ; $(not-a-command) `quoted` \n\t'\" \u2603".encode('utf-8')
    values = tuple(os.environb.get(key) for key in keys)
    ok = values == (None, b'', literal)
    framed = b''.join(b'N' if value is None else b'V' + len(value).to_bytes(8, 'little') + value for value in values)
    check = {'tool': name, 'ok': ok, 'digest': hashlib.sha256(framed).hexdigest()}
    with (HERE / 'env-checks.jsonl').open('a') as stream:
        stream.write(json.dumps(check) + '\n')
    if not ok:
        sys.exit(93)

if name == 'state':
    if cfg.get('held_pipe'):
        pid = os.fork()
        if pid == 0:
            time.sleep(60)
            os._exit(0)
        (HERE / 'descendant.pid').write_text(str(pid))
        print('state blocks=1 matched=1 bad=0 unavailable=0 no_header=0', flush=True)
        sys.exit(0)
    if cfg.get('state_exit'):
        sys.exit(cfg['state_exit'])
    if cfg.get('empty_state'):
        sys.exit(0)
    if cfg.get('state_garbage'):
        print('unrecognized state output')
    if cfg.get('collapse') and (cfg.get('stalled') or b'W 0xaa\n' not in raw):
        print('state_unavailable 9 0 ' + cfg['addr'][2:] + ' 1 2')
        print('state blocks=1 matched=0 bad=0 unavailable=1 no_header=0')
    elif cfg.get('deeper') and b'W 0xbb\n' not in raw:
        print('state_unavailable 9 0 ' + cfg['addr'][2:] + ' 1 b')
        print('state blocks=1 matched=0 bad=0 unavailable=1 no_header=0')
    elif cfg.get('state_bad'):
        print('state_bad 9 00 ff')
        print('state blocks=1 matched=0 bad=1 unavailable=0 no_header=0')
    else:
        print('state blocks=1 matched=1 bad=0 unavailable=0 no_header=0')
elif name == 'grind':
    tag, block, addr, prefix = raw.decode().split()
    slot = '0' * 64 if prefix == '2' else '0' * 63 + '1'
    if cfg.get('bad_grind'):
        prefix = 'f'
    print(tag, block, addr, slot, prefix)
else:
    assert name == 'curl'
    # Assert the actual structured ABI, including exact argument boundaries.
    assert sys.argv[1:] == ['--silent', '--fail', '--max-time', '300',
        '--request', 'POST', '--header', 'content-type: application/json',
        '--data-binary', '@-', '--url', cfg['rpc']]
    req = json.loads(raw)
    log = HERE / 'calls.jsonl'
    previous = log.read_text().splitlines() if log.exists() else []
    with log.open('a') as stream:
        stream.write(json.dumps(req) + '\n')
    mode = cfg.get('rpc_mode', 'ok')
    if mode == 'partial_after_one':
        mode = 'partial' if previous else 'ok'
    if cfg.get('recover') and previous:
        mode = 'ok'
    if mode == 'transport':
        sys.exit(22)
    if mode == 'empty':
        sys.exit(0)
    if mode == 'malformed':
        sys.stdout.write('[{')
        sys.exit(0)
    if not isinstance(req, list):
        assert req['method'] == 'eth_getStorageAt'
        addr, slot, block = req['params']
        # Counts 1 before, 2 after; other slots exercise upper 192 bits.
        value = ('0' * 63 + ('1' if int(block, 16) % 2 == 0 else '2')) if int(slot, 16) == 1 else 'fedcba9876543210' * 4
        if mode == 'huge_count':
            value = 'f' * 64
        print(json.dumps({'jsonrpc': '2.0', 'id': req['id'], 'result': '0x' + value}))
        sys.exit(0)
    result = []
    for r in req:
        assert r['method'] == 'eth_getProof'
        addr, slots, block = r['params']
        for slot in slots:
            assert len(slot) == 66
        proof = '0xaa' if slots == ['0x' + '0' * 64] else '0xbb' if slots == ['0x' + '0' * 63 + '1'] else '0xcafe'
        sp = [{'key': hex(int(s, 16)), 'value': '0x' + 'f' * 64,
               'proof': ['0xdeadbeef', '0xdeadbeef']} for s in slots]
        item = {'jsonrpc': '2.0', 'id': r['id'], 'result': {
            'address': addr.upper().replace('0X', '0x'),
            'accountProof': [proof, proof], 'storageProof': sp}}
        result.append(item)
    if mode == 'partial':
        result[-1] = {'jsonrpc': '2.0', 'id': req[-1]['id'], 'error': {'code': -32000, 'message': 'missing'}}
    elif mode == 'missing':
        result.pop()
    elif mode == 'duplicate_id':
        result[-1]['id'] = result[0]['id']
    elif mode == 'null_result':
        result[-1]['result'] = None
    elif mode == 'float_id':
        result[-1]['id'] = 0.5
    elif mode == 'string_id':
        result[-1]['id'] = '0'
    elif mode == 'huge_id':
        result[-1]['id'] = 18446744073709551616
    elif mode == 'unknown_id':
        result[-1]['id'] = 9999
    elif mode == 'wrong_address':
        result[-1]['result']['address'] = '0x' + '0' * 40
    elif mode == 'wrong_key':
        result[0]['result']['storageProof'][0]['key'] = '0x1'
    elif mode == 'bad_hex':
        result[-1]['result']['accountProof'] = ['0xzz']
    elif mode == 'object':
        result = result[0]
    elif mode == 'empty_array':
        result = []
    elif mode == 'duplicate_field':
        # Raw duplicate key cannot be represented by a Python dict.
        sys.stdout.write(json.dumps(result).replace('"jsonrpc": "2.0"', '"jsonrpc":"2.0","jsonrpc":"2.0"', 1))
        sys.exit(0)
    if isinstance(result, list):
        result.reverse()  # force ID association, never trust server ordering
    print(json.dumps(result))
