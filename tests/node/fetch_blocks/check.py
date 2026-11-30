#!/usr/bin/env python3
"""Offline differential gate. Default is Python MODEL vs original shell, NOT TL.
--binary /absolute/native-binary --expected-build /retained/BUILD.json adds native execution.
No builds, compiler launches, network, heavy lease or environment secret dumps.
"""
import argparse
import hashlib
import json
import os
import shlex
import stat
from pathlib import Path
import subprocess
import sys
import ownership

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
# Historical oracle: f19ffd3abacddc610e3eacff540e0c5eaa51b027 src-tl/node/fetch.sh
# Git blob b52962d7089e294d46fa4a9c3f47b88d26fd6c10; never the installed launcher.
RPC = 'https://offline.invalid/rpc?literal=$never-expand'
A, B, C, D = '0xAa', '0xbb', '0xCc', '0xDD'

def result_for(call):
    m, p = call['method'], call['params']
    if m == 'eth_chainId':
        return '0x1079'
    height = int(p[0], 16)
    if m == 'eth_getBlockByNumber':
        txs = [f'0xt{height}a', f'0xt{height}b'] if height % 3 else []
        if p[1]:
            txs = [{'hash': t, 'from': '0xf00'} for t in txs]
        return {'number': hex(height), 'hash': f'0xb{height}', 'transactions': txs}
    if m == 'debug_getRawBlock':
        return f'0x00{height:x}'
    if p[1].get('tracerConfig', {}).get('diffMode'):
        # C created in this block; D already existed. Mixed-case C must be
        # excluded, but subtraction BEFORE folding identifies B as new when
        # pre has only a differently cased spelling.
        return [{'result': {'post': {C: {}, D: {}}, 'pre': {D: {}}}},
                {'result': {'post': {'0xbB': {}}, 'pre': {'0xBB': {}}}},
                {'result': {'pre': None, 'post': None}}, {'error': 'no result'}]
    # Insertion order is intentional. Exact case variants remain separate
    # accounts; first fields win; first exact slot key wins, not padded key.
    return [
        {'result': {B: {'balance': '0xA', 'nonce': 9, 'code': '0x12'},
                    A: {'balance': '0xF', 'nonce': 7, 'code': '0xab',
                        'storage': {'0x2': '0xA', '0x01': '0xB'}},
                    '0xcc': {'balance': '0xdead', 'nonce': 2},
                    D: {'storage': {'0x0': '0x0'}}}},
        {'result': {A: {'balance': '0xffff', 'nonce': 99, 'code': '0xffff',
                        'storage': {'0x2': '0xffff', '0x1': '0xC', '0x3': '0xD'}},
                    '0xaa': {'balance': None, 'nonce': False, 'code': None,
                              'storage': {'0x4': '0xE'}},
                    'line\nkey': {'balance': '0x' + 'a' * 65, 'nonce': 0,
                                  'code': 'quote"slash\\', 'storage': None}}},
        {'result': None}, {},
        {'result': {D: {'balance': '0xff', 'nonce': 8, 'code': '0x99',
                        'storage': {'0x0': '0xff', '0x5': '0x10'}}}},
    ]

def response(request):
    if isinstance(request, dict):
        return {'jsonrpc': '2.0', 'id': request['id'], 'result': result_for(request)}
    # In particular IDs 10 and 2 occur in the opposite lexicographic order.
    return [{'jsonrpc': '2.0', 'id': c['id'], 'result': result_for(c)}
            for c in reversed(request)]

def curl_argv(request_text, chain):
    return ['-sf', '-m', '60' if chain else '120', '-X', 'POST', '-H',
            'content-type: application/json', '--data', request_text, RPC]


def append_trace(path, argv):
    with Path(path).open('a') as stream:
        stream.write(json.dumps(argv, separators=(',', ':')) + '\n')


def mock_sleep(argv):
    append_trace(os.environ['MOCK_SLEEP_LOG'], argv)
    assert argv == ['2'], 'unexpected sleep argv'
    return 0


def expected_sleeps(mode):
    count = 59 if mode == 'exhaust' else 1 if mode in ('http', 'null', 'malformed') else 0
    return [['2']] * count


def tool_logs(case, tag, env):
    paths = [case/(tag + suffix) for suffix in
             ('.requests.jsonl', '.curl.argv.jsonl', '.sleep.argv.jsonl')]
    for path in paths:
        path.touch(exist_ok=False)
    for key, path in zip(('MOCK_LOG', 'MOCK_CURL_LOG', 'MOCK_SLEEP_LOG'), paths):
        env[key] = str(path)
    return paths[0]


def check_tool_trace(case, tag, requests, mode):
    raw = [json.loads(line) for line in (case/(tag + '.curl.argv.jsonl')).read_text().splitlines()]
    assert len(raw) == len(requests), (tag, 'curl invocation count mismatch')
    for argv, request in zip(raw, requests):
        assert len(argv) == 10, (tag, 'unexpected curl argv length')
        assert argv == curl_argv(argv[8], isinstance(request, dict)), (tag, 'curl argv mismatch')
        assert json.loads(argv[8]) == request, (tag, 'raw curl request mismatch')
    sleeps = [json.loads(line) for line in (case/(tag + '.sleep.argv.jsonl')).read_text().splitlines()]
    assert sleeps == expected_sleeps(mode), (tag, 'sleep argv/count mismatch')


def file_identity(path, *, elf=False):
    path = Path(path)
    resolved = path.resolve(strict=True)
    identity = lambda st: [st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns]
    with resolved.open('rb') as stream:
        before = os.fstat(stream.fileno())
        assert stat.S_ISREG(before.st_mode), 'expected regular file'
        if elf:
            header = stream.read(64)
            assert (len(header) == 64 and header[:6] == b'\x7fELF\x02\x01'
                    and header[18:20] == b'\x3e\x00'), 'expected Linux x86-64 ELF'
            assert os.access(resolved, os.X_OK), 'native image is not executable'
            stream.seek(0)
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        after = os.fstat(stream.fileno())
    assert identity(before) == identity(after), 'file changed while hashing'
    assert path.resolve(strict=True) == resolved and identity(path.stat()) == identity(after), 'file identity changed'
    return {'resolved': str(resolved), 'identity': identity(after), 'sha256': digest}


def program_sha256():
    paths = (ROOT/'src-tl/fetch_blocks/sources.list').read_text().splitlines()
    assert paths and len(paths) == len(set(paths)), 'invalid source list'
    assert all(p.startswith('src-tl/') and p.endswith('.tl') and '..' not in Path(p).parts for p in paths), 'invalid source path'
    return hashlib.sha256(b''.join((ROOT/p).read_bytes() + b'\n\x1c' for p in paths)).hexdigest()


def native_pin(binary, expected_build):
    assert expected_build is not None, '--binary requires --expected-build receipt'
    receipt = file_identity(expected_build)
    build = json.loads(Path(expected_build).read_bytes())
    assert receipt == file_identity(expected_build), 'BUILD receipt changed while reading'
    assert type(build.get('returncode')) is int and build['returncode'] == 0, 'expected successful BUILD receipt'
    frame = program_sha256()
    assert build.get('program_sha256') == frame, 'BUILD program frame mismatch'
    image = file_identity(binary, elf=True)
    assert build.get('binary_sha256') == image['sha256'], 'BUILD binary hash mismatch'
    return {'binary': image, 'build_receipt': receipt, 'program_sha256': frame}


def mock_curl(argv):
    # Strictly no network. Reject unexpected endpoint and changed environment.
    append_trace(os.environ['MOCK_CURL_LOG'], argv)
    assert len(argv) == 10, 'unexpected curl argv length'
    request = json.loads(argv[8])
    assert isinstance(request, (dict, list)), 'unexpected RPC request shape'
    assert argv == curl_argv(argv[8], isinstance(request, dict)), 'unexpected curl argv'
    assert os.environ['FETCH_BLOCKS_SENTINEL'] == 'literal spaces $ ; end'
    log = Path(os.environ['MOCK_LOG'])
    lines = log.read_text().splitlines() if log.exists() else []
    batches = sum(isinstance(json.loads(x), list) for x in lines)
    with log.open('a') as f:
        f.write(json.dumps(request, separators=(',', ':')) + '\n')
    if isinstance(request, list):
        mode = os.environ.get('MOCK_MODE', '')
        if mode == 'exhaust' or (mode == 'http' and batches == 0):
            return 22
        if mode == 'null' and batches == 0:
            data = response(request)
            data[-1] = {'id': data[-1]['id'], 'error': {'code': -32000}}
            print(json.dumps(data)); return 0
        if mode == 'malformed' and batches == 0:
            print('{not json'); return 0
        if mode == 'empty':
            print('[]'); return 0
    encoded = json.dumps(response(request), ensure_ascii=True, separators=(',', ':'))
    if os.environ.get('MOCK_ESCAPED_QUANTITIES') == '1':
        # Raw JSON spelling matters: json.dumps normally emits unescaped digits.
        if isinstance(request, dict):
            encoded = encoded.replace('"result":"0x1079"', '"result":"0x' + chr(92) + 'u0031079"')
        else:
            import re
            encoded = re.sub(r'("number":"0x)([0-9a-f])',
                             lambda m: m[1] + chr(92) + 'u' + format(ord(m[2]), '04x'), encoded)
        # Keep the decoded response identical to the Python model, but require
        # decoded key matching and last-duplicate lookup. Do not add duplicate
        # account/storage members: that wider malformed-input gap is excluded.
        esc = chr(92)
        encoded = encoded.replace('"number":', '"number":"0xdead","n' + esc + 'u0075mber":')
        encoded = encoded.replace('"balance":', '"balance":"0xdead","bal' + esc + 'u0061nce":')
        encoded = encoded.replace('"hash":', '"h' + esc + 'u0061sh":')
        encoded = encoded.replace('"result":', '"res' + esc + 'u0075lt":')
        encoded = encoded.replace('"0xAa":', '"0x' + esc + 'u0041a":')
        encoded = encoded.replace('"0x2":', '"0x' + esc + 'u0032":')
    print(encoded)
    return 0

def pad64(text):
    text = text[2:] if text.startswith('0x') else text
    return text.rjust(64, '0')

def jq_default(v, fallback):
    return fallback if v is None or v is False else v

def scalar(v):
    if isinstance(v, str): return v
    return json.dumps(v, separators=(',', ':'))

def model_emit(data, pre):
    out = []
    k = 4 if pre else 2
    data = sorted(data, key=lambda r: r['id'])
    for pos in range(0, len(data), k):
        chunk = data[pos:pos+k]
        b, raw = chunk[0]['result'], chunk[1]['result']
        out.append(f"B {int(b['number'], 16)} {b['hash']} {len(b['transactions'])}")
        for tx in b['transactions']:
            if isinstance(tx, dict):
                out.extend([f"T {tx.get('hash', 'null')}", f"F {tx.get('from', 'null')}"])
            else: out.append(f'T {scalar(tx)}')
        if pre:
            new = set()
            for trace in chunk[3]['result']:
                r = trace.get('result') or {}
                new.update(key.lower() for key in (r.get('post') or {})
                           if key not in (r.get('pre') or {}))
            merged = {}
            for trace in chunk[2]['result']:
                for addr, state in (trace.get('result') or {}).items():
                    if addr not in merged:
                        merged[addr] = {'balance': jq_default(state.get('balance'), '0x0'),
                                        'nonce': jq_default(state.get('nonce'), 0),
                                        'code': jq_default(state.get('code'), '0x'), 'storage': {}}
                    for key, value in (state.get('storage') or {}).items():
                        merged[addr]['storage'].setdefault(key, value)
            for addr, state in merged.items():
                if addr.lower() in new: continue
                out.append(f"A {addr} {pad64(state['balance'])} {scalar(state['nonce'])} {state['code']}")
                for key, value in state['storage'].items():
                    out.append(f'S {addr} {pad64(key)} {pad64(value)}')
        out.append(f'R {raw}')
    return ''.join(line + '\n' for line in out)

def request_model(first, count, stride, pre, full, req):
    batches = []
    k = 4 if pre else 2
    for lo in range(0, count, req):
        calls = []
        for i in range(lo, min(count, lo + req)):
            num = hex(first + i * stride)
            calls += [{'jsonrpc': '2.0', 'id': k*i, 'method': 'eth_getBlockByNumber', 'params': [num, full]},
                      {'jsonrpc': '2.0', 'id': k*i+1, 'method': 'debug_getRawBlock', 'params': [num]}]
            if pre:
                calls += [{'jsonrpc': '2.0', 'id': k*i+2, 'method': 'debug_traceBlockByNumber',
                           'params': [num, {'tracer': 'prestateTracer'}]},
                          {'jsonrpc': '2.0', 'id': k*i+3, 'method': 'debug_traceBlockByNumber',
                           'params': [num, {'tracer': 'prestateTracer', 'tracerConfig': {'diffMode': True}}]}]
        batches.append(calls)
    return batches

def run_gate(binary, out, *, expected_build=None):
    # Stable fixture matrix: all eight flags, batching/stride, global ids,
    # empty count, switch exactness, defaults and every retry class.
    cases = []
    for pre in (False, True):
        for full in (False, True):
            for chain in (False, True):
                cases.append((f'flags-{int(pre)}{int(full)}{int(chain)}',
                              {'PRE': str(int(pre)), 'FROM': str(int(full)), 'CHAIN': str(int(chain)), 'REQ': '2'},
                              [RPC, '11', '5', '3'], ''))
    cases += [
        ('defaults', {}, [RPC, '0', '21'], ''),
        ('empty-count-chain', {'CHAIN': '1', 'PRE': '1'}, [RPC, '0', '0'], ''),
        ('exact-switches', {'PRE': 'true', 'FROM': '01', 'CHAIN': '2', 'REQ': ''}, [RPC, '0x10', '2', '0'], ''),
        ('empty-defaults', {'PRE': '', 'FROM': '', 'CHAIN': '', 'REQ': ''}, [RPC, '010', '2', '02'], ''),
        ('http-retry', {'PRE': '1', 'REQ': '1'}, [RPC, '2', '2'], 'http'),
        ('null-retry', {'PRE': '1', 'REQ': '1'}, [RPC, '2', '2'], 'null'),
        ('json-retry', {'REQ': '2'}, [RPC, '2', '2'], 'malformed'),
        ('empty-batch-vacuous-all', {}, [RPC, '2', '2'], 'empty'),
        ('sixty-attempt-ceiling', {}, [RPC, '2', '2'], 'exhaust'),
    ]
    passed = []
    result = {'passed': False, 'mode': 'native-and-model' if binary else 'MODEL-ONLY-NOT-NATIVE',
              'expected_cases': 17, 'completed_cases': 0, 'native_vsref': 0,
              'mismatch0': False, 'mismatch_count': 0, 'stderr_same_cases': 0,
              'stderr_differences': 0, 'cases': [], 'error': None}
    try:
        if binary:
            pin_before = native_pin(binary, expected_build)
            ownership.save(out/'NATIVE-before.json', pin_before)
            result['program_sha256'] = pin_before['program_sha256']
            result['binary_sha256'] = pin_before['binary']['sha256']
        else:
            assert expected_build is None, '--expected-build requires --binary'
        reference_bytes = (HERE/'reference.sh').read_bytes()
        assert len(reference_bytes) == 4742 and hashlib.sha256(reference_bytes).hexdigest() == 'fb950b96c7aac0b51dd064b39cf57ee8fd0e3269a62339544d7e779cac99625f', 'historical f19 reference drift'
        mock = out/'mock'; mock.mkdir()
        (mock/'curl').write_text('#!/bin/sh\nexec ' + shlex.join([sys.executable, '-B', str(Path(__file__).resolve()), '--mock']) + ' "$@"\n')
        (mock/'sleep').write_text('#!/bin/sh\nexec ' + shlex.join([sys.executable, '-B', str(Path(__file__).resolve()), '--mock-sleep']) + ' "$@"\n')
        (mock/'curl').chmod(0o700); (mock/'sleep').chmod(0o700)
        for name, config, args, mode in cases:
            case = out/name; case.mkdir()
            row = {'name': name, 'passed': False, 'native_vsref': False}
            result['cases'].append(row)
            ownership.save(case/'CASE.json', {'name': name, 'argv': args, 'config': config, 'mock_mode': mode, 'raw_escaped_quantities_keys_and_last_duplicate_scalars': name == 'flags-111'})
            env = dict(os.environ)
            for key in ('PRE', 'FROM', 'CHAIN', 'REQ'): env.pop(key, None)
            env.update(config, PATH=str(mock)+':'+env['PATH'], MOCK_MODE=mode,
                       MOCK_ESCAPED_QUANTITIES='1' if name == 'flags-111' else '0',
                       FETCH_BLOCKS_SENTINEL='literal spaces $ ; end')
            reference_log = tool_logs(case, 'reference', env)
            ref_rc = ownership.command(['/bin/sh', str(HERE/'reference.sh'), *args], case/'reference',
                                       timeout=30, env=env)
            parse = lambda x: int(x, 16) if x.lower().startswith('0x') else int(x, 8) if len(x)>1 and x[0]=='0' else int(x)
            first, count = parse(args[1]), int(args[2]); stride = parse(args[3]) if len(args)>3 else 1
            pre, full, chain = (config.get(key) == '1' for key in ('PRE', 'FROM', 'CHAIN'))
            requests = request_model(first, count, stride, pre, full, int(config.get('REQ') or 20))
            expected = 'C 4217\n' if chain else ''
            if mode not in ('empty', 'exhaust'):
                expected += ''.join(model_emit(response(batch), pre) for batch in requests)
            (case/'model.stdout').write_text(expected)
            expected_log = []
            if chain: expected_log.append({'jsonrpc':'2.0','id':1,'method':'eth_chainId','params':[]})
            if mode == 'exhaust': expected_log.extend([requests[0]]*60)
            else:
                for i, batch in enumerate(requests):
                    expected_log.append(batch)
                    if i == 0 and mode in ('http', 'null', 'malformed'): expected_log.append(batch)
            ownership.save(case/'model.requests.json', expected_log)
            ownership.save(case/'model.sleep.argv.json', expected_sleeps(mode))
            check_tool_trace(case, 'reference', expected_log, mode)
            actual_log = [json.loads(x) for x in reference_log.read_text().splitlines()]
            assert actual_log == expected_log, (name, 'reference request mismatch')
            assert ref_rc == (1 if mode == 'exhaust' else 0), (name, 'reference status mismatch')
            reference_stdout = (case/'reference/stdout').read_bytes()
            assert reference_stdout == expected.encode(), (name, 'MODEL vs reference stdout mismatch')
            if binary:
                native_log = tool_logs(case, 'native', env)
                native_rc = ownership.command([pin_before['binary']['resolved'], *args], case/'native', timeout=30, env=env)
                check_tool_trace(case, 'native', expected_log, mode)
                assert native_rc == ref_rc, (name, 'NATIVE status mismatch')
                assert (case/'native/stdout').read_bytes() == reference_stdout, (name, 'NATIVE stdout mismatch')
                assert [json.loads(x) for x in native_log.read_text().splitlines()] == actual_log, (name, 'NATIVE request mismatch')
                reference_stderr = (case/'reference/stderr').read_bytes()
                native_stderr = (case/'native/stderr').read_bytes()
                same_error = native_stderr == reference_stderr
                error_comparison = {'byte_equal': same_error,
                    'reference_bytes': len(reference_stderr), 'native_bytes': len(native_stderr),
                    'reference_sha256': hashlib.sha256(reference_stderr).hexdigest(),
                    'native_sha256': hashlib.sha256(native_stderr).hexdigest(),
                    'policy': 'exact except explicitly classified retryable null/JSON diagnostics',
                    'accepted_retry_diagnostic_difference': False}
                ownership.save(case/'STDERR-COMPARE.json', error_comparison)
                if not same_error:
                    # The terminal HTTP exhaustion diagnostic MUST be identical.
                    # Shared strict JSON lexer and jq print different retryable
                    # parse diagnostics; retain and classify, never call equal.
                    if mode == 'null':
                        assert reference_stderr == b'' and native_stderr == b'fetch failed\n', (name, 'unclassified null diagnostic')
                    elif mode == 'malformed':
                        assert b'parse error:' in reference_stderr, (name, 'missing jq parse diagnostic')
                        import re
                        assert re.fullmatch(rb'json: error at byte [0-9]+\n', native_stderr), (name, 'unclassified TL parse diagnostic')
                    else:
                        raise AssertionError((name, 'stderr byte mismatch'))
                    error_comparison['accepted_retry_diagnostic_difference'] = True
                    ownership.save(case/'STDERR-COMPARE.json', error_comparison)
                    result['stderr_differences'] += 1
                else:
                    result['stderr_same_cases'] += 1
                row['stderr_byte_equal'] = same_error
                result['native_vsref'] += 1
                row['native_vsref'] = True
            row['passed'] = True
            ownership.save(case/'RESULT.json', row)
            passed.append(name); result['completed_cases'] = len(passed)
            ownership.save(out/'RESULT.json', result)
        assert len(cases) == len(passed) == 17
        assert not binary or result['native_vsref'] == 17
        if binary:
            pin_after = native_pin(binary, expected_build)
            ownership.save(out/'NATIVE-after.json', pin_after)
            assert pin_before == pin_after, 'native image, BUILD receipt or source frame changed'
            result['native_inputs_unchanged'] = True
        result.update(passed=True, mismatch0=True)
    except BaseException as error:
        result['error'] = type(error).__name__
        # Zero means zero observed mismatches, not a successful or complete gate.
        if isinstance(error, AssertionError): result['mismatch_count'] += 1
        if result['cases']:
            failed_row = result['cases'][-1]
            failed_row['error'] = type(error).__name__
            ownership.save(out/failed_row['name']/'RESULT.json', failed_row)
        raise
    finally:
        ownership.save(out/'RESULT.json', result)
    print(json.dumps(result, indent=2))

if __name__ == '__main__':
    if not __debug__: raise SystemExit('assertion controls require non-optimized Python')
    if len(sys.argv)>1 and sys.argv[1]=='--mock':
        raise SystemExit(mock_curl(sys.argv[2:]))
    if len(sys.argv)>1 and sys.argv[1]=='--mock-sleep':
        raise SystemExit(mock_sleep(sys.argv[2:]))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path)
    parser.add_argument('--expected-build', type=Path, help='required with --binary: retained BUILD.json receipt')
    parser.add_argument('--out', type=Path, required=True, help='NEW external retained evidence directory')
    opts = parser.parse_args()
    if bool(opts.binary) != bool(opts.expected_build):
        parser.error('--binary and --expected-build are required together')
    out = ownership.new_external(opts.out)
    try:
        run_gate(opts.binary.expanduser().absolute() if opts.binary else None, out,
                 expected_build=opts.expected_build.expanduser().absolute() if opts.expected_build else None)
    except BaseException as error:
        if not (out/'RESULT.json').exists():
            ownership.save(out/'RESULT.json', {'passed': False, 'expected_cases': 17,
                           'completed_cases': 0, 'native_vsref': 0, 'mismatch0': False,
                           'error': type(error).__name__})
        raise
