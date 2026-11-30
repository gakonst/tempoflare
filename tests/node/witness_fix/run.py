#!/usr/bin/env python3
"""Offline adversarial native orchestration gate; --static never builds/runs TL."""
import argparse
import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
A = '0xabcdef0123456789abcdef0123456789abcdef01'
B = '0x1111111111111111111111111111111111111111'
SLOT = 'fedcba9876543210' * 4
DEADLINE = None
ENTRYPOINT = None
BASE = int('b10e2d527612073b26eecdfd717e6a320cf44b4afac2b0732d9fcbe2b7fa0cf6', 16)


# Only these synthetic names participate in environment fixture diagnostics.
# Neither the harness nor mock reports values/digests for the real environment.
ENV_KEYS = (b'WF_FIXTURE_ENV_ABSENT', b'WF_FIXTURE_ENV_EMPTY', b'WF_FIXTURE_ENV_LITERAL')
ENV_LITERAL = "literal = ; $(not-a-command) `quoted` \n\t'\" \u2603".encode('utf-8')
ENV_EXPECTED = (None, b'', ENV_LITERAL)


def synthetic_probe(env):
    values = tuple(env.get(key) for key in ENV_KEYS)
    framed = b''.join(b'N' if value is None else b'V' + len(value).to_bytes(8, 'little') + value for value in values)
    return values == ENV_EXPECTED, hashlib.sha256(framed).hexdigest()


def environment_model(raw):
    # Independent model of the pointer-table loop, using synthetic bytes only.
    if len(raw) >= 8388608 or (raw and not raw.endswith(b'\0')):
        raise ValueError('environment is not a complete bounded NUL sequence')
    entries = []
    i = 0
    while i < len(raw):
        end = raw.index(b'\0', i)
        entries.append(raw[i:end])
        i = end + 1
    return entries


def static_controls():
    # Source-fixture contract, not TL execution: root7 used a 42-hex-digit
    # address and correctly failed wf_addr before the first RPC request.
    addresses = (A, B, A.upper().replace('0X', '0x'))
    assert all(re.fullmatch(r'0x[0-9a-fA-F]{40}', addr) for addr in addresses)
    assert not re.fullmatch(r'0x[0-9a-fA-F]{40}', A + '23')
    files = sorted((ROOT / 'src-tl/witness_fix').glob('*.tl')) + [ROOT / 'src-tl/drivers/fetch_witness_fix.tl']
    functions = []
    for path in files:
        s = path.read_text()
        # Lexical balance is deliberately NOT a TL parser/typechecker/proof.
        stripped = re.sub(r'//[^\n]*|"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'', '', s)
        stack = []
        for c in stripped:
            if c in '({[':
                stack.append(c)
            elif c in ')}]':
                assert stack and stack.pop() == dict(zip(')}]', '({['))[c], path
        assert not stack, path
        for _, cap, literal in re.findall(r'var (\w+): \[u8; (\d+)\] = ("(?:[^"\\]|\\.)*");', s):
            assert len(json.loads(literal).encode()) < int(cap), path
        functions.extend(re.findall(r'\bfn\s+(wf[bp]?_\w+|main)\(', s))
    assert len(functions) == len(set(functions)), 'duplicate function names'
    lexical = re.sub(r'//[^\n]*|"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'', 'Q', '\n'.join(p.read_text() for p in files))
    arities = {m[1]: len(m[2].split(',')) if m[2].strip() else 0 for m in re.finditer(r'fn\s+(\w+)\(([^()]*)\)', lexical)}
    arities['syscall6'] = 7
    for m in re.finditer(r'\b(wf[bp]?_\w+|syscall6)\s*\(', lexical):
        depth, commas, content = 1, 0, False
        for c in lexical[m.end():]:
            if c == '(':
                depth += 1
            if c == ')':
                depth -= 1
                if depth == 0:
                    break
            if c == ',' and depth == 1:
                commas += 1
            if not c.isspace():
                content = True
        assert (commas + 1 if content else 0) == arities[m[1]], m[1]

    all_source = '\n'.join(p.read_text() for p in files)
    # Pure source architecture controls, not runtime evidence.
    assert '@capacity(WF_CAP, fatal) var wf_n: u64;' in all_source
    assert 'SYS_EXECVE' not in all_source  # private structured exec is explicit syscall59
    assert 'wf_execve(wf_av[0], wf_av, wf_envp)' in all_source
    assert not re.search(r'"/(?:bin|usr/bin)/(?:sh|bash|jq|awk)"', all_source)
    assert '16777221' in all_source and 'WNOWAIT' in all_source
    assert 'keccak256(bufaddr(wf_key), 32' in all_source
    number = (ROOT / 'src-tl/witness_fix/text.tl').read_text().split('fn wf_num(', 1)[1].split('fn wf_decimal(', 1)[0]
    assert 'wfb_format(bufaddr(wf_digits), 64, v, base)' in number
    adapter = (ROOT / 'src-tl/witness_fix/process.tl').read_text()
    driver = (ROOT / 'src-tl/drivers/fetch_witness_fix.tl').read_text()
    assert 'return wf_sys(59, exe, av, env, 0);' in adapter
    assert 'bufaddr(wf_av)' not in adapter
    assert 'bufaddr(sys_envp)' not in adapter
    policy = (ROOT / 'src-tl/witness_fix/policy.tl').read_text()
    # Require the actual checked offsets and their dominating 8-byte guards,
    # for both every environment pointer and the final NUL table word.
    env_kernel = policy.split('fn wfp_environment(', 1)[1].split('fn wfp_compare(', 1)[0]
    assert ('        let off = entries * 8;\n'
            '        if off + 8 > cap { return 1; }\n'
            '        store64(env + off, p + s);') in env_kernel
    assert ('    let off = entries * 8;\n'
            '    if off + 8 > cap { return 1; }\n'
            '    store64(env + off, 0);') in env_kernel
    assert 'wfp_environment(wf_mem(wf_env_data, n), n, envp, cap, bufaddr(wf_defaults))' in driver
    assert 'syscall6(11, p,' not in driver  # environment must outlive all execs
    assert 'sys_read_file(bufaddr(wf_s0_fetch_witness_fix), q, WF_CAP)' in driver
    # Known stage0 ABI lexical guard over ALL real production inputs, not a
    # TL parser/typecheck: bufaddr only supports byte arrays; syscall6 takes
    # seven scalar expressions. Aggregate addresses need an ordinary wrapper.
    assembly = '\n'.join((ROOT / p).read_text() for p in build_helper().SOURCES)
    abi = re.sub(r'//[^\n]*|"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'', 'Q', assembly)
    arrays = dict(re.findall(r'\bvar\s+(\w+)\s*:\s*\[\s*(\w+)\s*;', abi))
    buffer_args = re.findall(r'\bbufaddr\(\s*(\w+)\s*\)', abi)
    assert len(buffer_args) == len(re.findall(r'\bbufaddr\s*\(', abi)), 'complex bufaddr target'
    assert all(arrays.get(name) == 'u8' for name in buffer_args), 'nonbyte/unknown bufaddr target'
    syscall_calls = list(re.finditer(r'\bsyscall6\s*\(', abi))
    for call in syscall_calls:
        depth, begin, args = 1, call.end(), []
        for pos in range(begin, len(abi)):
            char = abi[pos]
            if char == '(':
                depth += 1
            elif char == ')':
                depth -= 1
                if depth == 0:
                    args.append(abi[begin:pos].strip())
                    break
            elif char == ',' and depth == 1:
                args.append(abi[begin:pos].strip())
                begin = pos + 1
        assert len(args) == 7 and all(args), 'syscall6 arity'
        assert not any(arg in arrays for arg in args), 'aggregate passed directly to syscall6'
    raw = b'EMPTY=\0LITERAL=spaces = ; $()\n\t\0DUP=one\0DUP=two\0\0'
    assert environment_model(raw) == [b'EMPTY=', b'LITERAL=spaces = ; $()\n\t', b'DUP=one', b'DUP=two', b'']
    assert environment_model(b'') == []
    try:
        environment_model(b'INCOMPLETE=value')
    except ValueError:
        pass
    else:
        raise AssertionError('unterminated environment accepted by model')

    expected_env = {ENV_KEYS[1]: b'', ENV_KEYS[2]: ENV_LITERAL}
    ok, digest = synthetic_probe(expected_env)
    assert ok
    for mutated in ({ENV_KEYS[0]: b'', **expected_env}, {ENV_KEYS[2]: ENV_LITERAL}, {**expected_env, ENV_KEYS[2]: b'changed'}):
        changed_ok, changed_digest = synthetic_probe(mutated)
        assert not changed_ok and changed_digest != digest

    for script in [HERE / 'run.py', HERE / 'mock_tool.py', HERE / 'build_contract_test.py', ROOT / 'tests/node/witness_fix/build.py']:
        ast.parse(script.read_text(), filename=str(script))
    mock_tree = ast.parse((HERE / 'mock_tool.py').read_text())
    mock_literal = next(node.value for node in ast.walk(mock_tree) if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == 'literal' for target in node.targets))
    assert ast.literal_eval(mock_literal.func.value).encode('utf-8') == ENV_LITERAL
    # Independent decimal/hex/insertion model controls, not execution of TL.
    assert format(9007199254740993 - 1, 'x') == '20000000000000'
    assert format(BASE + 4294967296, '064x') == 'b10e2d527612073b26eecdfd717e6a320cf44b4afac2b0732d9fcbe3b7fa0cf6'
    assert format(int(SLOT, 16), '064x') == SLOT
    return {'kind': 'static source/model controls only; NOT compiled or proved',
            'fixture_address_controls': {'valid_20_byte_addresses': len(addresses),
                                         'oversized_root7_negative_authored_not_run': True},
            'source_files': len(files), 'function_names': len(functions),
            'compiler_abi_lexical': {'production_inputs': len(build_helper().SOURCES),
                                     'bufaddr_byte_array_calls': len(buffer_args),
                                     'syscall6_scalar_seven_argument_calls': len(syscall_calls)},
            'environment_controls': {'raw_entries_order_duplicates_empty': True,
                                     'unterminated_rejected': True,
                                     'synthetic_absent_empty_literal': True,
                                     'mutation_negatives': 3,
                                     'native_environment_cases_authored_not_run': 2},
            'sha256': {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}}


def build_helper():
    spec = importlib.util.spec_from_file_location('wf_build', ROOT / 'tests/node/witness_fix/build.py')
    build = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(build)
    return build


def bounded(argv, timeout, *, receipt, **kwargs):
    if DEADLINE is not None:
        timeout = min(timeout, DEADLINE - time.monotonic())
        if timeout <= 0:
            raise TimeoutError('native suite exceeded 180 second deadline')
    return build_helper().owned_communicate(argv, timeout, receipt=receipt, **kwargs)


def case(binary, out, name, cfg=None, text=None, success=True, args=(), env=None, cli_args=None):
    work = out / name
    work.mkdir()
    config = {'addr': A, 'rpc': 'fixture://RPC ; $(not-a-command) space'} | (cfg or {})
    (work / 'config.json').write_text(json.dumps(config))
    for tool in ('state', 'grind', 'curl'):
        path = work / (tool + '.py')
        shutil.copyfile(HERE / 'mock_tool.py', path)
        path.chmod(0o700)
    if text is None:
        # IDs must NOT encode height as n*1000; this height exceeds f64 exactness.
        text = f'B 9007199254740993\nY {A.upper().replace("0X", "0x")} {SLOT} 00\nX {B} 00\nH marker\nR marker\n'
    files = [work / 'state vectors ; literal.txt', work / 'other vectors.txt']
    for path in files:
        path.write_text(text)
    argv = [str(binary), config['rpc'], str(work / 'state.py'), str(work / 'grind.py'),
            '--curl', str(work / 'curl.py'), '--attempts', '2', '--retry-ms', '0',
            *args, '--', *map(str, files)]
    if cli_args is not None:
        argv = [str(binary), *cli_args]
    inherited = os.environ.copy()
    # Deterministic caller env; do not touch SHIPPY or rust wrapper variables.
    inherited.pop('PROOF_BATCH', None)
    inherited.pop('EPOCH', None)
    if env:
        inherited.update(env)
    if config.get('check_synthetic_env'):
        # Only synthetic fixture names are changed. Real variables, including
        # all three compiler/remote wrapper names, retain value AND absence.
        inherited.pop(ENV_KEYS[0].decode(), None)
        inherited[ENV_KEYS[1].decode()] = ''
        inherited[ENV_KEYS[2].decode()] = ENV_LITERAL.decode('utf-8')

    if ENTRYPOINT is not None:
        argv = ['/bin/sh', str(ENTRYPOINT), *argv[1:]]
    rc, stdout, stderr = bounded(argv, 340 if ENTRYPOINT is not None else 40, receipt=work / 'OWNERSHIP.json', stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  cwd=ROOT, env=inherited)
    (work / 'stdout').write_bytes(stdout)
    (work / 'stderr').write_bytes(stderr)
    assert (rc == 0) == success, (name, rc, stderr.decode(errors='replace')[:1000])
    contents = [p.read_text() for p in files]
    assert contents[0] == contents[1], name
    if not success:
        assert contents == [text, text], (name, 'failed run wrote vectors')
        assert not list(work.glob('*.witness-fix.*')), (name, 'leaked staged output')
    calls_file = work / 'calls.jsonl'
    calls = [json.loads(l) for l in calls_file.read_text().splitlines()] if calls_file.exists() else []
    if config.get('check_synthetic_env'):
        checks = [json.loads(line) for line in (work / 'env-checks.jsonl').read_text().splitlines()]
        _, expected_digest = synthetic_probe({ENV_KEYS[1]: b'', ENV_KEYS[2]: ENV_LITERAL})
        assert checks and all(check['ok'] and check['digest'] == expected_digest for check in checks)
        expected_tools = {'curl', 'state', 'grind'} if config.get('collapse') else {'curl', 'state'}
        assert {check['tool'] for check in checks} == expected_tools
    return {'name': name, 'exit': rc, 'rpc_calls': len(calls)}, contents[0], calls


def validate_build(binary):
    # Refuse arbitrary or stale prebuilt executables. This is reproducibility
    # bookkeeping, not compiler authentication; root must choose a real compiler.
    build = build_helper()
    receipt = json.loads((binary.parent / 'BUILD.json').read_text())
    sources = json.loads((binary.parent / 'sources.json').read_text())
    program = build.source_stream()
    assert receipt['exit'] == 0
    assert receipt['compiler_before'] == receipt['compiler_after']
    assert receipt['compiler_sha256'] == receipt['compiler_before']['sha256']
    owned = json.loads((binary.parent / 'OWNERSHIP.json').read_text())
    cleanup = owned['cleanup']
    assert owned['returncode'] == 0 and not owned['timed_out'] and not owned['error']
    assert cleanup['confirmed'] and not cleanup.get('unexpected_survivors')
    assert cleanup.get('term', 0) == cleanup.get('kill', 0) == 0
    assert receipt['compiler_contract'] in ('file-list', 'stdin')
    assert receipt['program_sha256'] == sources['program_sha256'] == hashlib.sha256(program).hexdigest()
    assert (binary.parent / 'program.tl').read_bytes() == program
    assert sources['sources'] == [{'path': f, 'sha256': hashlib.sha256((ROOT / f).read_bytes()).hexdigest()} for f in build.SOURCES]
    with binary.open('rb') as stream:
        assert receipt['binary_sha256'] == hashlib.file_digest(stream, 'sha256').hexdigest()
    return receipt


def native(binary, out):
    global DEADLINE
    DEADLINE = time.monotonic() + 180
    results = []
    row, text, calls = case(binary, out, 'wide_ordered_reversed_rpc')
    assert text.index('W 0xcafe\n') < text.index('W 0xdeadbeef\n') < text.index('H marker')
    assert text.count('W 0xcafe\n') == text.count('W 0xdeadbeef\n') == 1
    assert calls[0][0]['params'] == [A, ['0x' + SLOT], '0x20000000000000']
    assert calls[0][0]['id'] == 0 and calls[0][1]['id'] == 1
    results.append(row)
    # Preserve root7's exact oversized address as a bounded negative case:
    # ordinary input rejection, no RPC calls and no vector/staged writes.
    oversized = f'B 9007199254740993\nY {A.upper().replace("0X", "0x")}23 {SLOT} 00\nH marker\nR marker\n'
    row, _, calls = case(binary, out, 'oversized_address_rejected', text=oversized, success=False)
    assert row['exit'] == 2 and not calls
    results.append(row)
    row, _, _ = case(binary, out, 'inherited_env_rpc_state', {'check_synthetic_env': True})
    results.append(row)
    row, _, _ = case(binary, out, 'inherited_env_collapse', {'check_synthetic_env': True, 'collapse': True}, text='B 9\nH marker\nR marker\n')
    results.append(row)
    row, _, calls = case(binary, out, 'batch_one', args=('--batch', '1'))
    assert len(calls) == 2 and all(len(c) == 1 for c in calls)
    results.append(row)
    for mode in ('transport', 'empty', 'malformed', 'partial', 'missing', 'duplicate_id',
                 'unknown_id', 'wrong_address', 'wrong_key', 'bad_hex', 'object',
                 'empty_array', 'duplicate_field', 'null_result', 'float_id', 'string_id', 'huge_id'):
        row, _, calls = case(binary, out, mode, {'rpc_mode': mode}, success=False)
        assert len(calls) == 2, (mode, 'RPC retry count', len(calls))
        results.append(row)
    for mode in ('empty', 'malformed', 'partial'):
        row, _, calls = case(binary, out, mode + '_recovers',
                             {'rpc_mode': mode, 'recover': True})
        assert len(calls) == 2
        results.append(row)
    for name, cfg in [('bad_state_exit', {'state_exit': 7}), ('empty_state', {'empty_state': True}), ('state_bad', {'state_bad': True}), ('state_garbage', {'state_garbage': True})]:
        row, _, _ = case(binary, out, name, cfg, success=False)
        results.append(row)
    plain = f'B 9\nH marker\nR marker\n'
    row, text, calls = case(binary, out, 'collapse_two_rounds', {'collapse': True, 'deeper': True}, text=plain)
    assert 'W 0xaa\nW 0xdeadbeef\nW 0xbb\nW 0xdeadbeef\nH marker' in text
    assert calls[0][0]['params'][1] == ['0x' + '0' * 64]
    assert calls[1][0]['params'][1] == ['0x' + '0' * 63 + '1']
    results.append(row)
    row, _, calls = case(binary, out, 'repeated_need', {'collapse': True, 'stalled': True}, text=plain, success=False)
    assert len(calls) == 1
    results.append(row)
    row, _, _ = case(binary, out, 'bad_grind', {'collapse': True, 'bad_grind': True}, text=plain, success=False)
    results.append(row)
    row, _, _ = case(binary, out, 'descendant_held_pipe', {'held_pipe': True}, text=plain, success=False, args=('--child-ms', '1000'))
    descendant = int((out / 'descendant_held_pipe/descendant.pid').read_text())
    stat = Path(f'/proc/{descendant}/stat')
    assert not stat.exists() or stat.read_text().split()[2] == 'Z', 'surviving descendant'
    results.append(row)
    row, _, calls = case(binary, out, 'partial_after_successful_batch', {'rpc_mode': 'partial_after_one'}, success=False, args=('--batch', '1'))
    assert len(calls) == 3
    results.append(row)
    # Epoch9 with epoch10 exercises pre/post counts, full 256-bit values, and W/S/Y order.
    row, text, calls = case(binary, out, 'committee', text=plain, args=('--epoch', '10'))
    assert text.index('W ') < text.index('S ') < text.index('H marker') < text.index('Y ') < text.index('R marker')
    assert ('0x' + format(BASE + 1, '064x')) in calls[-1][0]['params'][1]
    assert 'S 0xc077e00000000000000000000000000000000000 ' + '0' * 64 + ' ' + 'fedcba9876543210' * 4 in text
    results.append(row)
    row, _, _ = case(binary, out, 'committee_count_overflow', {'rpc_mode': 'huge_count'}, text=plain, success=False, args=('--epoch', '10'))
    results.append(row)
    for name, args, env in [('zero_batch', ('--batch', '0'), None),
                            ('zero_epoch', ('--epoch', '0'), None),
                            ('bad_batch_env', (), {'PROOF_BATCH': 'nope'}),
                            ('overflow_epoch', ('--epoch', '18446744073709551616'), None)]:
        row, _, _ = case(binary, out, name, success=False, args=args, env=env)
        results.append(row)
    return results


def cli_malformed(binary, out):
    # Separate from the native orchestration cases. Every rejection must be an
    # ordinary nonzero exit, not SIGILL/another signal, with no RPC or writes.
    prefix = ('fixture://RPC ; $(not-a-command) space', '/unused-state', '/unused-grind')
    cases = [
        ('no_arguments', ()),
        ('rpc_only', prefix[:1]),
        ('rpc_state_only', prefix[:2]),
        ('no_vectors', prefix),
        ('separator_without_vectors', (*prefix, '--')),
        ('empty_rpc', ('', *prefix[1:])),
        ('empty_state', (prefix[0], '', prefix[2])),
        ('empty_grind', (*prefix[:2], '')),
        ('empty_option_token', (*prefix, '')),
        ('empty_vector_token', (*prefix, '--', '')),
        ('terminal_numeric_without_vectors', (*prefix, '--retry-ms', '0')),
        ('terminal_curl_without_vectors', (*prefix, '--curl', '/unused-curl')),
    ]
    for option in ('--epoch', '--batch', '--attempts', '--retry-ms', '--child-ms', '--curl'):
        name = option[2:].replace('-', '_')
        cases.append(('missing_' + name, (*prefix, option)))
        cases.append(('empty_' + name, (*prefix, option, '')))
    results = []
    for name, argv in cases:
        row, _, calls = case(binary, out, 'cli_' + name, success=False, cli_args=argv)
        assert row['exit'] > 0, (name, 'CLI rejection terminated by signal', row['exit'])
        assert not calls, (name, 'malformed CLI made RPC calls')
        results.append(row)
    return results


def main():
    global ENTRYPOINT
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--static', action='store_true')
    ap.add_argument('--binary', type=Path)
    ap.add_argument('--entrypoint', type=Path, help='unsupported here; use ci.py for canonical cold/warm bootstrap acceptance')
    ap.add_argument('--out', type=Path)
    args = ap.parse_args()
    result = static_controls()
    if args.static:
        assert not args.binary and not args.entrypoint
        print(json.dumps(result, indent=2))
        return
    if not args.binary or not args.out:
        ap.error('native gate requires --binary and --out NEW_DIR')
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    if args.entrypoint:
        ap.error('--entrypoint is unsupported here; use ci.py for canonical cold/warm bootstrap acceptance')
    result['build_receipt'] = validate_build(args.binary.resolve())
    build_receipt_path = args.binary.resolve().parent / 'BUILD.json'
    build_identity = (build_receipt_path.stat().st_ino, build_receipt_path.stat().st_mtime_ns, build_receipt_path.read_bytes())
    result['native_cases'] = native(args.binary.resolve(), out)
    result['cli_malformed_cases'] = cli_malformed(args.binary.resolve(), out)
    assert result['build_receipt'] == validate_build(args.binary.resolve())
    assert build_identity == (build_receipt_path.stat().st_ino, build_receipt_path.stat().st_mtime_ns, build_receipt_path.read_bytes()), 'warm entrypoint rebuilt the cache'
    result['kind'] = 'native TL orchestration with offline process/RPC fixtures; not proof/live-RPC equivalence'
    (out / 'RESULT.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'native_cases': len(result['native_cases']),
                      'cli_malformed_cases': len(result['cli_malformed_cases']),
                      'result': str(out / 'RESULT.json')}))


if __name__ == '__main__':
    main()
