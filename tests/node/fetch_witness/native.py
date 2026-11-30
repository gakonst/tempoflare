#!/usr/bin/env python3
"""EXPLICIT NATIVE/OFFLINE gate; NOT run by model/static tests.
Needs --binary actual previously built TL ELF, plus jq/awk/curl reference
utilities. No network: reference curl resolves to this directory's mock.
Uses existing owned-tree runner. Refuses non-ELF and never builds implicitly.
"""
import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
import build
import model_test as model


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


# Event checkpoints use the existing lock inode, never named staging files.
# These pure helpers are kept identical in mock_tool.py and native.py.
EVENT_JOURNAL_BYTES = 1048576
EVENT_JOURNAL_RECORD_BYTES = 65536
EVENT_JOURNAL_RECORDS = 256


def empty_event_state(directory):
    return {'directory': str(directory), 'active': 0, 'peak': 0,
            'calls': {}, 'requests': [], 'events': []}


def event_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate checkpoint key')
        result[key] = value
    return result


def event_json_constant(value):
    raise ValueError('non-finite checkpoint value')


def event_state_equal(left, right):
    # JSON spelling distinguishes bool/int/float and rejects overflowed floats.
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def validate_event_checkpoint(previous, current):
    if not isinstance(current, dict) or not isinstance(current.get('events'), list):
        raise ValueError('invalid event checkpoint')
    if len(current['events']) != len(previous['events']) + 1:
        raise ValueError('checkpoint must append exactly one event')
    event = current['events'][-1]
    if (not isinstance(event, dict) or not isinstance(event.get('event'), str) or
            not event['event'] or not isinstance(event.get('identity'), str) or
            len(event['identity']) != 64 or any(c not in '0123456789abcdef' for c in event['identity']) or
            not isinstance(event.get('mode'), str) or not event['mode'] or
            type(event.get('pid')) is not int or event['pid'] <= 1 or
            type(event.get('attempt')) is not int):
        raise ValueError('invalid checkpoint event identity')
    if previous['events'] and event['mode'] != previous['events'][-1]['mode']:
        raise ValueError('checkpoint mode changed')
    expected = dict(previous, calls=dict(previous['calls']),
                    requests=list(previous['requests']), events=previous['events'] + [event])
    identity = event['identity']
    if event['event'] == 'entered':
        requests = current.get('requests')
        if not isinstance(requests, list) or len(requests) != len(previous['requests']) + 1:
            raise ValueError('entered checkpoint must append one request')
        request = requests[-1]
        if hashlib.sha256(json.dumps(request, sort_keys=True).encode()).hexdigest() != identity:
            raise ValueError('checkpoint request identity mismatch')
        expected['requests'].append(request)
        expected['calls'][identity] = previous['calls'].get(identity, 0) + 1
    if identity not in expected['calls'] or not 1 <= event['attempt'] == expected['calls'][identity] <= 2:
        raise ValueError('checkpoint attempt mismatch')
    expected['active'] += 1 if event['event'] == 'entered' else -1 if event['event'] == 'left' else 0
    expected['peak'] = max(previous['peak'], expected['active'])
    if (type(current.get('active')) is not int or type(current.get('peak')) is not int or
            expected['active'] < 0 or not isinstance(current.get('calls'), dict) or
            any(type(n) is not int for n in current['calls'].values())):
        raise ValueError('invalid checkpoint counters')
    if event['mode'] == 'cancel':
        target = current.get('cancel_target')
        if not isinstance(target, dict) or ('cancel_target' in previous and not event_state_equal(target, previous['cancel_target'])):
            raise ValueError('checkpoint cancellation target changed')
        expected['cancel_target'] = target
    if not event_state_equal(current, expected):
        raise ValueError('checkpoint rewrote committed state')


def read_event_journal(stream, directory):
    """Caller holds flock. Only a final non-LF suffix is uncommitted."""
    stream.seek(0)
    raw = stream.read(EVENT_JOURNAL_BYTES + 1)
    if len(raw) > EVENT_JOURNAL_BYTES:
        raise ValueError('event journal exceeds byte cap')
    committed = raw.rfind(b'\n') + 1
    if len(raw) - committed > EVENT_JOURNAL_RECORD_BYTES:
        raise ValueError('uncommitted event exceeds record cap')
    records = raw[:committed].split(b'\n')[:-1]
    if len(records) > EVENT_JOURNAL_RECORDS:
        raise ValueError('event journal exceeds record count cap')
    state = empty_event_state(directory)
    for record in records:
        if not record or len(record) > EVENT_JOURNAL_RECORD_BYTES:
            raise ValueError('invalid checkpoint record size')
        current = json.loads(record.decode('utf-8'), object_pairs_hook=event_json_object,
                             parse_constant=event_json_constant)
        validate_event_checkpoint(state, current)
        state = current
    return state, committed, len(records)


def append_event_checkpoint(stream, directory, previous, current, committed, records):
    """Caller holds exclusive flock on the unbuffered append-mode stream."""
    validate_event_checkpoint(previous, current)
    payload = json.dumps(current, allow_nan=False).encode()
    if (len(payload) > EVENT_JOURNAL_RECORD_BYTES or records >= EVENT_JOURNAL_RECORDS or
            committed + len(payload) + 1 > EVENT_JOURNAL_BYTES):
        raise ValueError('event append exceeds journal cap')
    if stream.seek(0, 2) != committed:
        stream.truncate(committed)  # Remove ONLY the incomplete final record.
    for part in (payload, b'\n'):
        while part:
            written = stream.write(part)
            if written is None or written <= 0:
                raise OSError('short event journal write')
            part = part[written:]


def accept_build(binary, directory):
    """Local receipt binding, not authenticity or root-lane authorization."""
    directory = directory.resolve(strict=True)
    if binary != (directory / 'fetch_witness').resolve(strict=True):
        raise ValueError('binary must be the recorded build output')
    receipt = json.loads((directory / 'BUILD.json').read_text())
    sources = json.loads((directory / 'sources.json').read_text())
    before = json.loads((directory / 'compiler-before.json').read_text())
    after = json.loads((directory / 'compiler-after.json').read_text())
    owner = json.loads((directory / 'OWNERSHIP.json').read_text())
    frame = build.source_stream()
    frame_hash = hashlib.sha256(frame).hexdigest()
    expected_sources = [{'path': p, 'sha256': digest(ROOT / p)} for p in build.SOURCES]
    if receipt['exit'] != 0 or receipt['binary_sha256'] != digest(binary):
        raise ValueError('unsuccessful build or binary mismatch')
    if (directory / 'program.tl').read_bytes() != frame:
        raise ValueError('build frame differs from current ordered production inputs')
    if receipt['program_sha256'] != frame_hash or sources['program_sha256'] != frame_hash or sources['sources'] != expected_sources:
        raise ValueError('build source receipt mismatch')
    if sources['compiler_contract'] != receipt['compiler_contract']:
        raise ValueError('compiler contract mismatch')
    if not (before == after == receipt['compiler_before'] == receipt['compiler_after'] == build.compiler_snapshot(before['resolved'])):
        raise ValueError('compiler identity changed')
    if receipt['compiler_sha256'] != before['sha256']:
        raise ValueError('compiler digest mismatch')
    cleanup = owner['cleanup']
    if owner['returncode'] != 0 or owner['timed_out'] or owner['error'] or not cleanup['confirmed'] or cleanup.get('not_started') or cleanup.get('unexpected_survivors') or cleanup.get('term', 0) or cleanup.get('kill', 0):
        raise ValueError('build ownership/cleanup was not successful')
    # Bind every source, fixture/owner helper and build receipt before and
    # after native work. No environment values enter this evidence.
    files = [ROOT / p for p in build.SOURCES]
    files += [p for p in HERE.iterdir() if p.is_file()]
    files += [ROOT / 'tests/node/pcvec/native_gate.py']
    files += [directory / p for p in ('BUILD.json', 'sources.json', 'program.tl', 'compiler-before.json', 'compiler-after.json', 'OWNERSHIP.json')]
    return {'frame_sha256': frame_hash, 'binary_sha256': digest(binary),
            'compiler': before, 'files': {str(p): digest(p) for p in files}}


def run(argv, env, out, broken_output=False):
    import subprocess
    write_fd = None
    rc = None
    error = ''
    held_stderr = env.get('FW_MOCK_MODE') == 'held-stderr'
    try:
        if broken_output:
            read_fd, write_fd = os.pipe()
            os.close(read_fd)  # Intentional EPIPE; stderr still retained.
        # Keep the held-stderr case's actual inherited pipe: replacing it
        # with a regular file would weaken that fixture. Other commands use
        # retained files even when strict ownership raises.
        with (out / 'stdout').open('wb') as stdout, (out / 'stderr').open('wb') as stderr:
            rc, _, captured_stderr = build.owned_communicate(
                argv, 20, input=None, receipt=out / 'ownership.json', cwd=ROOT,
                stdin=subprocess.DEVNULL, stdout=write_fd if broken_output else stdout,
                stderr=subprocess.PIPE if held_stderr else stderr, env=env)
            if held_stderr:
                stderr.write(captured_stderr or b'')
    except subprocess.TimeoutExpired as failure:
        error = type(failure).__name__
        if held_stderr:
            (out / 'stderr').write_bytes(failure.stderr or b'')
        raise
    except BaseException as failure:
        error = type(failure).__name__
        raise  # Never accept outer rescue, timeout or ownership failure.
    finally:
        if write_fd is not None:
            os.close(write_fd)
        (out / 'status.json').write_text(json.dumps({
            'exit': rc, 'error': error, 'ownership_receipt': 'ownership.json',
            'broken_output': broken_output}) + '\n')
    return rc, (out / 'stdout').read_bytes()


def request_identity(request):
    return hashlib.sha256(json.dumps(request, sort_keys=True).encode()).hexdigest()


def check_events(state, bs):
    expected = {request_identity(b) for b in bs}
    observed = [request_identity(b) for b in state['requests']]
    assert observed and set(observed) <= expected, ('unexpected/absent requests', state)
    assert state['calls'] == {i: observed.count(i) for i in set(observed)}, state
    entered = [e for e in state['events'] if e['event'] == 'entered']
    assert len(entered) == len(observed), state
    for i, count in state['calls'].items():
        assert 1 <= count <= 2, state
        assert sorted(e['attempt'] for e in entered if e['identity'] == i) == list(range(1, count + 1)), state
    assert not any(e['event'] in ('setup_failure', 'barrier_failure') for e in state['events']), state
    assert all(e['identity'] in state['calls'] and 1 <= e['attempt'] <= state['calls'][e['identity']] for e in state['events']), state
    return expected


def check_barrier(state, first):
    events = state['events']
    entered = [e['identity'] for e in events if e['event'] == 'barrier_entered']
    assert len(entered) == 2 and set(entered) == set(first), state
    assert state['peak'] == 2, ('dedicated barrier must overlap exactly two', state)
    flushed = [e['identity'] for e in events if e['event'] == 'response_flushed' and e['identity'] in first]
    assert flushed == list(reversed(first)), ('not reverse flushed', state)


def check_failure(mode, rc, state, first, broken_output):
    if broken_output:
        assert rc == 141, ('expected serviced SIGPIPE', rc)
        return
    if mode == 'cancel':
        assert rc == 143, ('expected serviced SIGTERM', rc)
        sends = [e for e in state['events'] if e['event'] == 'cancel_signal']
        assert len(sends) == 1 and sends[0]['identity'] == first[0] and sends[0]['attempt'] == 1, state
        assert sends[0]['signal'] == 15 and sends[0]['verified_pidfd'] is True, state
        target = sends[0]['target']
        assert target['exe'] == state['cancel_target']['exe'] and target['exe_identity'] == state['cancel_target']['exe_identity'], state
        assert not same_identity(target), ('adapter identity survived cancellation', target)
        return
    assert rc == 1, ('expected exhausted transport/validation status', mode, rc)
    # At least ONE known triggering batch must reach exactly two intended
    # failures, not merely start once and fail for an unrelated reason.
    intended = [e for e in state['events'] if e['event'] == 'intended_failure' and e['mode'] == mode]
    if mode == 'early-exit':
        assert intended and all(e['status'] == 7 for e in intended), state
    elif mode in ('hang', 'descendant', 'held-stderr', 'fractional-id', 'huge-id', 'string-id'):
        kind = ('entered-hang' if mode == 'hang' else 'held-output-descriptor'
                if mode in ('descendant', 'held-stderr') else 'invalid-id')
        assert intended and all(e['kind'] == kind for e in intended), state
    else:
        sizes = {'error': 28, 'malformed': 2, 'invalid-utf8': 3, 'oversized': 8388609}
        assert intended and all(e['bytes'] == sizes[mode] for e in intended), state
    triggers = {i for i, n in state['calls'].items() if n == 2 and
                {e['attempt'] for e in intended if e['identity'] == i} == {1, 2}}
    assert triggers, ('intended failure did not exhaust attempts', mode, state)
    if mode in ('descendant', 'held-stderr'):
        held = [e for e in state['events'] if e['event'] == 'descendant_entered']
        assert any({e['attempt'] for e in held if e['identity'] == i} == {1, 2} for i in triggers), state
        for e in held:
            ready = json.loads((Path(state['directory']) / e['ready']).read_text())
            entered = json.loads((Path(state['directory']) / e['entered']).read_text())
            assert dict(ready, entered=True) == entered == e['child'], e
            assert ready['ready'] and not ready['entered'] and entered['entered'] and not same_identity(ready), ('held child survived', e)
    elif mode not in ('hang', 'early-exit', 'oversized'):
        flushed = [e for e in state['events'] if e['event'] == 'response_flushed']
        assert any({e['attempt'] for e in flushed if e['identity'] == i} == {1, 2} for i in triggers), state


def same_identity(record):
    p = Path('/proc', str(record['pid']), 'stat')
    try:
        return p.read_text().rsplit(')', 1)[1].split()[19] == record['starttime']
    except FileNotFoundError:
        return False


def finalize_events(d, mode, rc):
    # Publishing is outside the killed worker groups and follows strict cleanup.
    owner = json.loads((d / 'ownership.json').read_text())
    cleanup = owner['cleanup']
    if (type(owner.get('returncode')) is not int or owner['returncode'] != rc or
            owner.get('timed_out') is not False or owner.get('error') != '' or
            cleanup.get('confirmed') is not True or cleanup.get('not_started') or
            cleanup.get('unexpected_survivors') or cleanup.get('term', 0) or
            cleanup.get('kill', 0) or cleanup.get('remaining') != [] or cleanup.get('error') != ''):
        raise ValueError('event publication requires strict successful ownership')
    # Native child descendant cleanup is not established by rc alone.
    # OwnedTree reports any survivor/reaping needed as a failed run.
    workers = list(d.glob('pid-*'))
    assert workers, ('missing worker identity', mode)
    for p in workers:
        assert not same_identity(json.loads(p.read_text())), ('curl survivor', mode, p)
    for descendant in list(d.glob('descendant-ready-*.json')) + list(d.glob('descendant-entered-*.json')):
        assert not same_identity(json.loads(descendant.read_text())), ('orphan survivor', mode)
    with (d / 'lock').open('rb', buffering=0) as lock:
        fcntl.flock(lock, fcntl.LOCK_SH)
        state, _, _ = read_event_journal(lock, d)
    with (d / 'events.json').open('x') as output:
        json.dump(state, output, allow_nan=False)
        output.write('\n')
    return state


def files(d):
    # shell reference locates its canonical sibling fetch.sh. The exact
    # original reference is copied unchanged; only its sibling is a mock.
    ref = d / 'fetch_witness.sh'
    shutil.copyfile(HERE / 'reference.sh', ref)
    fetch = d / 'fetch.sh'
    fetch.write_text('#!/bin/sh\n[ "$PRE" = 1 ] && [ "$FROM" = 1 ] || exit 91\n[ "$FW_INHERITED_SENTINEL" = \'a b;$literal\' ] || exit 92\ncat "$FW_MOCK_DIR/base"\n')
    curl = d / 'curl'
    shutil.copyfile(HERE / 'mock_tool.py', curl)
    curl.chmod(0o700)
    (d / 'base').write_text(model.BASE)
    return ref, fetch, curl


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--binary', required=True, type=Path)
    ap.add_argument('--build-dir', required=True, type=Path, help='existing build.py receipt directory; never builds implicitly')
    ap.add_argument('--out', required=True, type=Path)
    args = ap.parse_args()
    binary = args.binary.resolve(strict=True)
    header = binary.read_bytes()[:64]
    if header[:6] != b'\x7fELF\x02\x01' or header[18:20] != b'\x3e\x00':
        ap.error('requires a real Linux x86-64 binary; Python model is not accepted')
    binding = accept_build(binary, args.build_dir)
    args.out.mkdir(parents=True, exist_ok=False)
    results = []
    before = digest(binary)
    successes = ('normal', 'escaped-duplicate', 'retry', 'exponent-id',
                 'fraction-id', 'signed-exponent-id', 'scaled-id', 'no-jsonrpc',
                 'duplicate-id', 'unknown-id', 'empty-batch', 'partial-batch',
                 'ordered-nodes', 'ordered-barrier', 'escaped-id-key')
    failures = ('error', 'malformed', 'fractional-id', 'huge-id', 'string-id',
                'invalid-utf8', 'oversized', 'early-exit', 'hang', 'descendant', 'held-stderr', 'cancel')
    cases = [(m, 1, 2, False) for m in successes + failures]
    cases += [('normal', batch, jobs, False) for batch, jobs in ((2, 1), (3, 2), (40, 4))]
    cases += [(m, 3, 2, False) for m in ('partial-batch', 'duplicate-id', 'ordered-nodes')]
    cases += [('normal', 1, 2, True)]
    for mode, batch, jobs, broken_output in cases:
        label = f'{mode}-b{batch}-j{jobs}' + ('-broken-output' if broken_output else '')
        d = (args.out / label).resolve()
        d.mkdir()
        ref, fetch, curl = files(d)
        env = dict(os.environ, FW_MOCK_DIR=str(d), FW_MOCK_MODE=mode,
                   PROOF_BATCH=str(batch), PROOF_JOBS=str(jobs), PRE='0', FROM='0',
                   FW_INHERITED_SENTINEL='a b;$literal',
                   PATH=str(d) + os.pathsep + os.environ.get('PATH', ''))
        bs = model.batches(model.reference_requests(model.BASE), batch)
        first = [request_identity(b) for b in bs[:2]]
        env['FW_FIRST_REQUESTS'] = json.dumps(first)
        if mode == 'cancel':
            stat = binary.stat()
            env['FW_CANCEL_TARGET'] = json.dumps({
                'exe': str(binary), 'exe_identity': [stat.st_dev, stat.st_ino],
                'sha256': digest(binary), 'owner_pid': os.getpid(),
                'owner_starttime': Path('/proc/self/stat').read_text().rsplit(')', 1)[1].split()[19]})
        argv = [str(binary), str(ROOT), 'offline://fixture', '8192', '2',
                '--fetch', str(fetch), '--curl', str(curl), '--attempts', '2',
                '--retry-ms', '0', '--child-ms', '3000' if mode in ('hang', 'descendant', 'held-stderr', 'cancel') else '5000']
        rc, stdout = run(argv, env, d, broken_output)
        state = finalize_events(d, mode, rc)
        check_events(state, bs)
        want_success = mode in successes and not broken_output
        assert (rc == 0) == want_success, (mode, rc)
        if want_success:
            responses = [model.response(b) for b in bs]
            if mode in ('ordered-nodes', 'ordered-barrier'):
                for b, response in zip(bs, responses):
                    for o in response:
                        q = next(q for q in b if q['id'] == o['id'])
                        node = request_identity(q)  # Distinct even for batch1's repeated IDs.
                        o['result'] = {'accountProof': ['0x' + node], 'storageProof': []}
            if mode == 'duplicate-id':
                for response in responses:
                    response.append(dict(response[0], result={'accountProof': ['0xdddd'], 'storageProof': []}))
            if mode == 'unknown-id':
                for response in responses:
                    response[0]['id'] += 4000000
            if mode == 'empty-batch':
                responses = [[] for b in bs]
            if mode == 'partial-batch':
                responses = [response[:1] for response in responses]
            expected = model.reference_output(model.BASE, responses).encode()
            assert stdout == expected, mode
            assert 1 <= state['peak'] <= min(jobs, len(bs)), ('overcommit/absent work', label, state)
            if mode == 'ordered-barrier':
                check_barrier(state, first)
            expected_calls = 2 if mode == 'retry' else 1
            assert all(v == expected_calls for v in state['calls'].values()), state
            observed = {json.dumps(b, sort_keys=True) for b in state['requests']}
            assert observed == {json.dumps(b, sort_keys=True) for b in bs}, ('request mismatch', mode)
        else:
            # Fractional values rounded by jq are explicitly unsupported;
            # all other numeric grammar successes are exercised above.
            assert stdout == b'', ('partial output', mode)
            check_failure(mode, rc, state, first, broken_output)
        results.append({'mode': label, 'exit': rc, 'peak': state['peak'],
                        'stdout_sha256': hashlib.sha256(stdout).hexdigest()})
        if want_success and mode != 'retry':
            r = d / 'reference'
            r.mkdir()
            env['FW_MOCK_DIR'] = str(r)
            (r / 'base').write_text(model.BASE)
            # Reference takes same sibling fetch path; its output is compared
            # against REAL TL output only here, not in static/model controls.
            rc_ref, out_ref = run(['/bin/sh', str(ref), 'offline://fixture', '8192', '2'], env, r)
            assert rc_ref == 0 and out_ref == stdout, 'actual shell differential failed'
            ref_state = finalize_events(r, mode, rc_ref)
            check_events(ref_state, bs)
            if mode == 'ordered-barrier':
                check_barrier(ref_state, first)
            results[-1]['actual_reference_equal'] = True
    assert before == digest(binary), 'binary changed during tests'
    assert binding == accept_build(binary, args.build_dir), 'build/compiler/source/helper binding changed'
    (args.out / 'RESULT.json').write_text(json.dumps({
        'kind': 'ACTUAL native offline execution (not proof)',
        'binary_sha256': before, 'build_binding': binding, 'results': results}, indent=2) + '\n')
    print(json.dumps(results))

if __name__ == '__main__':
    main()
