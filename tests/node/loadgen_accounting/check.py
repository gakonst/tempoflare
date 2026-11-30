#!/usr/bin/env python3
"""Bounded fake-HTTP accounting checks; --self-test never opens sockets/runs native code."""
import argparse
import json
from pathlib import Path
import re
import signal
import socket
import subprocess
import tempfile
import threading
import time
import unittest

U64 = (1 << 64) - 1
LEGACY = ('sent', 'ok', 'err', 'batches', 'ms', 'offered', 'acked',
          'wait_ms', 'wait_max', 'short')
WRITE = ('wr_bytes', 'wr_calls', 'wr_reqs', 'wr_txs', 'wr_retry0',
         'wr_retryp', 'wr_pbytes', 'wr_rreqs', 'wr_rtxs', 'wr_preqs',
         'wr_ptxs', 'wr_sat')
CASES = ('normal200', 'rpc_errors', 'http_non200', 'closed', 'truncated')
BATCH = 3
# Intentionally invalid Ethereum envelopes, valid hex, finite and long enough
# for lg_render's size/64 batch-offset allocation. No signing/admission claim.
TXS = ['0x' + (f'{i + 1:02x}' * 80) for i in range(7)]
CASE_SECONDS = 5.0
GLOBAL_SECONDS = 40.0
MAX_INPUT = 131072
INTERRUPTED = None


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fields(words, expected):
    result = {}
    for word in words:
        require(re.fullmatch(r'[a-z][a-z0-9_]*=[0-9]+', word) is not None,
                f'invalid counter {word!r}')
        key, value = word.split('=')
        require(key not in result, f'duplicate counter {key}')
        result[key] = int(value)
        require(result[key] <= U64, f'counter overflow {key}')
    require(tuple(result) == expected, f'counter keys/order: {tuple(result)} != {expected}')
    return result


def parse_output(raw):
    """Strict final-T schema; B remains unchanged. Never missing->zero."""
    text = raw.decode('ascii')
    require(text.endswith('\n'), 'unterminated output')
    totals = None
    seconds = []
    partial_seen = False
    for line in text.splitlines():
        words = line.split()
        require(words and totals is None, 'empty line or output after final T')
        if words[0] == 'B':
            require(len(words) >= 2 and words[1].isascii() and words[1].isdigit(),
                    'invalid B timestamp')
            require(not partial_seen, 'B after final partial interval')
            partial_seen = words[-1] == 'partial=1'
            values = words[2:-1] if partial_seen else words[2:]
            seconds.append(fields(values, ('sent', 'ok', 'err', 'wait_ms')))
        else:
            require(words[0] == 'T', f'unexpected output {line!r}')
            totals = fields(words[1:], LEGACY + WRITE)
    require(totals is not None and seconds, 'missing final T or B')
    require(totals['wr_sat'] in (0, 1), 'invalid saturation flag')
    for key in ('sent', 'ok', 'err'):
        require(sum(row[key] for row in seconds) == totals[key], f'B/T {key} mismatch')
    return totals


def take_request(buffer):
    """One Content-Length framed HTTP request; leaves any subsequent bytes."""
    end = buffer.find(b'\r\n\r\n')
    if end < 0:
        return None
    lines = buffer[:end].split(b'\r\n')
    require(lines[0] == b'POST / HTTP/1.1', 'unexpected request line')
    headers = {}
    for line in lines[1:]:
        key, value = line.split(b':', 1)
        key = key.lower()
        require(key not in headers, 'duplicate HTTP header')
        headers[key] = value.strip()
    length = headers.get(b'content-length', b'')
    require(re.fullmatch(rb'[0-9]+', length) is not None, 'invalid Content-Length')
    size = end + 4 + int(length)
    require(size <= MAX_INPUT, 'oversized request')
    if len(buffer) < size:
        return None
    raw = buffer[:size]
    calls = json.loads(raw[end + 4:])
    require(isinstance(calls, list) and calls, 'expected nonempty JSON batch')
    for call in calls:
        require(isinstance(call, dict) and call.get('jsonrpc') == '2.0' and
                type(call.get('id')) is int and call['id'] >= 0 and
                call.get('method') == 'eth_sendRawTransaction' and
                isinstance(call.get('params'), list) and len(call['params']) == 1 and
                isinstance(call['params'][0], str) and
                re.fullmatch(r'0x[0-9a-f]+', call['params'][0]) is not None,
                'unexpected JSON-RPC call')
    return raw, calls, buffer[size:]


def response(case, calls):
    if case == 'closed':
        return b''
    replies = []
    for call in calls:
        item = {'jsonrpc': '2.0', 'id': call['id']}
        if case == 'rpc_errors':
            item['error'] = {'code': -32000, 'message': 'fixture rejection'}
        else:
            item['result'] = '0x' + '11' * 32
        replies.append(item)
    body = json.dumps(replies, separators=(',', ':')).encode()
    status = '503 Fixture' if case == 'http_non200' else '200 OK'
    declared = len(body) + (17 if case == 'truncated' else 0)
    return (f'HTTP/1.1 {status}\r\nContent-Type: application/json\r\n'
            f'Content-Length: {declared}\r\n\r\n').encode() + body


class FakeHTTP:
    """Single owned loopback listener/thread; no external services/processes."""
    def __init__(self, case, out, deadline):
        self.case, self.out, self.deadline = case, out, deadline
        self.stop = threading.Event()
        self.records, self.errors = [], []
        self.received = 0
        self.listener = socket.socket()
        try:
            self.listener.bind(('127.0.0.1', 0))
            self.listener.listen(4)
            self.listener.settimeout(0.1)
        except BaseException:
            self.listener.close()
            raise
        self.address = f'127.0.0.1:{self.listener.getsockname()[1]}'
        self.thread = threading.Thread(target=self.serve, name='loadgen-fixture', daemon=True)

    def alive(self):
        return not self.stop.is_set() and time.monotonic() < self.deadline

    def serve(self):
        try:
            connection = 0
            while self.alive():
                try:
                    sock, _ = self.listener.accept()
                except socket.timeout:
                    continue
                connection += 1
                buffer = b''
                # Retain actual application bytes received, including any incomplete
                # request; never label them physical wire bytes or accepted writes.
                with sock, (self.out / f'connection-{connection}.received').open('wb') as received:
                    sock.settimeout(0.1)
                    while self.alive():
                        try:
                            chunk = sock.recv(8192)
                        except socket.timeout:
                            continue
                        if not chunk:
                            require(not buffer, 'EOF inside request')
                            break
                        received.write(chunk)
                        self.received += len(chunk)
                        require(self.received <= MAX_INPUT, 'server input limit')
                        buffer += chunk
                        parsed = take_request(buffer)
                        if parsed is None:
                            continue
                        raw, calls, buffer = parsed
                        require(not buffer, 'unexpected pipelining at depth 1')
                        index = len(self.records)
                        require(index < 8, 'server request limit')
                        name = f'request-{index}.http'
                        (self.out / name).write_bytes(raw)
                        self.records.append({'file': name, 'bytes': len(raw),
                                             'ids': [q['id'] for q in calls],
                                             'calls': calls, 'connection': connection})
                        reply = response(self.case, calls)
                        if reply:
                            sock.sendall(reply)
                        if self.case in ('closed', 'truncated'):
                            # Full request was read before closing; no deliberate
                            # write-side reset/partial prefix injection.
                            sock.shutdown(socket.SHUT_WR)
                            break
        except Exception as exc:
            self.errors.append(f'{type(exc).__name__}: {exc}')
        finally:
            self.listener.close()

    def close(self):
        self.stop.set()
        if self.thread.ident is None:
            self.listener.close()
            return
        self.thread.join(timeout=1.0)
        require(not self.thread.is_alive(), 'server cleanup unconfirmed')


def validate_case(case, totals, records, received):
    ids = [ident for record in records for ident in record['ids']]
    require(ids == list(range(len(TXS))), f'fixture IDs/order {ids}')
    require([len(row['calls']) for row in records] == [3, 3, 1], 'fixture batch shape')
    calls = [call for record in records for call in record['calls']]
    require([call['params'][0] for call in calls] == TXS, 'fixture payload mismatch')
    nreq, ntx = len(records), len(ids)
    rawbytes = sum(row['bytes'] for row in records)
    require(received == rawbytes, 'unexpected incomplete/extra server input')
    expected = dict(wr_reqs=nreq, wr_txs=ntx, wr_sat=0,
                    sent=ntx, batches=nreq,
                    ok=ntx if case == 'normal200' else 0,
                    err=0 if case == 'normal200' else ntx)
    if case in ('closed', 'truncated'):
        # All scheduled finite requests must complete, with no extra/unfinished
        # observed input (checks above). Only under those preconditions can
        # abandoned accepted prefixes reconcile this byte ledger. Do NOT demand
        # TCP write failures or exact retry counts from a fake HTTP server.
        expected['wr_bytes'] = rawbytes + totals['wr_pbytes']
        require(totals['wr_preqs'] <= totals['wr_rreqs'] <= nreq, 'request retry subset')
        require(totals['wr_ptxs'] <= totals['wr_rtxs'] <= ntx, 'call retry subset')
        require(totals['wr_retryp'] <= totals['wr_pbytes'], 'positive prefix minimum')
        require(bool(totals['wr_retryp']) == bool(totals['wr_pbytes']), 'prefix/reset relation')
    else:
        expected.update(wr_bytes=rawbytes, wr_retry0=0, wr_retryp=0, wr_pbytes=0,
                        wr_rreqs=0, wr_rtxs=0, wr_preqs=0, wr_ptxs=0)
    for key, value in expected.items():
        require(totals[key] == value, f'{case}: {key}={totals[key]} expected {value}')
    # Multiple positive returns can complete a request. No 1 write/request assumption.
    require(nreq <= totals['wr_calls'] <= totals['wr_bytes'], 'positive write-call bounds')
    require(totals['ms'] >= 1, 'legacy elapsed minimum')
    return {'requests': nreq, 'jsonrpc_calls': ntx, 'server_received_bytes': received,
            'app_accepted_bytes': totals['wr_bytes'], 'expected': expected}


def cleanup_child(child):
    """Only this directly owned, non-forking driver PID, never a broad PGID kill."""
    if child is None or child.poll() is not None:
        return
    child.terminate()
    try:
        child.wait(timeout=0.5)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait(timeout=0.5)


def run_case(binary, case, out, global_deadline):
    out.mkdir()
    deadline = min(global_deadline, time.monotonic() + CASE_SECONDS)
    require(deadline > time.monotonic(), 'global deadline')
    fixture = out / 'txs.txt'
    fixture.write_text(''.join(f'X fixture raw {tx}\n' for tx in TXS))
    server = FakeHTTP(case, out, deadline)
    child = None
    receipt = {'case': case, 'passed': False, 'native_executed': False}
    try:
        server.thread.start()
        # rate=0, seconds=2, depth=1; outer deadline also bounds connect/drain,
        # which the driver's seconds option alone does NOT bound.
        command = [str(binary), server.address, str(fixture), '1', str(BATCH), '0', '2', '1']
        receipt['command'] = command
        with (out / 'stdout').open('wb') as stdout, (out / 'stderr').open('wb') as stderr:
            child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=stdout,
                                     stderr=stderr, start_new_session=True,
                                     restore_signals=True)
            receipt['native_executed'] = True
            receipt['pid'] = child.pid
            while True:
                require(INTERRUPTED is None, f'interrupted by signal {INTERRUPTED}')
                remaining = deadline - time.monotonic()
                require(remaining > 0, 'case/global deadline exceeded')
                try:
                    receipt['exit'] = child.wait(timeout=min(0.1, remaining))
                    break
                except subprocess.TimeoutExpired:
                    pass
        require(receipt['exit'] == 0, f'native exit {receipt["exit"]}')
        server.close()
        require(not server.errors, f'server errors: {server.errors}')
        from event_bins_check import parse_bins
        bins, totals = parse_bins((out / 'stdout').read_bytes())
        receipt['event_bins'] = {'full_bins': len(bins) - 1, 'final_partial': bins[-1]}
        receipt['totals'] = totals
        receipt['checks'] = validate_case(case, totals, server.records, server.received)
        receipt['passed'] = True
    except BaseException as exc:
        receipt['error'] = f'{type(exc).__name__}: {exc}'
        raise
    finally:
        # If any cleanup is unconfirmed it must propagate as failure, not PASS.
        receipt['passed_before_cleanup'] = receipt['passed']
        receipt['passed'] = False
        try:
            try:
                cleanup_child(child)
            finally:
                server.close()
            receipt['child_reaped'] = child is None or child.poll() is not None
            receipt['server_stopped'] = not server.thread.is_alive()
            receipt['passed'] = receipt['passed_before_cleanup']
        except BaseException as exc:
            receipt['cleanup_error'] = f'{type(exc).__name__}: {exc}'
            raise
        finally:
            receipt['records'] = server.records
            receipt['server_received_bytes'] = server.received
            receipt['server_errors'] = server.errors
            (out / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    return receipt


def sample_output(**overrides):
    data = dict.fromkeys(LEGACY + WRITE, 0)
    data.update(sent=7, ok=7, batches=3, ms=1, wr_bytes=900, wr_calls=4, wr_reqs=3, wr_txs=7)
    data.update(overrides)
    return (f'B 1 sent={data["sent"]} ok={data["ok"]} err={data["err"]} wait_ms=0\nT' +
            ''.join(f' {key}={value}' for key, value in data.items()) + '\n').encode()


class Controls(unittest.TestCase):
    def test_parser(self):
        self.assertEqual(parse_output(sample_output())['wr_calls'], 4)
        self.assertEqual(parse_output(sample_output(wr_sat=1))['wr_sat'], 1)
        bad = [sample_output().replace(b' wr_sat=0', b''),
               sample_output().replace(b' wr_sat=0', b' wr_sat=0 wr_sat=0'),
               sample_output().replace(b'wr_bytes=900', b'wr_bytes=-1'),
               sample_output().replace(b'wr_bytes=900', f'wr_bytes={U64 + 1}'.encode()),
               sample_output(wr_sat=2), sample_output() + b'T\n', sample_output()[:-1],
               sample_output().replace(b'B 1 sent=7', b'B 1 sent=6'),
               sample_output().replace(b' wr_sat=0', b' unknown=0 wr_sat=0'),
               sample_output().replace(b' sent=7 ok=7', b' ok=7 sent=7'),
               sample_output().split(b'\n', 1)[1],
               sample_output().replace(b'B 1 ', b'B -1 '),
               b'noise\n' + sample_output()]
        for raw in bad:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                parse_output(raw)

    def test_server_derived_expectations(self):
        # No socket, binary or manufactured write-return sequence: synthesize
        # raw requests, then derive IDs/cardinality/byte expectations by parsing.
        records = []
        for start in range(0, len(TXS), BATCH):
            calls = [{'jsonrpc': '2.0', 'id': i, 'method': 'eth_sendRawTransaction',
                      'params': [TXS[i]]} for i in range(start, min(start + BATCH, len(TXS)))]
            body = json.dumps(calls, separators=(',', ':')).encode()
            raw = (b'POST / HTTP/1.1\r\nContent-Length: ' + str(len(body)).encode() +
                   b'\r\n\r\n' + body)
            parsed, calls, rest = take_request(raw)
            self.assertEqual(rest, b'')
            records.append({'bytes': len(parsed), 'ids': [q['id'] for q in calls], 'calls': calls})
        size = sum(row['bytes'] for row in records)
        for case in CASES:
            totals = parse_output(sample_output(wr_bytes=size,
                                  ok=7 if case == 'normal200' else 0,
                                  err=0 if case == 'normal200' else 7))
            result = validate_case(case, totals, records, size)
            self.assertEqual(result['server_received_bytes'], size)
            # Positive write calls MAY exceed completed request count.
            for count in (3, 4, size):
                validate_case(case, dict(totals, wr_calls=count), records, size)
            changes = [{'wr_calls': 2}, {'wr_calls': size + 1}, {'wr_reqs': 4},
                           {'wr_txs': 8}, {'wr_bytes': size + 1}, {'wr_retry0': 1},
                           {'wr_retryp': 1}, {'wr_pbytes': 1}, {'wr_rreqs': 1},
                           {'wr_rtxs': 1}, {'wr_preqs': 1}, {'wr_ptxs': 1},
                           {'wr_sat': 1}, {'sent': 8}, {'batches': 4}, {'ms': 0}]
            if case in ('closed', 'truncated'):
                # Retry observations cannot be controlled by HTTP responses.
                changes = [change for change in changes if not any(
                    key.startswith(('wr_retry', 'wr_rr', 'wr_rt', 'wr_pr', 'wr_pt'))
                    for key in change)]
                validate_case(case, dict(totals, wr_retry0=1, wr_rreqs=1, wr_rtxs=3), records, size)
                validate_case(case, dict(totals, wr_retryp=1, wr_pbytes=10,
                    wr_bytes=size + 10, wr_rreqs=1, wr_rtxs=3, wr_preqs=1, wr_ptxs=3), records, size)
            for change in changes:
                with self.subTest(case=case, change=change), self.assertRaises(ValueError):
                    validate_case(case, dict(totals, **change), records, size)
            with self.assertRaises(ValueError):
                validate_case(case, totals, records, size + 1)
        bad = [dict(row) for row in records]
        bad[0]['ids'] = [1, 0, 2]
        with self.assertRaises(ValueError):
            validate_case('normal200', parse_output(sample_output(wr_bytes=size)), bad, size)

    def test_http_framing_and_response(self):
        calls = [{'jsonrpc': '2.0', 'id': 0, 'method': 'eth_sendRawTransaction', 'params': [TXS[0]]}]
        body = json.dumps(calls).encode()
        raw = b'POST / HTTP/1.1\r\nContent-Length: ' + str(len(body)).encode() + b'\r\n\r\n' + body
        self.assertIsNone(take_request(raw[:-1]))
        self.assertEqual(take_request(raw + raw), (raw, calls, raw))
        self.assertEqual(response('closed', calls), b'')
        for case in ('normal200', 'rpc_errors', 'http_non200'):
            header, payload = response(case, calls).split(b'\r\n\r\n')
            self.assertIn(f'Content-Length: {len(payload)}'.encode(), header)
            self.assertTrue(header.startswith(b'HTTP/1.1 503' if case == 'http_non200'
                                              else b'HTTP/1.1 200'))
            replies = json.loads(payload)
            self.assertEqual([reply['id'] for reply in replies], [0])
            self.assertIn('error' if case == 'rpc_errors' else 'result', replies[0])
        reply = response('truncated', calls)
        header, payload = reply.split(b'\r\n\r\n')
        self.assertIn(f'Content-Length: {len(payload) + 17}'.encode(), header)
        with self.assertRaises(ValueError):
            take_request(raw.replace(b'Content-Length:', b'Content-Length: 1\r\nContent-Length:'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', nargs='?', type=Path)
    parser.add_argument('--self-test', action='store_true', help='parser/expectation only; no sockets/native')
    parser.add_argument('--out', type=Path, help='fresh evidence directory (native mode only)')
    args = parser.parse_args()
    if args.self_test:
        require(args.binary is None and args.out is None, '--self-test takes no binary/output')
        result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Controls))
        return 0 if result.wasSuccessful() else 1
    require(args.binary is not None, 'supply a built loadgen or --self-test')
    binary = args.binary.resolve(strict=True)
    out = args.out.resolve() if args.out else Path(tempfile.mkdtemp(prefix='loadgen-accounting-'))
    if args.out:
        out.mkdir(parents=True, exist_ok=False)
    print(f'loadgen_accounting evidence: {out}', flush=True)
    receipts = []
    # Each child restores default SIGPIPE; correctness must not depend on
    # Python's normally ignored disposition.
    old_handlers = {}
    def interrupted(signum, _frame):
        # Record only: repeated signals cannot interrupt owned cleanup.
        global INTERRUPTED
        INTERRUPTED = signum
    for signum in (signal.SIGINT, signal.SIGTERM):
        old_handlers[signum] = signal.signal(signum, interrupted)
    try:
        deadline = time.monotonic() + GLOBAL_SECONDS
        for case in CASES:
            require(INTERRUPTED is None, f'interrupted by signal {INTERRUPTED}')
            receipts.append(run_case(binary, case, out / case, deadline))
            print(f'{case}: PASS', flush=True)
        require(INTERRUPTED is None, f'interrupted by signal {INTERRUPTED}')
        (out / 'summary.json').write_text(json.dumps({'passed': True, 'cases': receipts}, indent=2) + '\n')
        return 0
    except BaseException as exc:
        (out / 'summary.json').write_text(json.dumps({'passed': False, 'cases': receipts,
            'error': f'{type(exc).__name__}: {exc}'}, indent=2) + '\n')
        raise
    finally:
        for signum, handler in old_handlers.items():
            signal.signal(signum, handler)


if __name__ == '__main__':
    raise SystemExit(main())
