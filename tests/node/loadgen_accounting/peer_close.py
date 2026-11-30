#!/usr/bin/env python3
"""Linux x86-64 deterministic FIN/write regression, not a throughput test.

ptrace only schedules this test's child; no syscall return is fabricated. At
write #2 the peer sends a stale ACK then FIN. Wait for CLOSE_WAIT before
allowing write #2, and for the resulting peer RST before write #3. Linux then
returns EPIPE (and, without MSG_NOSIGNAL, delivers default SIGPIPE). Suppress
only the old socket's close to quarantine its descriptor: reconnect must use
a distinct descriptor. The child exits owning both descriptors.
"""
import argparse
import ctypes
import errno
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import threading
import time

from check import TXS, require, take_request, response, parse_output

LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.ptrace.restype = ctypes.c_long
U64 = (1 << 64) - 1
class Regs(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in (
        'r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi '
        'orig_rax rip cs eflags rsp ss fs_base gs_base ds es fs gs').split()]

def ptrace(op, pid, addr=0, data=0):
    result = LIBC.ptrace(op, pid, ctypes.c_void_p(addr), data)
    if result == -1:
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    return result

def traced():
    ptrace(0, 0)  # TRACEME: exec stops before any driver instructions.

def await_condition(predicate, deadline, message):
    while not predicate():
        require(time.monotonic() < deadline, message)
        time.sleep(0.001)

def tcp_state(pid, fd):
    link = os.readlink(f'/proc/{pid}/fd/{fd}')
    inode = link.removeprefix('socket:[').removesuffix(']')
    for row in Path(f'/proc/{pid}/net/tcp').read_text().splitlines()[1:]:
        fields = row.split()
        if fields[9] == inode:
            return fields[3]
    return None

class Peer:
    def __init__(self, out, deadline):
        self.out, self.deadline = out, deadline
        self.records, self.errors = [], []
        self.close_now, self.closed, self.stop = (threading.Event() for _ in range(3))
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(4)
        self.listener.settimeout(0.05)
        self.address = f'127.0.0.1:{self.listener.getsockname()[1]}'
        self.thread = threading.Thread(target=self.serve, daemon=True)

    def serve(self):
        try:
            connection = 0
            while not self.stop.is_set() and time.monotonic() < self.deadline:
                try:
                    sock, _ = self.listener.accept()
                except socket.timeout:
                    continue
                connection += 1
                with sock:
                    sock.settimeout(0.05)
                    buffer = b''
                    while not self.stop.is_set() and time.monotonic() < self.deadline:
                        try:
                            data = sock.recv(8192)
                        except socket.timeout:
                            continue
                        if not data:
                            break
                        buffer += data
                        require(len(buffer) < 131072, 'input bound')
                        while True:
                            parsed = take_request(buffer)
                            if parsed is None:
                                break
                            raw, calls, buffer = parsed
                            index = len(self.records)
                            require(index < 8, 'request bound')
                            (self.out / f'request-{index}.http').write_bytes(raw)
                            self.records.append(dict(connection=connection, bytes=len(raw),
                                                     ids=[c['id'] for c in calls]))
                            if connection == 1:
                                await_condition(lambda: self.close_now.is_set() or self.stop.is_set(),
                                                self.deadline, 'close barrier')
                                if self.stop.is_set():
                                    return
                                # This ACK must NOT later count toward fresh connection's queue.
                                sock.sendall(response('normal200', calls))
                                sock.shutdown(socket.SHUT_RDWR)
                                break
                            sock.sendall(response('normal200', calls))
                        if connection == 1:
                            break
                if connection == 1:
                    self.closed.set()
        except BaseException as exc:
            self.errors.append(f'{type(exc).__name__}: {exc}')
        finally:
            self.listener.close()

    def close(self):
        self.stop.set()
        if self.thread.ident is None:
            self.listener.close()
        else:
            self.thread.join(1)
            require(not self.thread.is_alive(), 'peer cleanup')

def run(binary, out, expect_sigpipe=False, abort_before_close=False):
    out.mkdir(parents=True, exist_ok=False)
    deadline = time.monotonic() + 8
    fixture = out / 'txs.txt'
    fixture.write_text(''.join(f'X fixture raw {tx}\n' for tx in TXS))
    peer = Peer(out, deadline)
    child = None
    result = dict(passed=False, writes=[], suppressed_close=False, records=[])
    try:
        command = [str(binary.resolve()), peer.address, str(fixture.resolve()), '1', '1', '0', '2', '3']
        result['command'] = command
        with (out / 'stdout').open('wb') as stdout, (out / 'stderr').open('wb') as stderr:
            # restore_signals=True is deliberate: inherited Python SIG_IGN must
            # not mask the production default-SIGPIPE failure.
            child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=stdout,
                stderr=stderr, restore_signals=True, preexec_fn=traced)
            pid, status = os.waitpid(child.pid, 0)
            require(os.WIFSTOPPED(status) and os.WSTOPSIG(status) == signal.SIGTRAP, 'exec stop')
            ignored = int(next(line.split()[1] for line in Path(f'/proc/{pid}/status').read_text().splitlines()
                               if line.startswith('SigIgn:')), 16)
            require(not ignored & (1 << (signal.SIGPIPE - 1)), 'SIGPIPE must be default')
            result['default_sigpipe'] = True
            ptrace(0x4200, pid, 0, 1 | 0x100000)  # TRACESYSGOOD | EXITKILL
            peer.thread.start()
            entering, oldfd, socket_writes, pending = True, None, 0, None
            ptrace(24, pid, 0, 0)  # SYSCALL
            while True:
                await_condition(lambda: bool((waited := os.waitpid(pid, os.WNOHANG))[0]) and
                                result.update(wait_status=waited[1]) is None,
                                deadline, 'trace deadline')
                status = result.pop('wait_status')
                if os.WIFEXITED(status) or os.WIFSIGNALED(status):
                    child.returncode = os.waitstatus_to_exitcode(status)
                    result['exit'] = child.returncode
                    break
                sig = os.WSTOPSIG(status)
                if sig != signal.SIGTRAP | 0x80:
                    ptrace(24, pid, 0, sig)
                    continue
                regs = Regs()
                ptrace(12, pid, 0, ctypes.byref(regs))  # GETREGS
                if entering:
                    number, fd = regs.orig_rax, regs.rdi
                    if number in (1, 44) and fd > 2:
                        socket_writes += 1
                        if oldfd is None:
                            oldfd = fd
                        if socket_writes == 2:
                            if abort_before_close:
                                await_condition(lambda: bool(peer.records), deadline, 'first request')
                                raise ValueError('injected abort before close barrier')
                            peer.close_now.set()
                            await_condition(peer.closed.is_set, deadline, 'peer did not close')
                            await_condition(lambda: tcp_state(pid, fd) == '08', deadline, 'FIN not received')
                        if socket_writes == 3:
                            await_condition(lambda: tcp_state(pid, fd) is None, deadline, 'RST not received')
                        pending = dict(syscall=number, fd=fd, bytes=regs.rdx, flags=regs.r10 if number == 44 else 0)
                        result['writes'].append(pending)
                    if number == 3 and fd == oldfd and not result['suppressed_close']:
                        # ENOSYS instead of close: quarantine old FD, no network
                        # result injection and no changes to retry's send fd.
                        regs.orig_rax = U64
                        ptrace(13, pid, 0, ctypes.byref(regs))
                        result['suppressed_close'] = True
                elif pending is not None:
                    pending['return'] = ctypes.c_longlong(regs.rax).value
                    pending = None
                entering = not entering
                ptrace(24, pid, 0, 0)
        peer.close()
        require(not peer.errors, f'peer errors: {peer.errors}')
        writes = result['writes']
        require(len(writes) >= 3 and writes[2]['return'] == -errno.EPIPE, 'real EPIPE not observed')
        if expect_sigpipe:
            require(result['exit'] == -signal.SIGPIPE, 'baseline did not die of SIGPIPE')
            require(not (out / 'stdout').read_bytes(), 'unexpected baseline totals')
        else:
            require(result['exit'] == 0, f'driver exit {result["exit"]}')
            require(result['suppressed_close'], 'old descriptor not quarantined')
            require(writes[3]['fd'] != writes[2]['fd'], 'reconnect descriptor not distinct')
            require(all(w['fd'] == writes[3]['fd'] for w in writes[3:]), 'stale descriptor reused')
            require([r['ids'] for r in peer.records] == [[0], [2], [3], [4], [5], [6]], 'fresh request identities')
            from event_bins_check import parse_bins
            bins, totals = parse_bins((out / 'stdout').read_bytes())
            result['event_bins'] = {'full_bins': len(bins) - 1, 'final_partial': bins[-1]}
            result['totals'] = totals
            for key, value in dict(sent=7, ok=5, err=2, batches=7, wr_reqs=7, wr_txs=7,
                                   wr_retry0=1, wr_retryp=0, wr_pbytes=0, wr_rreqs=1,
                                   wr_rtxs=1, wr_preqs=0, wr_ptxs=0, wr_sat=0).items():
                require(totals[key] == value, f'{key}: {totals[key]} != {value}')
            require(totals['wr_bytes'] == sum(w['return'] for w in writes if w['return'] > 0), 'accepted bytes')
            require(totals['wr_calls'] == sum(w['return'] > 0 for w in writes), 'positive calls')
            require(all(w['flags'] == 16384 for w in writes), 'MSG_NOSIGNAL missing')
        result['passed'] = True
    except BaseException as exc:
        result['error'] = f'{type(exc).__name__}: {exc}'
        raise
    finally:
        passed_before_cleanup = result['passed']
        result['passed'] = False
        cleanup_errors = []
        try:
            # A traced stopped child needs SIGKILL+CONT to be reaped by Popen.
            if child is not None and child.returncode is None:
                child.kill()
                try:
                    ptrace(7, child.pid, 0, signal.SIGKILL)
                except OSError:
                    pass
                child.wait(timeout=1)
        except BaseException as exc:
            cleanup_errors.append(f'child: {type(exc).__name__}: {exc}')
        finally:
            try:
                peer.close()
            except BaseException as exc:
                cleanup_errors.append(f'peer: {type(exc).__name__}: {exc}')
            finally:
                result['child_reaped'] = child is None or child.returncode is not None
                result['server_stopped'] = not peer.thread.is_alive()
                result['records'], result['server_errors'] = peer.records, peer.errors
                result['cleanup_errors'] = cleanup_errors
                result['passed'] = passed_before_cleanup and not cleanup_errors
                (out / 'receipt.json').write_text(json.dumps(result, indent=2) + '\n')
        require(not cleanup_errors, f'cleanup failed: {cleanup_errors}')
    return result

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--check-cleanup', action='store_true', help='abort before peer-close barrier')
    parser.add_argument('--expect-sigpipe', action='store_true', help='baseline reproduction only')
    args = parser.parse_args()
    if args.check_cleanup:
        require(not args.expect_sigpipe, 'incompatible modes')
        try:
            run(args.binary, args.out, abort_before_close=True)
        except ValueError as exc:
            require(str(exc) == 'injected abort before close barrier', str(exc))
        else:
            raise ValueError('injected abort not observed')
        receipt = json.loads((args.out / 'receipt.json').read_text())
        require(not receipt['passed'] and receipt['child_reaped'] and receipt['server_stopped']
                and not receipt['cleanup_errors'], 'failure cleanup not confirmed')
        print('injected early-abort cleanup: PASS')
    else:
        print(json.dumps(run(args.binary, args.out, args.expect_sigpipe), indent=2))
