#!/usr/bin/env python3
"""Bounded OFFLINE native seam, UNEXECUTED by static integration.

Requires a new explicit heavy GO and an existing outer resource supervisor.
Actual launcher/mixnet/fetch shell entrypoints and their cold-build recipes
run unchanged from a private small fixture root. Only curl, sleep and the
validator/follower execution endpoints are explicit backends. jq is real.
Already-removed launcher fallback is covered, not validator key/status3 logic.
No compiler is invoked by --syntax-check. No live RPC or download is used.
"""
import argparse
import ast
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[3]
INPUTS = (
    'scripts/node-devnet/tl-validator-full.sh', 'scripts/node-devnet/build-launcher.sh',
    'scripts/mixnet/tl-follow.sh', 'build-mixnet-follow.sh',
    'scripts/node-follow/fetch-live.sh', 'build-fetch-live.sh', 'scripts/build0.sh',
    'src-tl/rt.tl', 'src-tl/sys.tl', 'src-tl/exec/span.tl', 'src-tl/lib/json.tl',
    'src-tl/launcher/linux.tl', 'src-tl/launcher/config.tl',
    'src-tl/drivers/validator_launcher.tl', 'src-tl/fetch_live/bytes.tl',
    'src-tl/fetch_live/config.tl', 'src-tl/fetch_live/linux.tl', 'src-tl/fetch_live/live.tl',
    'src-tl/drivers/fetch_live.tl', 'src-tl/mixnet_follow/checked.tl',
    'src-tl/mixnet_follow/process.tl', 'src-tl/mixnet_follow/follow.tl',
    'src-tl/drivers/mixnet_follow.tl', 'src-tl/node/genesis.sh',
    'src-tl/node/forks.sh', 'src-tl/node/fetch.sh',
)
# This fixed backend never opens a socket or invokes curl/sleep/node itself.
BACKEND = r'''#!/usr/bin/env python3
import json,os,sys
from pathlib import Path
p=Path(os.environ['SEAM_ARTIFACTS']); role=Path(sys.argv[0]).name
phase=os.environ['SEAM_PHASE']; root=os.environ['SEAM_ROOT']; first=int(os.environ['SEAM_FIRST'])
assert os.environ['SEAM_LITERAL']=='inherited $;* literal'
assert os.environ['TL0C']==root+'/seed/tlc'
assert os.environ['TLC']==root+'/file list ; literal'
assert os.environ['MIXNET_FOLLOW_ROOT']==root
assert os.environ['PRE']=='0' and os.environ['EPOCH']=='12'
event=dict(role=role,phase=phase,cwd=os.getcwd(),argv=sys.argv[1:],
           fetch_root=os.getenv('FETCH_LIVE_ROOT'),BATCH=os.getenv('BATCH'),
           POLL=os.getenv('POLL'),WITNESS=os.getenv('WITNESS'))
if role=='curl':
    args=sys.argv[1:]; assert args[-1]=='http://offline.invalid'
    payload=args[args.index('--data')+1]
    if payload.startswith('@'):payload=Path(payload[1:]).read_text()
    req=json.loads(payload)
    event['methods']=[r['method'] for r in req] if isinstance(req,list) else [req['method']]
    def answer(r):
        method=r['method']; result=None
        if method=='eth_blockNumber':result=hex(first)
        elif method=='eth_getBlockByNumber':
            n=int(r['params'][0],16)
            result=dict(number=hex(n),hash='0x'+format(n,'064x'),transactions=[],
                        parentHash='0x'+format(max(0,n-1),'064x'),extraData='0x00')
        elif method=='debug_getRawBlock':result='0xf800'
        else:raise AssertionError('unexpected RPC method')
        return dict(jsonrpc='2.0',id=r['id'],result=result)
    print(json.dumps([answer(r) for r in req] if isinstance(req,list) else answer(req)))
elif role=='sleep':
    # The actual infinite fetcher has caught up after one batch. A controlled
    # terminal backend failure closes its stream; follower status7 stops mixnet.
    assert sys.argv[1:]==['0.007'] and os.environ['FETCH_LIVE_ROOT']==root
elif role=='follower':
    assert sys.argv[1:]==[]
    stream=sys.stdin.buffer.read()
    assert len(stream)<65536
    assert b'E 12\n' in stream and b'P 17 ' in stream
    assert ('B '+str(first)+' ').encode() in stream and b'R 0xf800\n' in stream
    assert not any(x.startswith(b'G ') for x in stream.splitlines())
    snap=(root+'/journal ; literal.snap').encode()
    assert (b'U '+snap+b'\n' in stream)==(phase=='warm')
    (p/(phase+'.stream')).write_bytes(stream)
else:raise AssertionError('validator/file-list endpoint unexpectedly executed')
with (p/(phase+'.events.jsonl')).open('a') as f:f.write(json.dumps(event,sort_keys=True)+'\n')
if role in ('sleep','follower'):sys.exit(7)
'''


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def children(pid):
    try:
        return [int(x) for x in Path(f'/proc/{pid}/task/{pid}/children').read_text().split()]
    except FileNotFoundError:
        return []


def owned_run(command, env, cwd, out, phase):
    """Small fixture-local owner; outer supervisor still supplies heavy limits."""
    handles = {}
    cleanup_signals = 0
    with (out/(phase+'.stdout')).open('wb') as stdout, (out/(phase+'.stderr')).open('wb') as stderr:
        proc = subprocess.Popen(command, cwd=cwd, env=env, stdout=stdout, stderr=stderr,
                                start_new_session=True)
        start = time.monotonic()
        failure = None
        try:
            while True:
                todo = [os.getpid()]
                while todo:
                    pid = todo.pop()
                    for child in children(pid):
                        if child not in handles:
                            try:
                                handles[child] = os.pidfd_open(child)
                            except ProcessLookupError:
                                continue
                        todo.append(child)
                status = proc.poll()
                if status is not None:
                    # Adopted descendants must terminate/reap without test kills.
                    while True:
                        try:
                            p, _ = os.waitpid(-1, os.WNOHANG)
                            if p == 0:
                                break
                        except ChildProcessError:
                            break
                    if not children(os.getpid()):
                        break
                if time.monotonic()-start > 180:
                    raise RuntimeError('seam phase timeout or surviving descendants')
                time.sleep(0.01)
            if status != 7:
                raise RuntimeError('expected controlled follower status7')
        except BaseException as exc:
            failure = str(exc)
            # Subreaper adoption keeps newly orphaned descendants discoverable.
            for _ in range(200):
                todo = [os.getpid()]
                while todo:
                    for child in children(todo.pop()):
                        if child not in handles:
                            try:
                                handles[child] = os.pidfd_open(child)
                            except ProcessLookupError:
                                continue
                        todo.append(child)
                for fd in handles.values():
                    try:
                        signal.pidfd_send_signal(fd, signal.SIGKILL)
                        cleanup_signals += 1
                    except ProcessLookupError:
                        pass
                proc.poll()
                while True:
                    try:
                        p, _ = os.waitpid(-1, os.WNOHANG)
                        if p == 0:
                            break
                    except ChildProcessError:
                        break
                if not children(os.getpid()):
                    break
                time.sleep(0.01)
            raise
        finally:
            record = dict(returncode=proc.returncode, observed_pids=sorted(handles),
                          cleanup_signals=cleanup_signals,
                          live_children=children(os.getpid()), failure=failure)
            (out/(phase+'.ownership.json')).write_text(json.dumps(record,indent=2)+'\n')
            for fd in handles.values():
                os.close(fd)


def cache_manifest(fixture):
    result = {}
    for dirname in ('launcher-cache', 'target/mixnet-follow', 'target/fetch-live'):
        entries = [p for p in (fixture/dirname).iterdir() if p.is_file() and not p.name.endswith('.lock')]
        assert len(entries) == 1, dirname
        p = entries[0]
        assert p.read_bytes()[:4] == b'\x7fELF', dirname
        result[str(p.relative_to(fixture))] = dict(sha256=sha(p),mtime_ns=p.stat().st_mtime_ns)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--syntax-check', action='store_true')
    parser.add_argument('--authorized-run', action='store_true')
    parser.add_argument('--compiler', type=Path)
    parser.add_argument('--artifacts', type=Path)
    args = parser.parse_args()
    if args.syntax_check:
        ast.parse(Path(__file__).read_text())
        ast.parse(BACKEND)
        assert len(INPUTS) == len(set(INPUTS)) == 26
        assert all((ROOT/p).is_file() for p in INPUTS)
        print('PASS seam AST/input paths ONLY; native seam unexecuted')
        return
    if not args.authorized_run or os.environ.get('MF_SEAM_ROOT_GO') != '1':
        parser.error('explicit --authorized-run plus MF_SEAM_ROOT_GO=1 required')
    if args.compiler is None or args.artifacts is None:
        parser.error('absolute --compiler and fresh absolute --artifacts required')
    compiler = args.compiler
    out = args.artifacts
    assert compiler.is_absolute() and out.is_absolute() and not out.exists()
    assert compiler.read_bytes()[:4] == b'\x7fELF'
    assert sys.platform == 'linux' and shutil.which('jq') and shutil.which('flock')
    # Linux subreaper owns orphaned helper descendants without scanning others.
    assert ctypes.CDLL(None,use_errno=True).prctl(36,1,0,0,0) == 0
    out.mkdir(parents=True)
    fixture = out/'fixture root ; literal'
    fixture.mkdir()
    pins = {p:sha(ROOT/p) for p in INPUTS}
    pins['compiler'] = sha(compiler)
    for name in INPUTS:
        target = fixture/name
        target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(ROOT/name,target)
    (fixture/'seed').mkdir()
    shutil.copyfile(compiler,fixture/'seed/tlc')
    (fixture/'seed/tlc').chmod(0o755)
    backends = fixture/'backends'
    backends.mkdir()
    for name in ('curl','sleep','validator','follower'):
        (backends/name).write_text(BACKEND)
        (backends/name).chmod(0o755)
    (fixture/'file list ; literal').write_text('#!/bin/sh\nexit 99\n')
    (fixture/'file list ; literal').chmod(0o755)
    caller = fixture/'caller ; literal'
    caller.mkdir()
    (fixture/'home').mkdir()
    (fixture/'tmp').mkdir()
    (fixture/'slot ; literal').mkdir()
    genesis = caller/'genesis ; literal.json'
    genesis.write_text(json.dumps(dict(config=dict(chainId=42431,epochLength=12),
        nonce='0x0',timestamp='0x0',gasLimit='0x1000000',baseFeePerGas='0x1',
        extraData='0x00',alloc={})))
    journal = fixture/'journal ; literal'
    Path(str(journal)+'.removed').touch()
    env = dict(os.environ, HOME=str(fixture/'home'),TMPDIR=str(fixture/'tmp'),
        PATH=str(backends)+':/usr/bin:/bin',TL_LAUNCHER_CACHE=str(fixture/'launcher-cache'),
        TL0C=str(fixture/'seed/tlc'),TLC=str(fixture/'file list ; literal'),
        BIN=str(backends/'validator'),TL_FOLLOW_BIN=str(backends/'follower'),
        RPC='http://offline.invalid',ON_REMOVED='follow',SNAP_EVERY='17',
        PRE='wrong',EPOCH='wrong',BATCH='1',POLL='0.007',WITNESS='0',FIN='0',
        SEAM_LITERAL='inherited $;* literal',SEAM_ROOT=str(fixture),SEAM_ARTIFACTS=str(out),
        FETCH_LIVE_ROOT='/stale/root',MIXNET_FOLLOW_ROOT='/stale/root',TL_LAUNCHER_ROOT='/stale/root')
    # Disable optional proof files without clearing inherited compiler wrappers.
    env['PROOFS']=''
    command = ['/bin/sh',str(fixture/'scripts/node-devnet/tl-validator-full.sh'),
               '../slot ; literal','genesis ; literal.json',str(journal)]
    manifests = {}
    for phase, first in (('cold',1),('warm',42)):
        if phase == 'warm':
            Path(str(journal)+'.snap').write_bytes(b'\0'*16+(41).to_bytes(8,'little')+b'fixture')
        owned_run(command,dict(env,SEAM_PHASE=phase,SEAM_FIRST=str(first)),caller,out,phase)
        events=[json.loads(s) for s in (out/(phase+'.events.jsonl')).read_text().splitlines()]
        assert any(e['role']=='curl' and e['fetch_root']==str(fixture) for e in events)
        assert any(e['role']=='sleep' and e['fetch_root']==str(fixture) for e in events)
        assert sum(e['role']=='follower' for e in events)==1
        assert all(e['cwd']==str(caller) for e in events)
        assert all(e['BATCH']=='1' and e['POLL']=='0.007' and e['WITNESS']=='0' for e in events)
        assert not list((fixture/'tmp').iterdir()), 'fetch temporary files survived'
        assert all(sha(fixture/p)==pins[p] for p in INPUTS), 'fixture source changed'
        manifests[phase]=cache_manifest(fixture)
    assert manifests['cold']==manifests['warm'], 'warm phase rebuilt a production ELF'
    assert pins==dict({p:sha(ROOT/p) for p in INPUTS},compiler=sha(compiler))
    (out/'RESULT.json').write_text(json.dumps(dict(status='PASS',
        scope='already-removed launcher -> actual mixnet -> actual fetch; cold/warm; FIN=0 WITNESS=0; backend follower not authentic node',
        source_sha256=pins,cache=manifests,no_network=True),indent=2)+'\n')
    print('PASS bounded native seam cold/warm; NOT validator/finalization/full-node validation')


if __name__ == '__main__':
    main()
