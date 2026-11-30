#!/usr/bin/env python3
"""Portable installed-launcher diagnostic. Requires NEW root-owned outer GO.

Only stages small reviewed inputs, never seed/compiler/full repo. Runtime is
UNRUN until explicitly invoked; no lease, network or fallback compiler. This
adds cold/warm+SPF and actual fetch_witness caller coverage, not universal parity.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import shutil
import sys
import ownership

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent


def harness():
    spec = importlib.util.spec_from_file_location('fb_bootstrap_fixtures', HERE/'check.py')
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


def mock_curl(argv):
    """Reuse strict existing RPC fixture, with explicit proof-only smoke extension."""
    h = harness()
    if os.environ.get('FB_CALLER_SMOKE') != '1':
        return h.mock_curl(argv)
    prefix = ['-sf','-m','120','-X','POST','-H','content-type: application/json']
    if argv == prefix + ['--data-binary','@-','--url',h.RPC]:
        # Promoted proof ELF sends the bounded real request via stdin. Only
        # its proof phase may use this signature; BASE keeps --data below.
        payload = sys.stdin.buffer.read(8388609)
        assert len(payload) <= 8388608
        request = json.loads(payload)
        assert isinstance(request, list) and request
        assert all(r['method'] == 'eth_getProof' for r in request)
    else:
        assert len(argv) == 10 and argv[:8] == prefix + ['--data']
        assert argv[9] == h.RPC
        request = json.loads(Path(argv[8][1:]).read_text() if argv[8].startswith('@') else argv[8])
        assert isinstance(request, list) and request
        assert all(r['method'] != 'eth_getProof' for r in request)
    result = []
    for r in request:
        method = r['method']
        if method == 'eth_getProof':
            value = {'accountProof':['0xaabb'], 'storageProof':[{'proof':['0xccdd']}]}
        elif method == 'eth_getBlockByNumber':
            value = {'number':'0x2','hash':'0xb2','transactions':[]}
        elif method == 'debug_getRawBlock':
            value = '0x0002'
        elif method == 'debug_traceBlockByNumber':
            value = [{'result':{'0x'+'a'*40:{'balance':'0x1','nonce':0,'code':'0x','storage':{'0x0':'0x1'}}}}]
        else:
            raise AssertionError('unexpected caller RPC method')
        result.append({'jsonrpc':'2.0','id':r['id'],'result':value})
    with Path(os.environ['FB_SMOKE_LOG']).open('a') as f:
        f.write(json.dumps(request)+'\n')
    print(json.dumps(result)); return 0


def run_gate(compiler, expected_build, out):
    h = harness()
    before = h.native_pin(json_binary(expected_build), expected_build)
    # Authenticate the original direct ELF, successful receipt and exact frame.
    compiler = Path(compiler).resolve(strict=True)
    assert os.access(compiler, os.X_OK)
    compiler_before = h.file_identity(compiler)
    selected = os.environ.get('TLC', '')
    assert not selected or Path(shutil.which(selected) or selected).resolve() in {
        (ROOT/'tests/spf/tlc.sh').resolve(), (ROOT/'tests/crypto/tlc.sh').resolve()}, 'opaque inherited TLC not admitted by this finite test'
    original_env = dict(os.environ)
    result = {'passed':False,'scope':'installed-canonical-bootstrap',
                         'full_acceptance':False,'cold_warm_modes':[],
                         'actual_launcher_invocations':0,'direct_launcher_invocations':0,
                         'witness_caller':False,'compiler_key_invalidation':False,
                         'actual_compiler_delegations':0,'error':None}
    try:
        sources = (ROOT/'src-tl/fetch_blocks/sources.list').read_text().splitlines()
        witness_sources = (ROOT/'src-tl/fetch_witness/sources.list').read_text().splitlines()
        assert len(witness_sources) == len(set(witness_sources)) == 12
        assert all(p.startswith('src-tl/') and p.endswith('.tl') and '..' not in Path(p).parts
                   for p in witness_sources)
        # Ordered union stages the actual caller's entire production closure;
        # no copied seed/compiler or stub fetch/proof helper.
        base_paths = list(dict.fromkeys(sources + witness_sources + [
            'src-tl/fetch_blocks/sources.list','src-tl/fetch_witness/sources.list',
            'src-tl/node/fetch.sh','scripts/build0.sh','tests/spf/tlc.sh','tests/crypto/tlc.sh',
            'src-tl/node/fetch_witness.sh']))
        input_hashes = {p:hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in base_paths}
        mock = out/'mock'; mock.mkdir()
        (mock/'curl').write_text('#!/bin/sh\nexec '+shlex.join([sys.executable,'-B',str(Path(__file__).resolve()),'--mock-curl'])+' "$@"\n')
        (mock/'sleep').write_text('#!/bin/sh\nexec '+shlex.join([sys.executable,'-B',str(HERE/'check.py'),'--mock-sleep'])+' "$@"\n')
        for p in mock.iterdir(): p.chmod(0o700)
        for mode in ('inherited','spf','crypto'):
            # Crypto's known unquoted file-list limit requires a normal path.
            stage = out/mode/'repo'; stage.mkdir(parents=True)
            for rel in base_paths:
                dest = stage/rel; dest.parent.mkdir(parents=True,exist_ok=True)
                shutil.copy2(ROOT/rel,dest)
            env = dict(original_env)
            env.update(TL0C=str(compiler),PATH=str(mock)+':'+env['PATH'],
                       PRE='1',FROM='1',CHAIN='1',REQ='2',MOCK_MODE='',FB_CALLER_SMOKE='0',
                       MOCK_ESCAPED_QUANTITIES='1',FETCH_BLOCKS_SENTINEL='literal spaces $ ; end')
            if mode != 'inherited': env['TLC'] = str(stage/f'tests/{mode}/tlc.sh')
            elif selected:
                env['TLC'] = str(stage/('tests/spf/tlc.sh' if Path(shutil.which(selected) or selected).resolve()==(ROOT/'tests/spf/tlc.sh').resolve() else 'tests/crypto/tlc.sh'))
            args = [h.RPC,'11','5','3']
            reference_dir = out/mode/'reference'
            h.tool_logs(out/mode,'reference',env)
            rc = ownership.command(['/bin/sh',HERE/'reference.sh',*args],reference_dir,timeout=30,env=env)
            assert rc == 0
            images = []
            for label in ('cold','warm'):
                case = out/mode/label; case.mkdir()
                h.tool_logs(case,'launcher',env)
                rc = ownership.command(['/bin/sh',stage/'src-tl/node/fetch.sh',*args],case/'command',timeout=300,env=env)
                assert rc == 0
                assert (case/'command/stdout').read_bytes() == (reference_dir/'stdout').read_bytes()
                assert (case/'command/stderr').read_bytes() == (reference_dir/'stderr').read_bytes()
                assert (case/'launcher.requests.jsonl').read_bytes() == (out/mode/'reference.requests.jsonl').read_bytes()
                assert (case/'launcher.sleep.argv.jsonl').read_bytes() == b''
                cache = stage/'target/fetch-blocks'
                members = list(cache.iterdir())
                assert all(p.is_file() and not p.is_symlink() for p in members)
                image = [p for p in members if not p.name.endswith('.lock')]
                assert len(members) == 2 and len(image) == 1 and members != []
                pin = h.native_pin(image[0],expected_build); images.append(pin)
                ownership.save(case/'CACHE.json',pin)
                result['actual_launcher_invocations'] += 1
                result['direct_launcher_invocations'] += 1
            assert images[0] == images[1], 'warm image changed'
            result['cold_warm_modes'].append(mode)
            if mode == 'spf':
                # Real compiler delegate, not a fake compiler implementation.
                # Only its comment changes; known SPF wrapper bytes stay fixed.
                delegate = out/'spf'/'effective-tl0c.sh'
                log = out/'spf'/'compiler-delegations.log'
                delegate_text = ('#!/bin/sh\n# version A\nset -eu\n'
                                 '[ "$#" -eq 1 ] && [ "$1" = build0 ]\n'
                                 'printf "build0\\n" >> "$FB_DELEGATE_LOG"\n'
                                 'exec "$FB_REAL_COMPILER" "$@"\n')
                delegate.write_text(delegate_text); delegate.chmod(0o700)
                env.update(TL0C=str(delegate),FB_DELEGATE_LOG=str(log),FB_REAL_COMPILER=str(compiler))
                wrapper_before = (stage/'tests/spf/tlc.sh').read_bytes()
                identities = []; delegated = []
                for label in ('delegate-cold','delegate-warm','delegate-changed'):
                    if label == 'delegate-changed':
                        delegate.write_text(delegate_text.replace('# version A','# version B'))
                    cache = stage/'target/fetch-blocks'
                    prior_names = {p.name for p in cache.iterdir()}
                    case = out/'spf'/label; case.mkdir()
                    h.tool_logs(case,'launcher',env)
                    rc = ownership.command(['/bin/sh',stage/'src-tl/node/fetch.sh',*args],case/'command',timeout=300,env=env)
                    assert rc == 0
                    assert (case/'command/stdout').read_bytes() == (reference_dir/'stdout').read_bytes()
                    assert (case/'command/stderr').read_bytes() == (reference_dir/'stderr').read_bytes()
                    assert (case/'launcher.requests.jsonl').read_bytes() == (out/'spf/reference.requests.jsonl').read_bytes()
                    members = list(cache.iterdir())
                    assert all(p.is_file() and not p.is_symlink() for p in members)
                    added = {p.name for p in members} - prior_names
                    if label == 'delegate-warm':
                        assert not added
                        pin = h.native_pin(Path(identities[-1]['binary']['resolved']),expected_build)
                    else:
                        assert len(added) == 2
                        image_names = [n for n in added if not n.endswith('.lock')]
                        assert len(image_names) == 1 and image_names[0]+'.lock' in added
                        pin = h.native_pin(cache/image_names[0],expected_build)
                    identities.append(pin)
                    count = log.read_text().splitlines()
                    assert all(line == 'build0' for line in count)
                    delegated.append(len(count))
                    ownership.save(case/'CACHE.json',pin)
                    result['actual_launcher_invocations'] += 1
                    result['direct_launcher_invocations'] += 1
                assert delegated == [1,1,2], 'effective compiler change did not rebuild exactly once per cold key'
                assert identities[0] == identities[1]
                assert identities[1]['binary']['resolved'] != identities[2]['binary']['resolved']
                assert wrapper_before == (stage/'tests/spf/tlc.sh').read_bytes()
                assert delegate.read_text() == delegate_text.replace('# version A','# version B')
                result['actual_compiler_delegations'] = 2
                result['compiler_key_invalidation'] = True
                ownership.save(out/'spf/KEY-INVALIDATION.json',{'passed':True,'delegation_counts':delegated,
                    'compiler_executions':2,'same_wrapper':True,'only_delegate_comment_changed':True,
                    'images':identities,'scope':'known SPF transitive TL0C bytes, not opaque TLC'})
            if mode == 'inherited':
                # Actual promoted proof caller, not a stub around canonical fetch.sh.
                env.update(PRE='1',FROM='1',CHAIN='0',REQ='2',FB_CALLER_SMOKE='1',
                           FB_SMOKE_LOG=str(out/'witness-rpc.jsonl'),PROOF_BATCH='40',PROOF_JOBS='1',
                           MOCK_ESCAPED_QUANTITIES='0')
                rc = ownership.command(['/bin/sh',stage/'src-tl/node/fetch_witness.sh',h.RPC,'2','1'],out/'witness-caller',timeout=390,env=env)
                assert rc == 0
                result['actual_launcher_invocations'] += 1
                zero = '0'*64; one = '0'*63+'1'; account = 'a'*40
                expected = f'B 2 0xb2 0\nA 0x{account} {one} 0 0x\nS 0x{account} {zero} {one}\nW 0xaabb\nW 0xccdd\nR 0x0002\n'
                assert (out/'witness-caller/stdout').read_text() == expected
                calls = [x for line in (out/'witness-rpc.jsonl').read_text().splitlines() for x in json.loads(line)]
                assert any(x['method']=='eth_getProof' for x in calls)
                result['witness_caller'] = True
        assert input_hashes == {p:hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in base_paths}
        assert original_env == dict(os.environ), 'parent environment changed'
        assert before == h.native_pin(json_binary(expected_build), expected_build)
        assert compiler_before == h.file_identity(compiler), 'compiler changed'
        result['passed'] = True
    except BaseException as error:
        result['error'] = type(error).__name__; raise
    finally:
        ownership.save(out/'RESULT.json',result)
    return result


def json_binary(expected_build):
    # BUILD layout is the existing gate.py contract, never an arbitrary path
    # claimed by the receipt. native_pin authenticates ELF + source frame.
    return Path(expected_build).parent/'fetch-blocks'


if __name__ == '__main__':
    if not __debug__: raise SystemExit('assertion controls require non-optimized Python')
    if len(sys.argv)>1 and sys.argv[1]=='--mock-curl':
        raise SystemExit(mock_curl(sys.argv[2:]))
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--compiler',type=Path,required=True)
    ap.add_argument('--expected-build',type=Path,required=True)
    ap.add_argument('--out',type=Path,required=True)
    a = ap.parse_args()
    run_gate(a.compiler,a.expected_build,ownership.new_external(a.out))
