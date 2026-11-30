#!/usr/bin/env python3
"""STATIC/MODEL ONLY: no compiler, TL program, shell reference or network.
Two independent policy models and negative controls; not native parity.
"""
import ast
import hashlib
import json
from pathlib import Path
import re
import unittest
ROOT = Path(__file__).resolve().parents[3]
H = '0x0000f90827f1c53a10cb7a02335b175320002935'
A = '0x' + 'a' * 40
B = '0x' + 'b' * 40
S = '0' * 63 + 'f'
H0 = f'{8191:064x}'
BASE = f'C 4217\nB 8192 0xaa 0\nA {A.upper().replace("0X", "0x")} 00 0 0x\nS {A} {S} 00\nS {A} {S} 00\nA {B} 00 0 0x\nR 0xaa\nB 8193 0xbb 0\nA {H} 00 0 0x\nS {H} {1:064x} 00\nR 0xbb\n'

def reference_requests(base):
    """Literal awk/jq policy transcription, not a call to the reference."""
    result = []
    for line in base.splitlines():
        f = line.split()
        if not f:
            continue
        if f[0] == 'B':
            n, slots = int(f[1]), {}
        if f[0] in ('A', 'S'):
            addr = f[1].lower()
            slots.setdefault(addr, [])
            if f[0] == 'S':
                slots[addr].append(f[2])
        if f[0] == 'R':
            hs = f'{(n - 1) % 8191:064x}'
            slots.setdefault(H, [])
            if hs not in ','.join(slots[H]):
                slots[H].append(hs)
            result.extend((n, addr, keys) for addr, keys in slots.items())
    return result

def adapter_requests(base):
    """Algorithm-level model of policy.tl, NOT execution of those bytes."""
    req, start = [], 0
    for line in base.splitlines():
        f = line.split()
        if not f:
            continue
        def account(addr):
            for i in range(start, len(req)):
                if req[i][1] == addr:
                    return i
            req.append((block, addr, []))
            return len(req) - 1
        if f[0] == 'B':
            block, start = int(f[1]), len(req)
        elif f[0] in ('A', 'S'):
            i = account(f[1].lower())
            if f[0] == 'S':
                req[i][2].append(f[2])
        elif f[0] == 'R':
            i = account(H)
            key = f'{(block - 1) % 8191:064x}'
            if key not in req[i][2]:
                req[i][2].append(key)
    return req

def batches(requests, size):
    out = []
    for lo in range(0, len(requests), size):
        out.append([{'jsonrpc': '2.0', 'id': n * 1000 + k,
                     'method': 'eth_getProof',
                     'params': [a, ['0x' + s for s in slots], hex(n - 1)]}
                    for k, (n, a, slots) in enumerate(requests[lo:lo + size])])
    return out

def response(batch):
    # Deliberately shuffled; repeated root + shared storage node test dedup.
    return list(reversed([{'jsonrpc': '2.0', 'id': q['id'], 'result': {
        'accountProof': ['0xaaaa', '0xbbbb'],
        'storageProof': [{'proof': ['0xbbbb', '0xcccc']} for s in q['params'][1]]}}
                          for q in batch]))

def reference_output(base, responses):
    ws, seen = {}, set()
    for batch in responses:
        for entry in sorted(batch, key=lambda r: r['id']):
            n = entry['id'] // 1000
            r = entry['result']
            for node in [*r['accountProof'], *(p for s in r['storageProof'] for p in s['proof'])]:
                if (n, node) not in seen:
                    seen.add((n, node))
                    ws.setdefault(n, []).append('W ' + node + '\n')
    out = ''
    for line in base.splitlines():
        f = line.split()
        if f and f[0] == 'B':
            n = int(f[1])
        if f and f[0] == 'R':
            out += ''.join(ws.get(n, []))
        out += line + '\n'
    return out

def adapter_output(base, responses):
    nodes = []
    for batch in responses:
        for obj in sorted(batch, key=lambda q: q['id']):
            r, n = obj['result'], obj['id'] // 1000
            for a in [r['accountProof'], *(s['proof'] for s in r['storageProof'])]:
                for p in a:
                    if (n, p) not in nodes:
                        nodes.append((n, p))
    out = []
    for line in base.splitlines(keepends=True):
        fields = line.split()
        if fields and fields[0] == 'B':
            n = int(fields[1])
        if fields and fields[0] == 'R':
            out.extend('W ' + p + '\n' for b, p in nodes if b == n)
        out.append(line if line.endswith('\n') else line + '\n')
    return ''.join(out)

class ModelTests(unittest.TestCase):
    def test_order_duplicates_and_history(self):
        req = reference_requests(BASE)
        self.assertEqual(req, adapter_requests(BASE))
        self.assertEqual([r[1] for r in req], [A, B, H, H])
        self.assertEqual(req[0][2], [S, S])
        self.assertEqual(req[2][2], ['0' * 64])
        self.assertEqual(req[3][2], [f'{1:064x}'])
        # Negative controls: silently dropping duplicate slots, omitting
        # history, or sorting accounts lexically must change the fixture.
        self.assertNotEqual(req, [(n, a, list(dict.fromkeys(s))) for n, a, s in req])
        self.assertNotEqual(req, [r for r in req if r[1] != H])
        self.assertNotEqual(req, sorted(req))

    def test_batch_ids_hex_parent_and_w_placement(self):
        for size in (1, 2, 3, 40, 1000):
            bs = batches(reference_requests(BASE), size)
            self.assertTrue(all(len(b) <= size for b in bs))
            self.assertEqual(bs[0][0]['params'][2], '0x1fff')
            responses = [response(b) for b in bs]
            expected = reference_output(BASE, responses)
            self.assertEqual(expected, adapter_output(BASE, responses))
            self.assertEqual(expected.count('W 0xaaaa\n'), 2)
            self.assertEqual(expected.count('W 0xbbbb\n'), 2)
            self.assertIn('W 0xaaaa\nW 0xbbbb\nW 0xcccc\nR ', expected)
            self.assertNotEqual(expected, expected.replace('W 0xcccc\n', ''))
            self.assertNotEqual(expected, expected.replace('W 0xaaaa\nW 0xbbbb', 'W 0xbbbb\nW 0xaaaa'))

    def test_stable_response_sort_model(self):
        import itertools
        for count in range(7):
            for keys in itertools.product(range(3), repeat=count):
                ids, refs = [], []
                for ordinal, key in enumerate(keys):
                    k = len(ids)
                    ids.append(0)
                    refs.append(0)
                    while k > 0 and ids[k - 1] > key:
                        ids[k], refs[k] = ids[k - 1], refs[k - 1]
                        k -= 1
                    ids[k], refs[k] = key, ordinal
                want = sorted(enumerate(keys), key=lambda p: p[1])
                self.assertEqual(list(zip(refs, ids)), want)

    def test_capacity_and_reclamation_source_contracts(self):
        policy = (ROOT / 'src-tl/fetch_witness/policy.tl').read_text()
        for name, cap in (('fw_rn', 'WF_ITEMS'), ('fw_sn', 'WF_SLOTS'), ('fw_bn', 'FW_BATCHES'), ('fw_node_n', 'WF_SLOTS')):
            self.assertIn('@capacity(' + cap + ', fatal) var ' + name + ': u64;', policy)
        process = (ROOT / 'src-tl/fetch_witness/process.tl').read_text()
        discard = 'if wf_sys(28, fw_result[b], JS_CAP, 4, 0) != 0 { fw_abort(4); }'
        self.assertEqual(process.count(discard), 1)
        self.assertLess(process.index('if fw_tries[b] >= fw_attempts'), process.index(discard))
        self.assertLess(process.index(discard), process.index('fw_complete[b] = 0;'))

    def test_native_build_binding_source_contract(self):
        text = (ROOT / 'tests/node/fetch_witness/native.py').read_text()
        parsed = ast.parse(text)
        self.assertEqual(sum(isinstance(n, ast.FunctionDef) and n.name == 'accept_build' for n in parsed.body), 1)
        for evidence in ('--build-dir', 'compiler-before.json', 'compiler-after.json', 'OWNERSHIP.json', 'BUILD.json', 'program.tl', 'sources.json', 'build.compiler_snapshot', 'build.source_stream()', 'binding == accept_build(binary, args.build_dir)'):
            self.assertIn(evidence, text)

    def test_python_and_build_contract_static(self):
        for p in (ROOT / 'tests/node/fetch_witness').glob('*.py'):
            ast.parse(p.read_text(), filename=str(p))
        # Import does not compile or spawn. Inspect both explicit build plans.
        import importlib.util
        p = ROOT / 'tests/node/fetch_witness/build.py'
        spec = importlib.util.spec_from_file_location('fw_build_static', p)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertNotIn('fetch_fetch_witness', p.read_text())
        self.assertEqual(module.select_compiler({'TLC': '/file', 'TL0C': '/stdin'}), ('file-list', '/file'))
        self.assertEqual(module.select_compiler({'TLC': '', 'TL0C': '/stdin'}), ('stdin', '/stdin'))
        with self.assertRaises(ValueError):
            module.select_compiler({})
        self.assertEqual(module.build_plan('stdin', '/compiler', '/out'), ['/compiler', 'build0'])
        plan = module.build_plan('file-list', '/compiler', '/out')
        self.assertEqual(plan[-2:], ['-o', '/out'])
        self.assertEqual(len(module.source_stream().split(b'\n\x1c')) - 1, 12)

    def test_json_domain_controls_model_only(self):
        # jq object policy is decode keys + last duplicate wins. These are
        # model controls only; native.py has actual TL cases for both.
        escaped = r'{"result":null,"res\u0075lt":{"accountPr\u006fof":["0xa\u0061aa"]}}'
        self.assertEqual(json.loads(escaped)['result']['accountProof'], ['0xaaaa'])
        self.assertEqual(json.loads('{"id":8192000e0}')['id'], 8192000)
        # Integral exponent/fraction IDs use a local checked kernel, not
        # the shared integer-only j_num. Native evidence remains separate.
        source = (ROOT / 'src-tl/fetch_witness/rpc.tl').read_text()
        self.assertIn('let id = fw_response_id(', source)
        self.assertNotIn('let id = j_num(', source)
        self.assertIn('LAST duplicate wins', source)
        self.assertIn('js_str_decode()', source)

    def test_source_structure_only(self):
        reference = ROOT / 'tests/node/fetch_witness/reference.sh'
        self.assertEqual(hashlib.sha256(reference.read_bytes()).hexdigest(),
                         '7393062f173bef7101fdbfaf2f2bed26a5d2ca6768d0026378af823cbfc54e42')
        paths = (ROOT / 'src-tl/fetch_witness/sources.list').read_text().splitlines()
        self.assertEqual(len(paths), len(set(paths)))
        source = '\n'.join((ROOT / p).read_text() for p in paths)
        new = '\n'.join((ROOT / p).read_text() for p in paths if '/fetch_witness/' in p or p.endswith('/fetch_witness.tl'))
        self.assertNotIn('@trusted', new)
        self.assertNotIn('python', new.lower())
        for word in ('fw_schedule', 'fw_spawn', 'fw_finish', 'fw_drain', '16777221', 'PR_SET_CHILD_SUBREAPER'):
            self.assertIn(word, source)
        # Fixed literal capacities can conceal path truncation: statically
        # check every initialized byte array including its terminating NUL.
        for p in paths:
            if '/fetch_witness/' not in p and not p.endswith('/fetch_witness.tl'):
                continue
            for name, size, literal in re.findall(r'var (\w+): \[u8; (\d+)\] = ("(?:[^"\\]|\\.)*");', (ROOT / p).read_text()):
                self.assertEqual(int(size), len(json.loads(literal).encode()) + 1, name)
        # Activation changes the canonical launcher, never the historical oracle.
        canonical = (ROOT / 'src-tl/node/fetch_witness.sh').read_bytes()
        proposal = (ROOT / 'src-tl/fetch_witness/bootstrap.sh').read_bytes()
        self.assertEqual(canonical, proposal)
        self.assertEqual(hashlib.sha256(canonical).hexdigest(),
                         '6c057f515953c8b374eb606e717f40c6fa16c8533f9a7ff59bbb775e8adf5dd0')
        self.assertEqual(hashlib.sha256((ROOT / 'tests/node/fetch_witness/reference.sh').read_bytes()).hexdigest(),
                         '7393062f173bef7101fdbfaf2f2bed26a5d2ca6768d0026378af823cbfc54e42')
        self.assertEqual(hashlib.sha256((ROOT / 'src-tl/fetch_witness/sources.list').read_bytes()).hexdigest(),
                         '4fce18fd5bb74995fbeb4d2154b4c1b07a9319f32a6d1272e6efe25f68488d41')
        self.assertEqual(canonical.decode().splitlines()[-1], 'exec "$B" "$R" "$1" "$2" "$3"')
        self.assertNotIn('exec "$B" "$@"', canonical.decode())
        self.assertNotIn('jq', canonical.decode())

if __name__ == '__main__':
    unittest.main()
