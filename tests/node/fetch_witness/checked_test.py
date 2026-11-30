#!/usr/bin/env python3
"""Bounded Python MODELS/source contracts, NOT TL execution or proof.
--emit-kernels FILE writes exact production function slices for the separately
provided checked_driver.tl native test. It NEVER builds or runs a compiler.
"""
import argparse
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[3]
BLOCK_MAX = 9007199254739
SAFE_JSON_MAX = 9007199254740991
SENTINEL = 12345

def functions():
    # Exact WHOLE checked production file, including all annotations.
    source = (ROOT / 'src-tl/fetch_witness/kernels.tl').read_text()
    assert '@legacy' not in source and '@trusted' not in source
    names = ['fwp_slot_is_word', 'fwp_request_id', 'fwp_numeric_id', 'fwp_insert_response']
    # Return per-function slices only for source contracts, never handcopies.
    import re
    starts = [m.start() for m in re.finditer(r'@(?:total @)?span\(', source)]
    assert len(starts) == len(names)
    return [(name, source[start:end]) for name, start, end in
            zip(names, starts, [*starts[1:], len(source)])]

def slot_model(p, n):
    if n != 64:
        return 1
    for i in range(min(n, 64)):
        c = p[i]
        if not (48 <= c <= 57 or 97 <= c <= 102 or 65 <= c <= 70):
            return 1
    return 0

def id_model(block, local, out):
    if block == 0 or block > BLOCK_MAX or local >= 1000:
        return 1
    out[0] = block * 1000 + local
    return 0

class CheckedModels(unittest.TestCase):
    def test_all_slot_byte_positions_and_values(self):
        p = bytearray(b'0' * 80)
        alphabet = set(b'0123456789abcdefABCDEF')
        for pos in range(64):
            for c in range(256):
                p[pos] = c
                before = bytes(p)
                self.assertEqual(slot_model(p, 64), int(c not in alphabet))
                self.assertEqual(bytes(p), before)
            p[pos] = 48

    def test_slot_lengths_do_not_access_invalid_extents(self):
        class Poison:
            def __getitem__(self, index):
                raise AssertionError('non64 extent must not be read')
        for n in [*range(64), *range(65, 81), 8388608, 18446744073709551615]:
            self.assertEqual(slot_model(Poison(), n), 1)
        self.assertEqual(slot_model(b'aA09' * 16, 64), 0)

    def test_bounded_request_ids_and_failure_output(self):
        # Exhaust small domain and boundary neighborhoods; independent big
        # integer reference checks result and IEEE-safe integer property.
        blocks = [*range(33), BLOCK_MAX - 1, BLOCK_MAX, BLOCK_MAX + 1, 18446744073709551615]
        for block in blocks:
            for local in [*range(1101), 18446744073709551615]:
                out = [SENTINEL]
                valid = 1 <= block <= BLOCK_MAX and local < 1000
                self.assertEqual(id_model(block, local, out), int(not valid))
                if valid:
                    self.assertEqual(out[0], block * 1000 + local)
                    self.assertLessEqual(out[0], SAFE_JSON_MAX)
                    self.assertEqual(int(float(out[0])), out[0])
                else:
                    self.assertEqual(out[0], SENTINEL)

    def test_exact_production_kernels_and_caller_contracts(self):
        found = dict(functions())
        self.assertEqual(set(found), {'fwp_slot_is_word', 'fwp_request_id', 'fwp_numeric_id', 'fwp_insert_response'})
        for name, source in found.items():
            self.assertTrue(source.startswith(('@total @span(', '@span(')))
            self.assertNotIn('@trusted', source)
            self.assertNotIn('wf_die', source)
            self.assertNotIn('syscall', source)
            self.assertNotIn('rt_mmap', source)
        slot = found['fwp_slot_is_word']
        self.assertIn('if n != 64 { return 1; }', slot)
        self.assertIn('while i < n && i < 64 fuel 64', slot)
        self.assertNotIn('store', slot)
        self.assertIn('wfb_digit(load8(p + i))', slot)
        ident = found['fwp_request_id']
        self.assertIn('if block == 0 || block > 9007199254739 || local >= 1000 { return 1; }', ident)
        self.assertEqual(ident.count('store64'), 1)
        self.assertLess(ident.index('return 1;'), ident.index('store64'))
        policy = (ROOT / 'src-tl/fetch_witness/policy.tl').read_text()
        rpc = (ROOT / 'src-tl/fetch_witness/rpc.tl').read_text()
        self.assertIn('let n = wf_strlen(p);', policy)
        self.assertIn('fwp_slot_is_word(wf_mem(p, n), n)', policy)
        self.assertIn('let len = end - start;', rpc)
        self.assertIn('fwp_numeric_id(j_sptr(node, 0, len), len, bufaddr(fw_id_value))', rpc)
        self.assertIn('fwp_request_id(fw_rb[r], r - lo, bufaddr(fw_id_value))', rpc)
        self.assertIn('r >= fw_rn || r >= WF_ITEMS || lo > r', rpc)
        self.assertIn('fwp_insert_response(fw_response_ids, fw_responses, WF_ITEMS, i, id, result)', rpc)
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
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--emit-kernels', type=Path)
    args, rest = ap.parse_known_args()
    if args.emit_kernels:
        data = (ROOT / 'src-tl/fetch_witness/kernels.tl').read_bytes()
        args.emit_kernels.write_bytes(data)
        print(json.dumps({'kind': 'exact production function slices; NOT build/proof',
                          'sha256': hashlib.sha256(data).hexdigest(), 'bytes': len(data)}))
    else:
        unittest.main(argv=[__file__, *rest])
