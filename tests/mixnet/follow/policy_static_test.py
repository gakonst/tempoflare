#!/usr/bin/env python3
"""Source and finite Python policy models only; never invokes a TL tool."""
from pathlib import Path
import itertools
import re
import unittest

ROOT = Path(__file__).resolve().parents[3]


class PolicyStatic(unittest.TestCase):
    def test_production_calls_and_owned_contracts(self):
        checked = (ROOT/'src-tl/mixnet_follow/checked.tl').read_text()
        process = (ROOT/'src-tl/mixnet_follow/process.tl').read_text()
        helpers = re.findall(r'fn (mf_owned_\w+)\(', checked)
        self.assertEqual(len(helpers), 9)
        for name in helpers:
            self.assertIn(name+'(', process+checked.replace('fn '+name+'(', 'definition('))
        for name in ['mf_alloc', 'mf_copy']:
            self.assertNotIn('fn '+name+'(', process)
        self.assertIn('@span(pool, cap, return, n)', checked)
        self.assertIn('if n > cap - used', checked)
        self.assertIn('if n >= cap - offset', checked)
        self.assertIn('if k >= cap', checked)
        self.assertIn('if j >= size', checked)
        self.assertIn('if k >= size', checked)
        self.assertNotIn('@trusted', checked+process)
        self.assertIn('fn mf_len(', process)  # argv/literal discovery stays legacy.

    def test_assertion_driver_and_gate_scope(self):
        driver = (ROOT/'tests/mixnet/follow/edges.tl').read_text()
        self.assertEqual(set(map(int, re.findall(r'return ([1-9][0-9]*);', driver))), set(range(1,64)))
        namespace = {}
        exec(compile((ROOT/'tests/mixnet/follow/check_receipt.py').read_text(), 'parser', 'exec'), namespace)
        self.assertEqual(len(namespace['KERNELS']), 21)
        self.assertEqual(len(namespace['SHARED']), 15)
        for name in namespace['KERNELS']:
            self.assertIn(name+'(', driver + (ROOT/'src-tl/mixnet_follow/checked.tl').read_text() if name == 'mf_sep' else driver)

    def test_environment_decode_model(self):
        def decode(data):
            at = 0; entries = []
            while at < len(data):
                if len(entries) >= 8192:
                    return 70, entries
                entries.append(at)
                end = data.find(b'\0', at)
                if end < 0:
                    return 74, entries
                at = end+1
            return 0, entries
        for data, status, entries in [(b'',0,[]), (b'A=x\0B=\0',0,[0,4]),
                                      (b'A=x\0B=',74,[0,4]), (b'\0',0,[0])]:
            self.assertEqual(decode(data), (status, entries))
        self.assertEqual(decode(b'\0'*8193)[0], 70)
        self.assertEqual(decode(b'\0'*8192)[0], 0)

    def test_one_allocation_env_entry_matches_prior_nested_cat(self):
        # Production sources are disjoint earlier allocations or external
        # strings; their terminators are excluded from the input spans.
        values = [b''] + [bytes(p) for n in range(1,4) for p in itertools.product(b'a=Z',repeat=n)]
        for key, value in itertools.product([b'K',b'OTHER'], values):
            old_temp = key+b'=\0'
            old = old_temp[:-1]+value+b'\0'
            new = bytearray(len(key)+len(value)+2)
            new[:len(key)] = key; new[len(key)] = ord('=')
            new[len(key)+1:-1] = value
            self.assertEqual(bytes(new), old)
            self.assertLess(len(new), len(old_temp)+len(old))

    def test_empty_missing_and_assignment_model(self):
        env = {}
        def assign(key, value):
            if key in env:
                env[key] = value
            return value
        self.assertEqual(assign('K','abc'), 'abc'); self.assertNotIn('K',env)
        env['K']=''; self.assertEqual(env.get('K') or 'fallback','fallback')
        assign('K','abc'); self.assertEqual(env,{'K':'abc'})
        self.assertEqual(env.get('K') or 'fallback','abc')

    def test_capacity_and_full_table_replacement_model(self):
        def allocation(cap, used, n):
            return None if cap>16777216 or used>cap or n>cap-used else (used,used+n)
        for cap in [0,1,32,4096,16777216]:
            self.assertEqual(allocation(cap,cap,0),(cap,cap))
            self.assertIsNone(allocation(cap,cap,1))
            self.assertEqual(allocation(cap,0,cap),(0,cap))
        self.assertIsNone(allocation(16777217,0,0))
        full = {str(i): 'v' for i in range(8192)}
        full['0']='replacement'; self.assertEqual(len(full),8192)
        self.assertNotIn('new',full)


if __name__ == '__main__':
    unittest.main()
