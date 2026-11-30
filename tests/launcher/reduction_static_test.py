#!/usr/bin/env python3
"""Source contracts + independent bounded semantic models only; NOT TL proof.
No subprocess, compiler, native workload, environment reads or network.
"""
import ast
import itertools
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
LINUX = (ROOT / 'src-tl/launcher/linux.tl').read_text()
CONFIG = (ROOT / 'src-tl/launcher/config.tl').read_text()
DRIVER = (ROOT / 'src-tl/drivers/validator_launcher.tl').read_text()


def body(text, name):
    start = text.index('fn ' + name + '(')
    end = text.index('\n}', start) + 2
    return text[start:end]


def decode(raw):
    i, entries = 0, []
    while i < len(raw):
        if len(entries) >= 8192:
            return None
        entries.append(i)
        end = raw.find(b'\0', i)
        if end < 0:
            return None
        i = end + 1
    return entries


def token(raw, offset):
    i = min(offset, len(raw))
    while i < len(raw) and raw[i] in b', \t\n':
        i += 1
    start = i
    while i < len(raw) and raw[i] not in b', \t\n':
        i += 1
    return start, i


class Reduction(unittest.TestCase):
    def test_source_contracts_are_live_and_bounded(self):
        for name in ('lp_read', 'lp_env_decode', 'lp_find_byte', 'lp_after_last',
                     'lp_basename_end', 'lp_write', 'lp_stream', 'lp_age_drain',
                     'lp_age_send', 'lp_age_prepare', 'lp_age_erase'):
            self.assertRegex(LINUX, r'@total[^;{}]*fn ' + name + r'\(')
        for name in ('vl_lines_bytes', 'vl_rpc_sep', 'vl_rpc_token'):
            self.assertRegex(CONFIG, r'@total[^;{}]*fn ' + name + r'\(')
        self.assertIn('return lp_env_decode(p, lp_n)', LINUX)
        self.assertIn("lp_find_byte(path, n, i, ':')", LINUX)
        self.assertIn('vl_rpc_token(rpcs, n, i, bufaddr(vl_rpc_interval))', DRIVER)
        self.assertIn("lp_after_last(flb_prefix(slot, slotlen, end), end, '/')", DRIVER)
        self.assertIn('vl_lines_bytes(dst, LP_CAP, tag, tn, values, n)', CONFIG)
        self.assertIn('lp_age_prepare(secret, secret_n)', LINUX)
        self.assertIn('lp_age_erase(secret_n)', LINUX)
        self.assertNotRegex(LINUX + CONFIG, r'\bfn flb_')
        send = body(LINUX, 'lp_age_send')
        self.assertIn('let sent = lpa_sent;', send)
        self.assertIn('n == 0 || n > LP_CAP || sent > n', send)
        self.assertIn('let line = bufaddr(lpa_line);', send)
        self.assertIn('line + sent, n - sent', send)
        self.assertIn('r > n - sent', send)
        self.assertEqual(send.count('lpa_sent'), 2)

    def test_environment_model(self):
        for n in range(8):
            for raw in itertools.product((0, 65), repeat=n):
                raw = bytes(raw)
                result = decode(raw)
                expected = None if raw and raw[-1] != 0 else [i for i in range(len(raw)) if i == 0 or raw[i-1] == 0]
                self.assertEqual(result, expected)
        self.assertEqual(decode(b'A=\0\0A=b\0'), [0, 3, 4])
        self.assertEqual(len(decode(b'\0' * 8192)), 8192)
        self.assertIsNone(decode(b'\0' * 8193))

    def test_cleanup_checked_closure_and_real_registry_bound(self):
        for name in ('lp_sleep', 'lp_reap', 'lp_age_cleanup'):
            self.assertRegex(LINUX, r'@total fn ' + name + r'\(')
        sleep = body(LINUX, 'lp_sleep')
        self.assertIn('syscall6(7, bufaddr(lp_stat), 0, ms, 0, 0, 0)', sleep)
        self.assertEqual(sleep.count('syscall6('), 1)
        reap = body(LINUX, 'lp_reap')
        guard = reap.index('if slot >= 128 { lp_status = 125; return 2; }')
        self.assertLess(guard, reap.index('lp_children[slot]'))
        self.assertLess(guard, reap.index('lp_groups[slot]'))
        self.assertIn('syscall6(61, pid, bufaddr(lp_stat), flags, 0, 0, 0)', reap)
        cleanup = body(LINUX, 'lp_age_cleanup')
        calls = set(re.findall(r'\b([a-z_][a-z_0-9]*)\(', cleanup))
        self.assertEqual(calls, {'lp_age_cleanup', 'lp_age_observe', 'lp_age_kill',
                                'lp_age_now', 'lp_sleep', 'syscall6', 'bufaddr',
                                'wsub', 'sys_close'})
        for name in ('lp_age_observe', 'lp_age_kill', 'lp_age_now', 'lp_sleep'):
            self.assertRegex(LINUX, r'@total fn ' + name + r'\(')

    def test_registry_bound_equivalence_model(self):
        # lp_child_index's actual domain is an owned slot or U64_ALL.
        # The stronger guard also rejects every other out-of-range value.
        maximum = 18446744073709551615
        for slot in (*range(128), maximum):
            self.assertEqual(slot == maximum, slot >= 128)
        for slot in (128, 129, 255, 65536, maximum - 1, maximum):
            self.assertTrue(slot >= 128)
        for pid in (0, 1, 42, maximum):
            children = [0] * 128
            found = next((i for i, child in enumerate(children)
                          if child == pid and pid > 1 and pid != maximum), maximum)
            self.assertGreaterEqual(found, 128)
            self.assertEqual(children, [0] * 128)

    def test_scanners_model(self):
        for n in range(7):
            for chars in itertools.product(b'a/:', repeat=n):
                raw = bytes(chars)
                for start in (0, n//2, n, n+1):
                    for char in b'/:':
                        i = start
                        while i < n and raw[i] != char:
                            i += 1
                        found = n if i > n else i
                        reference = raw.find(bytes([char]), min(start, n))
                        self.assertEqual(found, n if reference < 0 else reference)
                end = n
                while end > 1 and raw[end-1] == 47:
                    end -= 1
                start = end
                while start > 0 and raw[start-1] != 47:
                    start -= 1
                self.assertEqual(start, raw[:end].rfind(b'/') + 1)

    def test_rpc_and_comma_policies_model(self):
        for n in range(6):
            for chars in itertools.product(b'a, \r', repeat=n):
                raw = bytes(chars)
                got, offset = [], 0
                while offset < n:
                    start, offset = token(raw, offset)
                    if start == offset:
                        break
                    got.append(raw[start:offset])
                expected = [x for x in re.split(b'[, \t\n]+', raw) if x]
                self.assertEqual(got, expected)
                self.assertEqual(token(raw, n+2), (n, n))
                lines = b''.join(b'D ' + x + b'\n' for x in raw.split(b',') if x)
                old = b''
                for item in raw.split(b','):
                    if item:
                        old += b'D ' + item + b'\n'
                self.assertEqual(lines, old)
        self.assertEqual(b''.join(b'D '+x+b'\n' for x in b',a,, b,'.split(b',') if x), b'D a\nD  b\n')

    def test_send_snapshot_equivalence_model(self):
        cap = 1048576
        def old(n, sent, r):
            if n == 0 or n > cap or sent > n: return 1, sent
            if sent == n: return 0, sent
            if r in (-4, -11): return 0, sent
            if r < 0 or r == 0 or r > n-sent: return 1, sent
            return 0, sent+r
        def new(n, global_sent, r):
            sent = global_sent
            if n == 0 or n > cap or sent > n: return 1, global_sent
            if sent == n: return 0, global_sent
            if r in (-4, -11): return 0, global_sent
            if r < 0 or r == 0 or r > n-sent: return 1, global_sent
            return 0, sent+r
        for n, sent, r in itertools.product((0,1,3,cap,cap+1), (0,1,2,3,cap,cap+1), (-11,-9,-4,0,1,2,3,cap,cap+1)):
            self.assertEqual(old(n,sent,r),new(n,sent,r))

    def test_test_source_and_literal_shapes(self):
        source = (ROOT/'tests/launcher/checked_cases.tl').read_text()
        self.assertEqual(set(map(int,re.findall(r'return (1[0-3][0-9]);',source))), set(range(101,133)))
        self.assertIn('let reduced = ck_reduction();', source)
        self.assertIn('let registry = ck_registry_bounds();', source)
        for path in (ROOT/'tests/launcher/reduction_static_test.py', ROOT/'tests/launcher/build_contract_test.py'):
            ast.parse(path.read_text())


if __name__ == '__main__':
    unittest.main()
