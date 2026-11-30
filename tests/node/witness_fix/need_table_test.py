#!/usr/bin/env python3
"""Pure packed-table/reference Python models and source assertions; NOT TL."""
import itertools
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[3]
STRIDE, ITEMS = 136, 4096
CAP = STRIDE * ITEMS
MAX = 18446744073709551615


def record(block, addr, prefix):
    if len(addr) != 42 or not 1 <= len(prefix) <= 64:
        raise ValueError
    out = bytearray(STRIDE)
    out[:8] = block.to_bytes(8, 'little')
    out[8:16] = len(prefix).to_bytes(8, 'little')
    out[16:58] = addr
    out[64:64 + len(prefix)] = prefix
    return bytes(out)


def unpack(raw):
    block = int.from_bytes(raw[:8], 'little')
    n = int.from_bytes(raw[8:16], 'little')
    if not 1 <= n <= 64:
        raise ValueError
    return block, raw[16:58], raw[64:64 + n]


def order(a, b):
    ab, aa, ap = unpack(a)
    bb, ba, bp = unpack(b)
    ak, bk = (len(ap), ab, aa, ap), (len(bp), bb, ba, bp)
    return 1 if ak < bk else 2 if ak > bk else 0


def add(table, cap, n, item):
    if n > cap // STRIDE:
        return None
    unpack(item)
    for i in range(n):
        off = i * STRIDE
        if cap < STRIDE or off > cap - STRIDE:
            return None
        if order(table[off:off + STRIDE], item) == 0:
            return i
    if n >= ITEMS:
        return None
    off = n * STRIDE
    if cap < STRIDE or off > cap - STRIDE:
        return None
    table[off:off + STRIDE] = item
    return n


def sort(table, cap, n):
    if n > cap // STRIDE:
        raise ValueError
    for i in range(1, n):
        j = i
        while j > 0:
            a, b = j * STRIDE, (j - 1) * STRIDE
            if cap < STRIDE or a > cap - STRIDE or b > cap - STRIDE:
                raise ValueError
            if order(table[a:a + STRIDE], table[b:b + STRIDE]) != 1:
                break
            for k in range(STRIDE):
                table[a + k], table[b + k] = table[b + k], table[a + k]
            j -= 1


class NeedTable(unittest.TestCase):
    def test_layout_owned_extents_and_terminators(self):
        for n in range(1, 65):
            item = record(MAX, b'0x' + b'a' * 40, b'f' * n)
            self.assertEqual(len(item), STRIDE)
            self.assertEqual(unpack(item), (MAX, b'0x' + b'a' * 40, b'f' * n))
            self.assertEqual(item[58:64], b'\0' * 6)
            self.assertEqual(item[64 + n:], b'\0' * (72 - n))
        for address, prefix in ((b'a' * 41, b'f'), (b'a' * 43, b'f'), (b'a' * 42, b''), (b'a' * 42, b'f' * 65)):
            with self.assertRaises(ValueError):
                record(1, address, prefix)

    def test_dedup_and_shortlex_block_address_prefix_policy(self):
        # Old tuple-set/reference implementation, independent of byte layout.
        inputs = list(itertools.product((1, 2, MAX), (b'0x' + b'0' * 40, b'0x' + b'f' * 40),
                                        (b'0', b'a', b'00', b'ff', b'0' * 64)))
        table, n, reference = bytearray(CAP), 0, []
        for value in list(reversed(inputs)) + inputs:
            index = add(table, CAP, n, record(*value))
            self.assertIsNotNone(index)
            if value not in reference:
                self.assertEqual(index, n)
                reference.append(value)
                n += 1
            else:
                self.assertEqual(index, reference.index(value))
        sort(table, CAP, n)
        got = [unpack(bytes(table[i * STRIDE:(i + 1) * STRIDE])) for i in range(n)]
        self.assertEqual(got, sorted(reference, key=lambda v: (len(v[2]), v[0], v[1], v[2])))
        self.assertEqual(table[n * STRIDE:], b'\0' * (CAP - n * STRIDE))

    def test_full_capacity_duplicate_succeeds_new_item_and_bad_extents_do_not_write(self):
        table = bytearray(b''.join(record(i, b'0x' + b'a' * 40, b'f') for i in range(ITEMS)))
        before = bytes(table)
        self.assertEqual(add(table, CAP, ITEMS, record(ITEMS - 1, b'0x' + b'a' * 40, b'f')), ITEMS - 1)
        self.assertIsNone(add(table, CAP, ITEMS, record(ITEMS, b'0x' + b'a' * 40, b'f')))
        self.assertEqual(bytes(table), before)
        for cap, n in ((0, 0), (135, 0), (CAP - 1, ITEMS), (CAP, ITEMS + 1)):
            self.assertIsNone(add(table, cap, n, record(ITEMS, b'0x' + b'a' * 40, b'f')))
            self.assertEqual(bytes(table), before)
        self.assertEqual(add(bytearray(136), 136, 0, record(1, b'0x' + b'a' * 40, b'f')), 0)

    def test_sort_stability_and_exact_grind_text_all_permutations(self):
        values = [(2, b'0x' + b'a' * 40, b'f'), (1, b'0x' + b'f' * 40, b'f'),
                  (1, b'0x' + b'a' * 40, b'f'), (1, b'0x' + b'a' * 40, b'00')]
        expected = sorted(values, key=lambda v: (len(v[2]), v[0], v[1], v[2]))
        old_text = b''.join(b'G ' + str(b).encode() + b' ' + a + b' ' + p + b'\n' for b, a, p in expected)
        for inputs in itertools.permutations(values):
            table = bytearray(b''.join(record(*v) for v in inputs))
            sort(table, len(table), len(inputs))
            got = [unpack(bytes(table[i * STRIDE:(i + 1) * STRIDE])) for i in range(len(inputs))]
            new_text = b''.join(b'G ' + str(b).encode() + b' ' + a + b' ' + p + b'\n' for b, a, p in got)
            self.assertEqual(old_text, new_text)
        same = bytearray(record(*values[0]))
        other = bytearray(same)
        same[135], other[135] = 1, 2
        table = same + other
        sort(table, len(table), 2)
        self.assertEqual((table[135], table[271]), (1, 2))

    def test_packed_pointer_lifetime_and_record_copy_guards(self):
        source = (ROOT / 'src-tl/witness_fix/collapse.tl').read_text()
        # Address pointers can be retained by the RPC request table, but no
        # collection/sort mutation occurs until that table is reset to zero.
        grind = source.split('fn wf_grind_one(', 1)[1].split('fn wf_collapse(', 1)[0]
        self.assertNotIn('wfp_need_add(', grind)
        self.assertNotIn('wfp_need_sort(', grind)
        self.assertIn('return wf_slot(wf_req(block, addr), slot);', grind)
        collapse = source.split('fn wf_collapse(', 1)[1]
        self.assertLess(collapse.index('wf_state_run();'), collapse.index('wf_grind_one(i)'))
        self.assertLess(collapse.index('wf_grind_one(i)'), collapse.index('wf_proofs(); wf_inject(); wf_reqn = 0; wf_sn = 0;'))
        self.assertLess(collapse.index('wf_reqn = 0;'), collapse.index('round = round + 1;'))
        policy = (ROOT / 'src-tl/witness_fix/policy.tl').read_text()
        add_body = policy.split('fn wfp_need_add(', 1)[1].split('fn wfp_need_swap(', 1)[0]
        self.assertLess(add_body.index('if dst >= cap'), add_body.index('store8(table + dst'))
        self.assertIn('let dst = off + i;', add_body)

    def test_source_real_caller_integration_no_nested_pointer_trust(self):
        policy = (ROOT / 'src-tl/witness_fix/policy.tl').read_text()
        source = (ROOT / 'src-tl/witness_fix/collapse.tl').read_text()
        self.assertIn('var wf_needs: [u8; WFP_NEED_BYTES];', source)
        self.assertIn('var wf_need_scratch: [u8; 136];', source)
        self.assertIn('return bufaddr(wf_needs) + i * WFP_NEED_STRIDE;', source)
        self.assertIn('if i >= wf_needn || i >= WF_ITEMS { wf_die(1); }', source)
        self.assertNotIn('wf_order(', source)
        self.assertNotIn('fn wf_need_sort(', source)
        self.assertIn('wfp_need_sort(bufaddr(wf_needs), WFP_NEED_BYTES, wf_needn)', source)
        for function in ('wfp_need_record', 'wfp_need_add', 'wfp_need_compare', 'wfp_need_swap', 'wfp_need_sort'):
            self.assertIn('fn ' + function + '(', policy)
            # Each checked-intended helper is called by a real production caller.
            self.assertGreater((policy + source).count(function + '('), 1)
        self.assertIn('@span(table, cap, item, 136)', policy)
        self.assertIn('@span(table, cap) @pre(cap <= WFP_NEED_BYTES && n <= WFP_NEEDS)', policy)
        self.assertNotIn('@trusted', policy)
        self.assertNotIn('@legacy', policy)
        self.assertIn('if n >= WFP_NEEDS { return U64_ALL; }', policy)
        self.assertIn('if cap < 136 || a > cap - 136 || b > cap - 136', policy)


if __name__ == '__main__':
    unittest.main()
