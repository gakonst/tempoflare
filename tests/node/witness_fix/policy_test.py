#!/usr/bin/env python3
"""STATIC policy models and source controls ONLY. Never compile or execute TL."""
import itertools
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[3]
MAX = 18446744073709551615


def digit(c):
    if 48 <= c <= 57:
        return c - 48
    if 97 <= c <= 102:
        return c - 97 + 10
    if 65 <= c <= 70:
        return c - 65 + 10
    return 16


def bounded_environment(raw, cap, defaults=(21600, 40)):
    # Model the new bounded scan, including output byte capacity.
    n, i, entries, values = len(raw), 0, [], list(defaults)
    if cap < 8 or n > (cap - 8) // 8:
        raise ValueError
    while len(entries) < n:
        if i >= n:
            break
        s = i
        if len(entries) >= n or len(entries) >= (cap - 8) // 8:
            raise ValueError
        entries.append(s)
        while i < n and raw[i] != 0:
            i += 1
        if i == n:
            raise ValueError
        size = i - s
        for index, name in enumerate((b'EPOCH=', b'PROOF_BATCH=')):
            if size > len(name) and raw[s:s + len(name)] == name:
                v = raw[s + len(name):i]
                if not 1 <= len(v) <= 20 or not v.isdigit() or int(v) > MAX:
                    raise ValueError
                values[index] = int(v)
        i += 1
    return entries, tuple(values)


def old_environment(raw, defaults=(21600, 40)):
    # Independent split-based reference for the old driver loop. Empty,
    # duplicate and malformed default handling deliberately stays exact.
    if raw and not raw.endswith(b'\0'):
        raise ValueError
    values, offsets, pos = list(defaults), [], 0
    for entry in raw.split(b'\0')[:-1]:
        offsets.append(pos)
        pos += len(entry) + 1
        for index, name in enumerate((b'EPOCH=', b'PROOF_BATCH=')):
            if entry.startswith(name) and len(entry) > len(name):
                text = entry[len(name):]
                if not text or len(text) > 20 or any(c not in b'0123456789' for c in text):
                    raise ValueError
                value = int(text)
                if value > MAX:
                    raise ValueError
                values[index] = value
    return offsets, tuple(values)


def outcome(fn, *args):
    try:
        return ('ok', fn(*args))
    except ValueError:
        return ('reject',)


def bounded_word(text):
    if not 3 <= len(text) <= 66 or text[:2] != b'0x':
        return None
    if any(digit(c) == 16 for c in text[2:]):
        return None
    normalized = bytes(c + 32 if 65 <= c <= 70 else c for c in text[2:])
    return b'0' * (64 - len(normalized)) + normalized


def bounded_compare(a, b):
    i = 0
    while i < len(a) and i < len(b):
        if a[i] < b[i]:
            return 1
        if a[i] > b[i]:
            return 2
        i += 1
    return 1 if len(a) < len(b) else 2 if len(a) > len(b) else 0


def prefix_check(hash_bytes, prefix):
    if len(prefix) > 64:
        return False
    for k, char in enumerate(prefix):
        v = hash_bytes[k // 2]
        v = v >> 4 if k % 2 == 0 else v & 15
        if v != digit(char):
            return False
    return True


class PolicyModels(unittest.TestCase):
    def test_environment_exact_old_new_semantics(self):
        atoms = (b'', b'X=literal = ; $()\n', b'EPOCH=', b'EPOCH=0', b'EPOCH=1',
                 b'EPOCH=18446744073709551615', b'EPOCH=18446744073709551616',
                 b'EPOCH=0001', b'PROOF_BATCH=40', b'PROOF_BATCH=', b'EPOCH=x')
        for n in range(4):
            for values in itertools.product(atoms, repeat=n):
                raw = b''.join(v + b'\0' for v in values)
                self.assertEqual(outcome(bounded_environment, raw, (len(raw) + 1) * 8),
                                 outcome(old_environment, raw), raw)
        for n in range(5):
            for chars in itertools.product(b'E=1\0', repeat=n):
                raw = bytes(chars)
                self.assertEqual(outcome(bounded_environment, raw, (len(raw) + 1) * 8),
                                 outcome(old_environment, raw), raw)

    def test_environment_capacity_and_nonmutation(self):
        for raw in (b'', b'\0', b'\0\0', b'X=a\0X=b\0', b'EPOCH=2\0PROOF_BATCH=3\0'):
            before = bytes(raw)
            entries, _ = bounded_environment(raw, (len(raw) + 1) * 8)
            self.assertEqual(raw, before)
            self.assertTrue(all(0 <= i < len(raw) for i in entries))
            self.assertLessEqual((len(entries) + 1) * 8, (len(raw) + 1) * 8)
            self.assertEqual(outcome(bounded_environment, raw, (len(raw) + 1) * 8 - 1), ('reject',))
        self.assertEqual(bounded_environment(b'EPOCH=2\0EPOCH=\0EPOCH=3\0', 256)[1], (3, 40))

    def test_word_width_normalization_and_rejection(self):
        for n in range(1, 65):
            for char in b'01aAfF':
                value = b'0x' + bytes([char]) * n
                self.assertEqual(bounded_word(value), f'{int(value, 16):064x}'.encode())
        for bad in (b'', b'0x', b'0X1', b'1', b'0xg', b'0x1\0', b'0x' + b'1' * 65):
            self.assertIsNone(bounded_word(bad))
        # New code normalizes before copying, and rejects before writing out.
        for n in range(5):
            for chars in itertools.product(b'0AFgz', repeat=n):
                v = b'0x' + bytes(chars)
                reference = None
                if chars and all(chr(c) in '0123456789abcdefABCDEF' for c in chars):
                    reference = f'{int(v, 16):064x}'.encode()
                self.assertEqual(bounded_word(v), reference)

    def test_order_preserves_shortlex_block_address_prefix_ties(self):
        values = [bytes(v) for n in range(4) for v in itertools.product(b'0aF', repeat=n)]
        for a, b in itertools.product(values, repeat=2):
            self.assertEqual(bounded_compare(a, b), 1 if a < b else 2 if a > b else 0)
        # Actual caller compares prefix width, block, then address, then prefix.
        needs = list(itertools.product((b'0', b'f', b'00'), (1, MAX), (b'0' * 42, b'f' * 42)))
        for a, b in itertools.product(needs, repeat=2):
            ap, ab, aa = a
            bp, bb, ba = b
            old = (len(ap), ab, aa, ap) < (len(bp), bb, ba, bp)
            new = len(ap) < len(bp) if len(ap) != len(bp) else ab < bb if ab != bb else (bounded_compare(aa, ba) == 1 if aa != ba else bounded_compare(ap, bp) == 1)
            self.assertEqual(old, new)

    def test_key_decode_all_nibbles_and_full_word(self):
        for hi, lo in itertools.product(b'0123456789abcdefABCDEF', repeat=2):
            text = bytes([hi, lo]) * 32
            got = bytes(digit(text[k * 2]) * 16 + digit(text[k * 2 + 1]) for k in range(32))
            self.assertEqual(got, bytes.fromhex(text.decode()))
        self.assertEqual(digit(ord('g')), 16)

    def test_prefix_every_width_and_mutation(self):
        h = bytes(range(32))
        full = h.hex().encode()
        for n in range(65):
            p = full[:n]
            self.assertTrue(prefix_check(h, p))
            self.assertTrue(prefix_check(h, p.upper()))
            for i in range(n):
                mutated = p[:i] + (b'1' if p[i] == 48 else b'0') + p[i + 1:]
                self.assertFalse(prefix_check(h, mutated))
        self.assertFalse(prefix_check(h, full + b'0'))
        self.assertFalse(prefix_check(h, b'g'))

    def test_summary_schema_and_u64_accounting(self):
        names = (b'blocks=', b'matched=', b'bad=', b'unavailable=', b'no_header=')
        def candidate(raw):
            # Model wfb_line's exact whitespace, including CR, not bytes.split
            # which would additionally accept vertical tab/form feed.
            if b'\0' in raw or b'\n' in raw[:-1]:
                return None
            fields = [v for v in __import__('re').split(b'[ \t\r]+', raw.rstrip(b'\n').strip(b' \t\r')) if v]
            if len(fields) != 6 or fields[0] != b'state':
                return None
            values = []
            for prefix, field in zip(names, fields[1:]):
                if not field.startswith(prefix):
                    return None
                text = field[len(prefix):]
                if not 1 <= len(text) <= 20 or not text.isdigit() or int(text) > MAX:
                    return None
                values.append(int(text))
            blocks, matched, bad, unavailable, noheader = values
            return tuple(values) if blocks and not bad and not noheader and matched <= blocks and unavailable == blocks - matched else None
        for blocks, matched, bad, unavailable, noheader in itertools.product((0, 1, 2, MAX), repeat=5):
            values = (blocks, matched, bad, unavailable, noheader)
            line = b'state ' + b' '.join(k + str(v).encode() for k, v in zip(names, values)) + b'\n'
            valid = blocks > 0 and bad == 0 and noheader == 0 and matched <= blocks and unavailable == blocks - matched
            self.assertEqual(candidate(line), values if valid else None)
        good = b'state blocks=2 matched=1 bad=0 unavailable=1 no_header=0'
        for separator in (b' ', b'\t', b'\r'):
            self.assertIsNotNone(candidate(good.replace(b' ', separator)))
        for mutated in (good + b' extra', good.replace(b'blocks=', b'block='),
                        good.replace(b'blocks=2', b'blocks=18446744073709551616'),
                        good.replace(b'blocks=2', b'blocks='), good + b'\nextra',
                        good.replace(b' ', b'\v'), good.replace(b'matched=1', b'matched=-1')):
            self.assertIsNone(candidate(mutated))

    def test_summary_offset_bounds_before_decimal_suffix(self):
        policy = (ROOT / 'src-tl/witness_fix/policy.tl').read_text()
        part = policy.split('fn wfp_summary_number(', 1)[1].split('fn wfp_summary(', 1)[0]
        self.assertLess(part.index('if field < 1 || field > 5'), part.index('load64(record + 24'))
        self.assertLess(part.index('if s > n || len > n - s'), part.index('wfb_equal_at(p, n, s'))
        self.assertLess(part.index('if len <= width'), part.index('wfb_equal_at(p, n, s'))
        summary = policy.split('fn wfp_summary(', 1)[1]
        self.assertIn('if wfb_line(p, n, 0, record) != n', summary)
        self.assertLess(summary.index('matched > blocks'), summary.index('blocks - matched'))
        for n, offset, size in itertools.product((0, 1, 64, 8388608), (0, 1, 64, MAX), (0, 1, 64, MAX)):
            accepted = offset <= n and size <= n - offset
            if accepted:
                self.assertLessEqual(offset + size, n)

    def test_authored_native_driver_literals_and_call_extents(self):
        # Validate source fixture byte counts only; never execute TL.
        import ast
        import re
        driver = (ROOT / 'tests/node/witness_fix/policy_driver.tl').read_text()
        literals = {}
        for name, cap, literal in re.findall(r'var (\w+): \[u8; (\d+)\] = ("(?:[^"\\]|\\.)*");', driver):
            raw = ast.literal_eval(literal).encode()
            self.assertLess(len(raw), int(cap))
            literals[name] = raw
        self.assertEqual(len(literals['wp_env']), 33)
        self.assertEqual(len(literals['wp_summary']), 57)
        self.assertIn('wfp_environment(bufaddr(wp_env), 33,', driver)
        self.assertIn('wfp_summary(bufaddr(wp_summary), 57,', driver)
        self.assertEqual(literals['wp_env'].count(b'|'), 5)
        self.assertIn('load64(bufaddr(wp_table) + 40) != 0', driver)
        self.assertLessEqual((33 + 1) * 8, 288)
        self.assertEqual(len(re.findall(r'return (?:[1-9]|1[0-9]|2[0-6]);', driver)), 26)

    def test_original_shape_vs_decimal_hex_exit_codes_preserved(self):
        policy = (ROOT / 'src-tl/witness_fix/policy.tl').read_text()
        word = policy.split('fn wfp_word(', 1)[1].split('fn wfp_key(', 1)[0]
        self.assertIn('if n < 3 || n > 66 { return 1; }', word)
        self.assertIn('if wfb_hex(p + 2, n - 2) != 0 { return 2; }', word)
        number = policy.split('fn wfp_summary_number(', 1)[1].split('fn wfp_summary(', 1)[0]
        self.assertIn('if len <= width { return 1; }', number)
        self.assertIn('if wfb_decimal_at(p, n, s + width, s + len, out) != 0 { return 2; }', number)
        summary = policy.split('fn wfp_summary(', 1)[1]
        self.assertIn('if status != 0 { return status; }', summary)
        collapse = (ROOT / 'src-tl/witness_fix/collapse.tl').read_text()
        self.assertIn('if status == 2 { wf_die(2); }', collapse)
        self.assertIn('if status != 0 { wf_die(1); }', collapse)

    def test_owned_span_contracts_and_no_legacy_or_trust(self):
        policy = (ROOT / 'src-tl/witness_fix/policy.tl').read_text()
        for banned in ('@legacy', '@trusted', 'syscall6(', 'rt_mmap(', 'wf_strlen(', 'j_hexval('):
            self.assertNotIn(banned, policy)
        for contract in ('@span(p, n, env, cap, defaults, 16)', '@span(a, an, b, bn)',
                         '@span(p, n, out, 64)', '@span(slot, n, key, 32)', '@span(hash, 32, prefix, n)'):
            self.assertIn(contract, policy)
        self.assertLess(policy.index('if n < 3 || n > 66'), policy.index('if load8(p)'))
        self.assertIn('if pad + k >= 64', policy)
        self.assertIn('if entries > n || entries > (cap - 8) / 8', policy)
        self.assertIn('if hi >= 16 || lo >= 16', policy)
        sources = (ROOT / 'src-tl/witness_fix/sources.list').read_text().splitlines()
        self.assertEqual(sources.count('src-tl/witness_fix/policy.tl'), 1)
        self.assertLess(sources.index('src-tl/witness_fix/bytes.tl'), sources.index('src-tl/witness_fix/policy.tl'))

    def test_offset_helpers_keep_owned_base_and_exact_bounds(self):
        kernels = (ROOT / 'src-tl/witness_fix/bytes.tl').read_text()
        policy = (ROOT / 'src-tl/witness_fix/policy.tl').read_text()
        eq = kernels.split('fn wfb_equal_at(', 1)[1].split('fn wfb_decimal_at(', 1)[0]
        dec = kernels.split('fn wfb_decimal_at(', 1)[1].split('fn wfb_append(', 1)[0]
        self.assertIn('if off > n || qn > n - off', eq)
        self.assertLess(eq.index('if index >= n'), eq.index('load8(p + index)'))
        self.assertIn('if start > n || end > n || start > end', dec)
        self.assertIn('if len == 0 || len > 20', dec)
        self.assertLess(dec.index('if index >= n || index >= end'), dec.index('load8(p + index)'))
        self.assertNotIn('wfb_equal(p + s', policy)
        self.assertNotIn('wfb_decimal(p + s', policy)
        self.assertGreaterEqual(policy.count('wfb_equal_at(p, n, s,'), 8)
        self.assertEqual(policy.count('wfb_decimal_at(p, n,'), 3)
        for n, off, qn in itertools.product((0, 1, 12, 64), (0, 1, 12, 64, MAX), (0, 1, 12, 64, MAX)):
            if off <= n and qn <= n - off:
                self.assertTrue(all(0 <= off + i < n for i in range(qn)))
        for raw in (b'0', b'0001', b'18446744073709551615', b'18446744073709551616', b'x', b'', b'1' * 21):
            full = b'prefix' + raw + b'trailer'
            start, end = 6, 6 + len(raw)
            # Offsets select the exact original bytes, never the suffix/trailer.
            selected = bytes(full[start + i] for i in range(end - start))
            valid = 1 <= len(raw) <= 20 and raw.isdigit() and int(raw) <= MAX
            self.assertEqual(selected, raw)
            self.assertEqual(1 <= len(selected) <= 20 and selected.isdigit() and int(selected) <= MAX, valid)

    def test_actual_diagnostic_guards_keep_complete_word_and_table_spans(self):
        policy = (ROOT / 'src-tl/witness_fix/policy.tl').read_text()
        word = policy.split('fn wfp_word(', 1)[1].split('fn wfp_key(', 1)[0]
        self.assertIn('if dst >= 64 || src >= n', word)
        self.assertIn('store8(out + dst, load8(p + src))', word)
        self.assertNotIn('out + pad + k', word)
        for digits in range(1, 65):
            pad = 64 - digits
            for k in range(digits):
                self.assertLess(pad + k, 64)
                self.assertLess(2 + k, digits + 2)
        add = policy.split('fn wfp_need_add(', 1)[1].split('fn wfp_need_swap(', 1)[0]
        sort = policy.split('fn wfp_need_sort(', 1)[1]
        self.assertLess(add.index('if off + 136 > cap'), add.index('wfp_need_compare(table + off, item)'))
        for offset in ('a', 'b'):
            self.assertLess(sort.index(f'if {offset} + 136 > cap'), sort.index('wfp_need_compare(table + a, table + b)'))
            self.assertLess(sort.index(f'if {offset} + 136 > cap'), sort.index('wfp_need_swap(table + a, table + b)'))
        env = policy.split('fn wfp_environment(', 1)[1].split('fn wfp_compare(', 1)[0]
        self.assertEqual(env.count('if off + 8 > cap'), 2)
        self.assertIn('store64(env + off, p + s)', env)
        self.assertIn('store64(env + off, 0)', env)
        self.assertIn('if i < s { return 1; }', env)

    def test_line_outer_counter_preserves_old_offsets_counts_and_rejection(self):
        def scan(raw, pos, counted):
            n = len(raw)
            if pos >= n:
                return None
            start, nf, steps, fields = pos, 0, 0, []
            while (steps < n if counted else pos < n):
                steps += 1
                if pos >= n:
                    break
                c = raw[pos]
                if c == 10:
                    break
                if c in (32, 9, 13):
                    pos += 1
                else:
                    begin = pos
                    while pos < n:
                        c = raw[pos]
                        if c in (32, 9, 13, 10):
                            break
                        if c == 0:
                            return None
                        pos += 1
                    if pos < begin:
                        return None
                    if nf < 8:
                        fields.append((begin, pos - begin))
                    nf += 1
            if pos < n:
                pos += 1
            return start, pos, nf, fields
        for n in range(5):
            for values in itertools.product((0, 9, 10, 13, 32, 97), repeat=n):
                raw = bytes(values)
                for pos in range(n + 1):
                    self.assertEqual(scan(raw, pos, True), scan(raw, pos, False), (raw, pos))
        for raw in (b'a ' * 20 + b'z', b' ' * 100, b'a' * 100, b'a\nb\n', b''):
            self.assertEqual(scan(raw, 0, True), scan(raw, 0, False))
        kernels = (ROOT / 'src-tl/witness_fix/bytes.tl').read_text()
        line = kernels.split('fn wfb_line(', 1)[1]
        self.assertIn('while steps < n && steps < WFB_CAP fuel WFB_CAP', line)
        self.assertLess(line.index('steps = steps + 1'), line.index('if pos >= n { break; }'))
        self.assertLess(line.index('if pos < s'), line.index('pos - s'))

    def test_adapters_supply_real_owned_lengths_and_keep_failure_status(self):
        driver = (ROOT / 'src-tl/drivers/fetch_witness_fix.tl').read_text()
        self.assertIn('let cap = (n + 1) * 8;', driver)
        self.assertIn('let envp = rt_alloc(cap); wf_envp = envp;', driver)
        self.assertIn('wfp_environment(wf_mem(wf_env_data, n), n, envp, cap, bufaddr(wf_defaults)) != 0 { wf_die(2); }', driver)
        rpc = (ROOT / 'src-tl/witness_fix/rpc.tl').read_text()
        self.assertIn('let status = wfp_word(wf_mem(p, n), n, bufaddr(wf_word_scratch));', rpc)
        self.assertIn('if status == 2 { wf_die(2); }', rpc)
        self.assertIn('if status != 0 { wf_die(1); }', rpc)
        collapse = (ROOT / 'src-tl/witness_fix/collapse.tl').read_text()
        self.assertIn('let sn = wf_strlen(slot);', collapse)
        self.assertIn('wfp_key(wf_mem(slot, sn), sn, bufaddr(wf_key))', collapse)
        self.assertIn('wfp_prefix(bufaddr(wf_hash), record + 64, prefix_n)', collapse)
        self.assertIn('let an = wf_strlen(addr); let pn = wf_strlen(prefix);', collapse)
        self.assertIn('wfp_need_record(bufaddr(wf_need_scratch), block, wf_mem(addr, an), an, wf_mem(prefix, pn), pn)', collapse)
        self.assertIn('wfp_need_sort(bufaddr(wf_needs), WFP_NEED_BYTES, wf_needn)', collapse)


if __name__ == '__main__':
    unittest.main()
