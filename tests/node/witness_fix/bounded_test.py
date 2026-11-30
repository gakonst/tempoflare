#!/usr/bin/env python3
"""Pure Python models and TL source contracts, NOT TL execution or proof."""
import itertools
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[3]
MAX = 18446744073709551615


def decimal(p):
    if not 1 <= len(p) <= 20:
        return None
    v = 0
    for c in p:
        if c < 48 or c > 57:
            return None
        d = c - 48
        if v > 1844674407370955161 or v == 1844674407370955161 and d > 5:
            return None
        v = v * 10 + d
    return v


def record(p, pos):
    start, fields = pos, []
    while pos < len(p) and p[pos] != 10:
        if p[pos] in (32, 9, 13):
            pos += 1
        else:
            s = pos
            while pos < len(p) and p[pos] not in (32, 9, 10, 13):
                if p[pos] == 0:
                    return None
                pos += 1
            fields.append((s, pos - s))
    if pos < len(p):
        pos += 1
    return start, pos, len(fields), fields[:8]


class BoundedModels(unittest.TestCase):
    def test_full_u64_decimal_and_overflow(self):
        for v in (0, 1, 9, 10, 9007199254740993, MAX - 1, MAX):
            self.assertEqual(decimal(str(v).encode()), v)
        for s in (b'', b'-1', b'+1', b'0x10', b'1 ', b'18446744073709551616', b'9' * 21):
            self.assertIsNone(decimal(s))
        for n in range(6):
            for chars in itertools.product(b'019x', repeat=n):
                p = bytes(chars)
                ref = int(p) if p and p.isdigit() else None
                self.assertEqual(decimal(p), ref)

    def test_format_all_bases(self):
        for base in range(2, 17):
            for v in (0, 1, base - 1, base, MAX, 9007199254740993):
                n, x = 1, v // base
                while x and n < 64:
                    n += 1
                    x //= base
                self.assertEqual(x, 0)
                out = bytearray(64)
                x = v
                for i in reversed(range(n)):
                    out[i] = b'0123456789abcdef'[x % base]
                    x //= base
                self.assertEqual(int(out[:n], base), v)

    def test_record_offsets_and_field_cap(self):
        for n in range(6):
            for chars in itertools.product(b'a \t\r\n\0', repeat=n):
                p = bytes(chars)
                if not p:
                    continue
                got = record(p, 0)
                line = p.split(b'\n', 1)[0]
                if b'\0' in line:
                    self.assertIsNone(got)
                    continue
                _, end, nf, fields = got
                expected = line.split()
                self.assertEqual(nf, len(expected))
                self.assertEqual([p[s:s + k] for s, k in fields], expected[:8])
                self.assertEqual(end, len(line) + (len(line) < len(p)))
        p = b' '.join([b'word'] * 12) + b'\nnext'
        got = record(p, 0)
        self.assertEqual((got[2], len(got[3])), (12, 8))
        self.assertEqual(p[got[1]:], b'next')

    def test_hex_limits_and_carry(self):
        for value in (0, 1, 16383, 16384, 16385, MAX, (1 << 256) - 1):
            word = f'{value:064x}'
            n = 0
            for c in word:
                d = int(c, 16)
                if n > 1024 or n == 1024 and d != 0:
                    n = None
                    break
                n = n * 16 + d
            self.assertEqual(n, value if value <= 16384 else None)
        for value in (0, 15, 255, 4294967295, (1 << 256) - 2):
            digits = bytearray(f'{value:064x}'.encode())
            for i in reversed(range(64)):
                d = int(chr(digits[i]), 16) + 1
                digits[i] = b'0123456789abcdef'[d % 16]
                if d != 16:
                    break
            self.assertEqual(int(digits, 16), value + 1)

    def test_source_boundaries_not_annotation_relabel(self):
        source = (ROOT / 'src-tl/witness_fix/bytes.tl').read_text()
        self.assertNotIn('@legacy', source)
        self.assertNotIn('@trusted', source)
        self.assertNotIn('syscall6(', source)
        self.assertIn('fn wfb_line(p: u64, n: u64, pos: u64, out: u64)', source)
        self.assertIn('@span(p, n, out, 152)', source)
        self.assertIn('if n > cap - used', source)
        self.assertIn('if v == 1844674407370955161 && d > 5', source)
        self.assertIn('if room == 0 { return 1; }', source)
        paths = (ROOT / 'src-tl/witness_fix/sources.list').read_text().splitlines()
        self.assertEqual(len(paths), len(set(paths)))
        self.assertTrue(all((ROOT / p).is_file() for p in paths))
        # Python belongs to tests only, and cannot be reached by the bootstrap.
        self.assertFalse(list((ROOT / 'src-tl/witness_fix').glob('*.py')))
        shell = (ROOT / 'tests/node/witness_fix/bootstrap.proposed.sh').read_text()
        self.assertNotIn('python', shell)
        self.assertNotIn('tests/', shell)


if __name__ == '__main__':
    unittest.main()
