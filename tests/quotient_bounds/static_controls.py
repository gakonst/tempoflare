#!/usr/bin/env python3
"""Independent integer/constant-status controls; NO TL build/native execution."""
import ast
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
MAX = (1 << 256) - 1


def derive_bound(constant, coefficients):
    # Independent guard model: unknown/nonconstant is NOT its constant term.
    if any(coefficients) or not 0 < constant <= MAX:
        return None
    return MAX // constant


def bit_div(n, d):
    # Integer transcription of the existing256-bit shift/subtract divider;
    # this does not execute v_div256 or establish TL checker acceptance.
    q = r = 0
    for bit in range(255, -1, -1):
        r = (r << 1) | ((n >> bit) & 1)
        if r >= d:
            r -= d
            q |= 1 << bit
    return q, r


class Controls(unittest.TestCase):
    def test_python_syntax(self):
        for path in HERE.glob('*.py'):
            ast.parse(path.read_text(), filename=str(path))

    def test_constant_status(self):
        for c in (0, -1, MAX + 1):
            self.assertIsNone(derive_bound(c, [0] * 64))
        for coeff in (-1, 1):
            self.assertIsNone(derive_bound(1 << 128, [coeff] + [0] * 63))
        self.assertEqual(derive_bound(1 << 128, [0] * 64), (1 << 128) - 1)

    def test_division_and_monotone_lemma(self):
        divisors = [1, 2, (1 << 64) - 1, 1 << 64, (1 << 64) + 3,
                    1 << 128, (1 << 128) + 1, MAX - 1, MAX]
        numerators = [0, 1, 2, (1 << 64) - 1, 1 << 64,
                      (1 << 128) - 1, 1 << 128, MAX - 1, MAX]
        for d in divisors:
            b = derive_bound(d, [0] * 64)
            self.assertEqual(bit_div(MAX, d), divmod(MAX, d))
            self.assertLessEqual(b * d, MAX)
            self.assertGreater((b + 1) * d, MAX)
            for n in numerators:
                q, r = bit_div(n, d)
                self.assertEqual((q, r), divmod(n, d))
                self.assertLessEqual(q, b)
                self.assertEqual(n, q * d + r)
                self.assertTrue(0 <= r < d)

    def test_adversarial_witnesses(self):
        h = 1 << 128
        q = MAX // h
        self.assertEqual(q * (h + 1), MAX)
        self.assertGreater(q * (h + 2), MAX)
        self.assertGreater(q, h - 2)
        y = h - 1
        self.assertEqual(h - y, 1)
        self.assertGreater(MAX // (h - y), h - 1)

    def test_fixtures_and_source_shape(self):
        cases = json.loads((HERE / 'cases.json').read_text())
        self.assertEqual(len(cases), 15)
        self.assertEqual(sum(c['accepted'] for c in cases), 8)
        self.assertEqual({c['name'] for c in cases}, {p.stem for p in (HERE / 'cases').glob('*.tl')})
        source = (ROOT / 'src-tl/check.tl').read_text()
        helper = source.split('fn div_const_bound(', 1)[1].split('// x / y (DivV):', 1)[0]
        for guard in ('!l_is_constant(divisor)', 'v_neg_sign(cs)', 'v_is_zero(cs)', 'v_cmp(cs, CK_MAXL * CK_LS) == 2'):
            self.assertIn(guard, helper)
        self.assertIn('v_div256(b * CK_LS, CK_MAXL * CK_LS, cs, b * CK_LS + 1);', helper)
        self.assertLess(helper.index('v_copy(f * CK_LS, b * CK_LS);'), helper.index('l_var(b, q);'))
        self.assertIn('res = add_fact(d, f);', helper)
        self.assertIn('else if div_const_bound(d, r, q)', source)
        # Existing zero/nonzero diagnostic branches remain intact.
        self.assertIn('l_is_constant(r) && v_is_zero(r * CK_LS)', source)
        self.assertIn('else if !prove(d, t)', source)


if __name__ == '__main__':
    unittest.main(verbosity=2)
