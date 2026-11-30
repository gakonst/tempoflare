#!/usr/bin/env python3
"""Literal numeric-kernel MODEL vs independent Decimal oracle; no TL execution."""
from decimal import Decimal, InvalidOperation, localcontext
from itertools import product
import re
import unittest

CAP = 8388608
MAX = 9007199254740991
GRAMMAR = re.compile(rb'(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?\Z')


def numeric_model(p, out):
    n = len(p)
    if n == 0 or n > CAP:
        return 1
    i, first, last, digits, whole = 0, n, 0, 0, 0
    c = p[0]
    if not 48 <= c <= 57:
        return 1
    if c == 48:
        i, digits, whole = 1, 1, 1
    else:
        while i < n and 48 <= p[i] <= 57:
            c = p[i]
            if c != 48:
                if first == n:
                    first = digits
                last = digits + 1
            digits += 1
            i += 1
        whole = digits
    if i < n and p[i] == 46:
        i += 1
        begin = i
        while i < n and 48 <= p[i] <= 57:
            if p[i] != 48:
                if first == n:
                    first = digits
                last = digits + 1
            digits += 1
            i += 1
        if i == begin:
            return 1
    mantissa_end, negative, exponent = i, False, 0
    if i < n and p[i] in b'eE':
        i += 1
        if i < n and p[i] in b'+-':
            negative = p[i] == 45
            i += 1
        begin = i
        while i < n:
            c = p[i]
            if not 48 <= c <= 57:
                return 1
            if exponent <= CAP + 16:
                exponent = min(CAP + 17, exponent * 10 + c - 48)
            i += 1
        if i == begin:
            return 1
    if i != n:
        return 1
    if last == 0:
        out[0] = 0
        return 0
    if negative and exponent > whole:
        return 1
    cut = whole - exponent if negative else whole + exponent
    if cut < last or cut < first or cut - first > 16:
        return 1
    value, ordinal = 0, 0
    for c in p[:mantissa_end]:
        if c != 46:
            if first <= ordinal < cut:
                if value > 900719925474099:
                    return 1
                value = value * 10 + c - 48
                if value > MAX:
                    return 1
            ordinal += 1
    pad = 0
    while ordinal < cut and pad < 16:
        if value > 900719925474099:
            return 1
        value *= 10
        if value > MAX:
            return 1
        ordinal += 1
        pad += 1
    if ordinal < cut:
        return 1
    out[0] = value
    return 0


def oracle(p):
    if not GRAMMAR.fullmatch(p):
        return None
    if all(c in b'0.' for c in p.lower().split(b'e')[0]):
        return 0
    with localcontext() as ctx:
        ctx.prec = max(80, len(p) + 20)
        try:
            value = Decimal(p.decode('ascii'))
            if not 0 <= value <= MAX or value != value.to_integral_value():
                return None
            return int(value)
        except (InvalidOperation, ValueError):
            return None


class NumericModels(unittest.TestCase):
    def check(self, p):
        out = [12345]
        want = oracle(p)
        self.assertEqual(numeric_model(p, out), int(want is None), p)
        self.assertEqual(out[0], 12345 if want is None else want, p)

    def test_short_grammar_exhaustion(self):
        # 66429 short byte strings, including malformed JSON controls.
        for n in range(1, 6):
            for values in product(b'01.eE+-9x', repeat=n):
                self.check(bytes(values))
        self.check(b'')

    def test_integral_spellings_and_safe_boundary(self):
        for value in (0, 1, 999, 8192000, 8193001, MAX - 1, MAX, MAX + 1):
            for zeroes in (0, 1, 2, 20, 256):
                if value:
                    self.check((str(value) + '0' * zeroes + 'e-' + str(zeroes)).encode())
                for exponent in ('e0', 'E+0000', 'e-00000'):
                    self.check((str(value) + '.' + '0' * (zeroes + 1) + exponent).encode())
        for p in (b'8192e3', b'8.192e6', b'81920000e-1', b'0.8192000e7',
                  b'8192000.0000000001', b'8191999.9999999999', b'0e9999999999999999999999',
                  b'1e9999999999999999999999', b'1e-9999999999999999999999',
                  b'1e+', b'1e--1', b'00', b'01', b'1.', b'.1', b'1e1\x00', b'1e\xff'):
            self.check(p)

    def test_explicit_rounding_nonparity(self):
        # jq's binary64 may round these to a requested integer. We reject
        # mathematically fractional values; this is an explicit domain limit.
        for p in (b'8192000.0000000001', b'8191999.9999999999'):
            self.assertEqual(float(p), 8192000)
            self.assertIsNone(oracle(p))
            out = [17]
            self.assertEqual(numeric_model(p, out), 1)
            self.assertEqual(out, [17])

if __name__ == '__main__':
    unittest.main()
