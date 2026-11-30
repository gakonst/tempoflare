#!/usr/bin/env python3
"""Lightweight pure controls only: NOT a TL compiler or execution claim."""
from collections import OrderedDict
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[3]


def final_rows(rows, finalized):
    rows = sorted(rows, key=lambda r: r[0])
    last = max((h for h, cert in rows if cert is not None), default=-1)
    upto = rows[-1][0] if finalized >= rows[-1][0] else last
    return [(h, cert if cert is not None else '-') for h, cert in rows if h <= upto]


def want(old, new, keep):
    seen = set()
    recent = []
    for line in reversed(old + new):
        if line not in seen:
            seen.add(line)
            recent.append(line)
    return list(reversed(recent[:keep]))


class Controls(unittest.TestCase):
    def test_descendant_and_sort(self):
        self.assertEqual(final_rows([(3, None), (1, None), (2, 'c2')], 0), [(1, '-'), (2, 'c2')])
        self.assertEqual(final_rows([(3, None), (1, None), (2, None)], 3), [(1, '-'), (2, '-'), (3, '-')])
        self.assertEqual(final_rows([(1, None)], 0), [])

    def test_lru_not_sorted_unique(self):
        self.assertEqual(want(['a', 'b'], ['a', 'c', 'a'], 2), ['c', 'a'])
        self.assertEqual(want(['a'], ['b'], 0), [])

    def test_hash_cache_matches_shell_delete_on_replay(self):
        shell = {}
        slots = [None] * 1101
        for h in list(range(1, 2400)) + list(range(2320, 2450)):
            val = 'h' + str(h)
            shell[h] = val
            shell.pop(h - 1100, None)
            slots[h % 1101] = (h, val)
            if h >= 1100 and slots[(h - 1100) % 1101] is not None and slots[(h - 1100) % 1101][0] == h - 1100:
                slots[(h - 1100) % 1101] = None
            actual = dict(x for x in slots if x is not None)
            # Replaying old heights leaves shell's future-height files: cache
            # must retain those too until overwritten by a colliding residue.
            self.assertEqual(actual, shell)

    def test_build_launcher_preserves_explicit_compiler_contracts(self):
        code = (ROOT / 'src-tl/fetch_live/live.tl').read_text()
        build = code.split('fn fl_build_state(grind: u64) -> u64 {', 1)[1].split('\nfn fl_fetch', 1)[0]
        expected = [
            'fl_args(bufaddr(fls_env));',
            'fl_arg(fl_cat(bufaddr(fls_TL0C_eq), fl_tlc));',
            'fl_arg(bufaddr(fls_sh));',
            'fl_arg(fl_cat(fl_root, bufaddr(fls_buildpath)));',
            'fl_arg(bufaddr(fls_o));',
            'fl_arg(fl_cat(fl_source, bufaddr(fls_rt)));',
        ]
        offsets = [build.index(item) for item in expected]
        self.assertEqual(offsets, sorted(offsets))
        self.assertEqual(build.count('fl_arg(bufaddr(fls_o));'), 2)
        self.assertIn('if fl_build_stdin == 1 {', build)
        self.assertIn('fl_args(fl_tlc); fl_arg(bufaddr(fls_build0));', build)
        self.assertIn('if fl_build_stdin == 0 {', build)
        self.assertIn('fl_run(0, bufaddr(fls_nullpath), 0, 3600000)', build)

    def test_checked_kernel_build_and_cache_membership(self):
        # Static contract only: compiler/native execution is run.sh's job.
        kernels = (ROOT / 'src-tl/fetch_live/bytes.tl').read_text()
        self.assertNotIn('@legacy', kernels)
        self.assertNotIn('@trusted', kernels)
        for path in ['build-fetch-live.sh', 'scripts/node-follow/fetch-live.sh']:
            recipe = (ROOT / path).read_text()
            names = re.findall(r'"\$R/src-tl/([^"]+)"', recipe)
            self.assertEqual(names, ['rt.tl', 'sys.tl', 'fetch_live/config.tl',
                                    'fetch_live/bytes.tl', 'fetch_live/linux.tl',
                                    'fetch_live/live.tl', 'drivers/fetch_live.tl'])
        callers = ''.join((ROOT / path).read_text() for path in
                          ['src-tl/fetch_live/linux.tl', 'src-tl/fetch_live/live.tl'])
        for name in re.findall(r'fn (flb_\w+)\(', kernels):
            self.assertIn(name + '(', callers + kernels.split('fn ' + name + '(', 1)[0]
                          + kernels.split('fn ' + name + '(', 1)[1].split('}', 1)[-1])

    def test_bounded_live_helper_call_sites(self):
        # These are static regression controls, not checker/native evidence.
        code = (ROOT / 'src-tl/fetch_live/live.tl').read_text()
        driver = (ROOT / 'src-tl/drivers/fetch_live.tl').read_text()
        linux = (ROOT / 'src-tl/fetch_live/linux.tl').read_text()
        self.assertIn('fl_env_parse(ep, en)', driver)
        for name in ['fl_token', 'fl_trim']:
            self.assertIn('@span(p, n) fn ' + name + '(', code)
            self.assertNotIn('@total @span(p, n) fn ' + name + '(', code)
            self.assertGreater(code.count(name + '('), 1, 'no live caller')
        self.assertIn('if n > FL_FILE || i > n { return fl_die(70); }', code)
        self.assertIn('if i < start || i > n { return fl_die(70); }', code)
        self.assertIn('@total @span(dst, cap) fn fl_read(', linux)
        self.assertIn('@total @span(p, n) fn fl_write(', linux)
        native = (ROOT / 'tests/node/fetch_live/bounded_cases.tl').read_text()
        self.assertIn('@total fn main() -> u64 {', native)
        self.assertEqual(sorted(map(int, re.findall(r'return (\d+);', native))),
                         list(range(26)) + [31])
        # The real token/trim wrappers remain legacy. Keep all five exact
        # calls/assertions in the existing legacy caller, not a total claim.
        legacy = (ROOT / 'tests/node/fetch_live/write_retry.tl').read_text()
        self.assertTrue(legacy.startswith('@legacy;\n'))
        self.assertEqual(sorted(map(int, re.findall(r'return (\d+);', legacy))),
                         [0, 1, 2, 3] + list(range(26, 31)))
        # Preserve the full EAGAIN/canary setup and the original five cases.
        self.assertIn('    if argc() != 2 { return 1; }\n    let fd = fl_num(sys_argv(1));\n    let i = 0;\n    while i < 256 fuel 256 { fl_st[i] = 165; i = i + 1; }\n    if fl_write(fd, bufaddr(fwr_byte), 1) != 0 { return 2; }\n    i = 0;\n    while i < 256 fuel 256 { if fl_st[i] != 165 { return 3; } i = i + 1; }\n', legacy)
        self.assertIn('    fl_pool = rt_mmap(FL_MEM); fl_used = 0;\n    let token = fl_token(ff_token, 10, 2);\n    if fl_token_end != 5 || fl_eq(token, ff_hash) != 1 { return 26; }\n    token = fl_token(ff_token, 10, 5);\n    if fl_token_end != 5 || fl_len(token) != 0 { return 27; }\n    token = fl_token(ff_token, 10, 10);\n    if fl_token_end != 10 || fl_len(token) != 0 { return 28; }\n    let trimmed = fl_trim(ff_trim, 6);\n    if fl_eq(trimmed, ff_hash) != 1 { return 29; }\n    trimmed = fl_trim(ff_trim, 0);\n    if fl_len(trimmed) != 0 { return 30; }\n', legacy)
        runner = (ROOT / 'tests/node/fetch_live/run.sh').read_text()
        self.assertIn('set -eu\n', runner)
        for binary in ['bounded-cases', 'write-retry']:
            self.assertIn('TL0C="$C" /bin/sh "$R/scripts/build0.sh" -o "$T/'
                          + binary + '" ', runner)
        self.assertIn('"$R/src-tl/fetch_live/live.tl" '
                      '"$R/tests/node/fetch_live/bounded_cases.tl"\n'
                      '"$T/bounded-cases"\n', runner)
        self.assertIn('"$R/src-tl/fetch_live/live.tl" '
                      '"$R/tests/node/fetch_live/write_retry.tl"\n'
                      'python3 -B "$R/tests/node/fetch_live/write_retry.py" '
                      '"$T/write-retry"\n', runner)
        retry_driver = (ROOT / 'tests/node/fetch_live/write_retry.py').read_text()
        self.assertIn('assert child.returncode == 0, (child.returncode, stdout, stderr)',
                      retry_driver)

    def test_static_symbol_and_delimiter_controls(self):
        files = list((ROOT / 'src-tl/fetch_live').glob('*.tl')) + [ROOT / 'src-tl/drivers/fetch_live.tl']
        code = '\n'.join(p.read_text() for p in files)
        # Comments/string contents are not source identifiers/braces.
        clean = re.sub(r'"(?:\\.|[^"\\])*"|//[^\n]*', ' ', code)
        declarations = re.findall(r'\b(?:fn|var|const)\s+(fl\w*)', clean)
        self.assertEqual(len(declarations), len(set(declarations)), 'duplicate declaration')
        self.assertEqual(set(re.findall(r'\bfl\w*', clean)) - set(declarations), set(), 'undefined local name')
        stack = []
        for c in clean:
            if c in '([{':
                stack.append(c)
            elif c in ')]}':
                self.assertTrue(stack and stack.pop() == {')': '(', ']': '[', '}': '{'}[c])
        self.assertEqual(stack, [])
        self.assertNotIn('sh -c', code.replace('// Commands are argv arrays, never evaluated command strings.', ''))


if __name__ == '__main__':
    unittest.main()
