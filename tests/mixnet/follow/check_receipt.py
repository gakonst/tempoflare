#!/usr/bin/python3
"""Check a real check0 receipt; synthetic --self-test never invokes a compiler."""
import argparse
from pathlib import Path
import re

SHARED = """flb_prefix flb_alloc_at flb_copy flb_cat flb_eq flb_digit flb_num
flb_fmt flb_env_match flb_token_end flb_trim_end flb_match_at flb_has
flb_copy_bytes flb_proof_tail""".split()
KERNELS = """mf_sep mf_token_start mf_token_end mf_trim mf_snapshot_next
mf_genesis_chunk mf_after mf_env_decode mf_env_index mf_env_install mf_args mf_arg
mf_owned_alloc mf_owned_copy mf_owned_cat mf_owned_dec mf_owned_len mf_owned_get
mf_owned_default mf_owned_set mf_owned_assign""".split()
ROW = re.compile(r'^fn (\w+) line [0-9]+ cost (?:[0-9]+|inf) traps [0-9]+ unproven ([0-9]+) raw ([0-9]+)(?: .*)?$')


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def audit(text, mode):
    lines = text.splitlines()
    summaries = [s for s in lines if s.startswith('summary ')]
    require(len(summaries) == 1, 'exactly one summary required')
    require(re.findall(r'\bviolations ([0-9]+)(?= |$)', summaries[0]) == ['0'], summaries[0])
    require(not any(s.startswith('violation ') for s in lines), 'violation present')
    wanted = SHARED + KERNELS + (['main'] if mode == 'edges' else [])
    rows = {}
    for line in lines:
        if not line.startswith('fn '):
            continue
        match = ROW.fullmatch(line)
        require(match is not None, ('malformed function row', line))
        name, unproven, raw = match.groups()
        require(name not in rows, ('duplicate row', name))
        rows[name] = (int(unproven), int(raw), line)
    for name in wanted:
        require(name in rows, ('missing scoped helper', name))
        unproven, raw, line = rows[name]
        require((unproven, raw) == (0, 0), line)
        require('@trusted' not in line, ('scoped helper became trusted', line))
    return len(wanted)


def self_test():
    names = SHARED + KERNELS + ['main']
    rows = ['fn ' + n + ' line 1 cost 1 traps 1 unproven 0 raw 0' for n in names]
    summary = 'summary fns 37 bounded 37 recursive 0 bound_attr 0 total_attr 8 traps 23 unproven 0 raw 0 alloc_fns 0 run_reach 0 alloc_in_run 0 violations 0 inferred 23 dropped 0'
    valid = '\n'.join(rows + [summary])
    require(audit(valid, 'production') == len(SHARED + KERNELS), 'production helper count')
    require(audit(valid, 'edges') == len(names), 'edge helper count')
    bad = [valid.replace('violations 0', 'violations 1'),
           valid + '\nviolation 65 line 1', valid + '\n' + summary,
           valid.replace(rows[0] + '\n', ''), valid + '\n' + rows[0],
           valid.replace('unproven 0', 'unproven 1', 1),
           valid.replace('raw 0', 'raw 1', 1),
           valid.replace(rows[0], rows[0] + ' @trusted'),
           valid.replace('cost 1', 'cost bogus', 1),
           valid.replace('fn main line', 'fn other line')]
    for i, text in enumerate(bad):
        try:
            audit(text, 'edges')
        except ValueError:
            continue
        raise AssertionError(('accepted invalid receipt', i))
    print('receipt-parser synthetic PASS 2 positive + 10 negative; NOT compiler evidence')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('mode', nargs='?', choices=['production', 'edges'])
    parser.add_argument('receipt', nargs='?', type=Path)
    args = parser.parse_args()
    if args.self_test:
        self_test()
    else:
        if args.mode is None or args.receipt is None:
            parser.error('mode and actual check0 receipt required')
        count = audit(args.receipt.read_text(), args.mode)
        print('check0 scoped helpers PASS', args.mode, count)


if __name__ == '__main__':
    main()
