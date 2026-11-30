#!/usr/bin/env python3
"""Strict event-bin output gate. Reads raw stdout only; never pads/rewrites it."""
import argparse, json
from pathlib import Path
from check import parse_output, require, U64

def parse_bins(raw):
    totals = parse_output(raw)  # Original ordered T/u64/B-total checks remain active.
    rows = []
    for line in raw.decode('ascii').splitlines():
        words = line.split()
        if words[0] != 'B':
            continue
        stamp = int(words[1])
        require(stamp <= U64, 'B timestamp overflow')
        partial = words[-1] == 'partial=1'
        values = dict((k, int(v)) for k,v in (w.split('=') for w in words[2:]))
        if rows:
            require(stamp == rows[-1]['timestamp'] + 1, 'duplicate/gapped/reversed B timestamp')
        rows.append(dict(timestamp=stamp, partial=partial, **{k:values[k] for k in ('sent','ok','err','wait_ms')}))
    require(rows and rows[-1]['partial'], 'missing final partial B')
    require(sum(row['partial'] for row in rows) == 1, 'multiple partial B records')
    return rows, totals

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('stdout', type=Path)
    a = p.parse_args()
    rows, totals = parse_bins(a.stdout.read_bytes())
    print(json.dumps(dict(scope='output schema/arithmetic ONLY, not event-time attribution proof',
                         passed=True, full_bins=len(rows)-1, partial_bin=rows[-1], totals=totals)))
if __name__ == '__main__':
    main()
