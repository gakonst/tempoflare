#!/usr/bin/env python3
"""OFFLINE NATIVE GATE, run only when the root authorizes the heavy lane.
usage: python3 -B tests/node/fetch_live/real_witness.py PREBUILT_FETCH_LIVE COMPILER
Exercises legacy TLC=file-list frontend AND TLC-absent TL0C=stdin modes.
Uses the real production witness source bytes and build0 helper, with fixture
RPC/fetch dependencies only. The candidate itself assembles and builds both
helper ELFs. Executes node_state(empty input) and grind(one known keccak case).
This is NOT an onchain witness/state-root correctness or live RPC test.
"""
from pathlib import Path
import sys
from differential import run_one


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    candidate, compiler = [Path(x).resolve(strict=True) for x in sys.argv[1:]]
    for mode in ['legacy', 'stdin']:
        result = run_one({'name': 'real-witness-production-build', 'first': 1, 'count': 1,
                          'env': {'WITNESS': '1', 'FIN': '0'}, 'timeout': 900},
                         candidate, real_compiler=compiler, witness_mode=mode)
        assert result['status'] == 0, (result['status'], result['stderr'])
        assert not result['stderr'], result['stderr']
        assert not result['leftovers'], result['leftovers']
        assert {'kind': 'real-witness-tools-executed'} in result['events'], result['events']
        assert result['stdout'] == 'B 1 h1 0\nT tx1\nW witness1\nR raw1\n', result['stdout']
    print('PASS both compiler modes: real production WITNESS assembly/build/exec (offline fixture fetch)')


if __name__ == '__main__':
    main()
