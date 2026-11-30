#!/usr/bin/env python3
"""Native checker fixture runner. Invoke ONLY with root heavy-lane permission.

The compiler argument must be a freshly built tlc containing this worktree's
check.tl, not seed/tlc (whose checker predates the implementation). No build,
network, environment mutation, process pool, model repair or retries here.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('compiler', type=Path)
    parser.add_argument('--out', type=Path, required=True, help='fresh directory')
    args = parser.parse_args()
    compiler = args.compiler.resolve(strict=True)
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    cases = json.loads((HERE / 'cases.json').read_text())
    results = []
    for case in cases:
        source = HERE / 'cases' / (case['name'] + '.tl')
        capture = subprocess.run([str(compiler), 'check', str(source)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 timeout=30, check=False)
        (out / (case['name'] + '.stdout')).write_bytes(capture.stdout)
        (out / (case['name'] + '.stderr')).write_bytes(capture.stderr)
        diagnostic = capture.stdout + capture.stderr
        if case['accepted']:
            passed = capture.returncode == 0 and b': ok:' in diagnostic and b'error[' not in diagnostic
        else:
            token = ('error[' + case['error_kind'] + ']').encode()
            passed = capture.returncode == 1 and token in diagnostic
        row = dict(name=case['name'], rc=capture.returncode, passed=passed,
                   source_sha256=hashlib.sha256(source.read_bytes()).hexdigest())
        results.append(row)
        (out / 'results.json').write_text(json.dumps(results, indent=2) + '\n')
        if not passed:
            raise SystemExit('FIRST FAILURE ' + case['name'] + '; evidence: ' + str(out))
    print(json.dumps(dict(scope='focused real checker; not full DEX acceptance',
                         cases=len(results), passed=True)))


if __name__ == '__main__':
    main()
