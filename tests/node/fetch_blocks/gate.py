#!/usr/bin/env python3
"""Finite explicit diagnostic/build/native gate; preparation does not run it.

Requires root review + sole-heavy GO. No lease acquisition. Portable installed-launcher diagnostics in all; no meter or full-product
gate claims. Each phase requires
its own NEW external --out; all retains actual check0/build/native evidence.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import sys
import ownership

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent


def digest(data):
    return hashlib.sha256(data).hexdigest()


def inputs():
    relative = (ROOT/'src-tl/fetch_blocks/sources.list').read_text().splitlines()
    assert relative and len(relative) == len(set(relative))
    assert all(p.startswith('src-tl/') and p.endswith('.tl') and '..' not in Path(p).parts for p in relative)
    values = [(p, (ROOT/p).read_bytes()) for p in relative]
    # This is exactly scripts/build0.sh's framed stdin protocol.
    program = b''.join(data + b'\n\x1c' for _, data in values)
    return values, program


def snapshot():
    paths = set(p for p, _ in inputs()[0])
    paths.update(p.relative_to(ROOT).as_posix() for p in HERE.iterdir() if p.is_file())
    paths.update(['src-tl/fetch_blocks/sources.list', 'src-tl/node/fetch.sh', 'src-tl/node/fetch_witness.sh',
                  'scripts/build0.sh', 'scripts/test.sh', 'seed/tlc', 'tests/spf/tlc.sh', 'tests/crypto/tlc.sh',
                  'src-tl/witness_fix/sources.list',
                  'docs/node-source-inventory/fetch-blocks-activation.json',
                  'tests/node/witness_fix/build.py',
                  'tests/node/pcvec/native_gate.py'])
    return {p: digest((ROOT/p).read_bytes()) for p in sorted(paths)}


def compiler_identity(path):
    # Reuse reviewed stable dev/ino/size/time/hash snapshot; no compiler probe.
    return ownership.owner_module().compiler_snapshot(path)


def main():
    if not __debug__:
        raise SystemExit('assertion controls require non-optimized Python')
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--compiler', type=Path, required=True, help='explicit stdin-protocol compiler, no probing')
    ap.add_argument('--out', type=Path, required=True, help='NEW external evidence directory')
    ap.add_argument('--phase', choices=('prepare', 'check0', 'build', 'all'), required=True)
    args = ap.parse_args()
    requested = str(args.compiler)
    selected = shutil.which(requested)
    if selected is None:
        ap.error('explicit compiler is not executable')
    compiler = Path(selected).resolve(strict=True)
    out = ownership.new_external(args.out)
    result = {'passed': False, 'phase': args.phase, 'prepared': False,
              'check0_run': False, 'check0_zero_violations': False,
              'built_artifacts': 0, 'checked_programs': 0, 'violations': None,
              'ownership_receipts': [],
              'build_run': False, 'native_run': False, 'bootstrap_run': False, 'expected_cases': 17,
              'native_vsref': 0, 'mismatch0': False, 'mismatch_count': 0, 'error': None}
    before = None
    try:
        compiler_before = compiler_identity(compiler)
        before = snapshot()
        values, program = inputs()
        unit = out/'program.tl'; unit.write_bytes(program)
        source = {'framing': 'each canonical source bytes followed by LF then 0x1c',
                  'program_sha256': digest(program), 'program_bytes': len(program),
                  'sources': [{'path': p, 'bytes': len(data), 'sha256': digest(data)} for p, data in values]}
        ownership.save(out/'SOURCES.json', source)
        result['program_sha256'] = source['program_sha256']
        result['ordered_source_paths'] = [p for p, _ in values]
        ownership.save(out/'INPUTS.json', before)
        ownership.save(out/'COMPILER-before.json', compiler_before)
        result['prepared'] = True
        if args.phase in ('check0', 'all'):
            result['check0_run'] = True
            result['ownership_receipts'].append('check0/OWNERSHIP.json')
            rc = ownership.command([compiler, 'check0'], out/'check0', timeout=300, input_path=unit)
            data = (out/'check0/stdout').read_text(errors='replace')
            violation_lines = [line for line in data.splitlines() if line.startswith('violation ')]
            summaries = re.findall(r'^summary .*\bviolations ([0-9]+)(?:\s|$)', data, flags=re.M)
            ownership.save(out/'CHECK0.json', {'returncode': rc, 'summary_count': len(summaries),
                                              'summary_violations': [int(n) for n in summaries],
                                              'violation_lines': violation_lines})
            result['checked_programs'] = 1
            result['violations'] = int(summaries[0]) if len(summaries) == 1 else None
            assert rc == 0, 'check0 exited nonzero'
            assert len(summaries) == 1 and summaries[0] == '0', 'check0 missing/ambiguous/nonzero violation summary'
            assert not violation_lines, 'check0 reported violations'
            result['check0_zero_violations'] = True
        if args.phase in ('build', 'all'):
            result['build_run'] = True
            result['ownership_receipts'].append('build/OWNERSHIP.json')
            rc = ownership.command([compiler, 'build0'], out/'build', timeout=300, input_path=unit)
            assert rc == 0, 'build0 exited nonzero'
            binary = out/'build/stdout'
            with binary.open('rb') as stream:
                header = stream.read(64)
            assert len(header) == 64 and header[:6] == b'\x7fELF\x02\x01' and header[18:20] == b'\x3e\x00', 'build0 did not produce Linux x86-64 ELF'
            binary.chmod(0o700)
            # Keep raw stdout and executable as hard links, no copied image.
            os.link(binary, out/'fetch-blocks')
            result['built_artifacts'] = 1
            ownership.save(out/'BUILD.json', {'returncode': rc, 'program_sha256': digest(program),
                                             'binary_sha256': digest(binary.read_bytes()),
                                             'kind': 'actual compiler execution, not compiler authentication or proof'})
        if args.phase == 'all':
            spec = importlib.util.spec_from_file_location('fb_retained_fixture', HERE/'check.py')
            harness = importlib.util.module_from_spec(spec); spec.loader.exec_module(harness)
            fixture_out = out/'native'; fixture_out.mkdir()
            result['native_run'] = True
            harness.run_gate(out/'fetch-blocks', fixture_out, expected_build=out/'BUILD.json')
            native = json.loads((fixture_out/'RESULT.json').read_text())
            assert native['passed'] and native['completed_cases'] == native['native_vsref'] == 17
            assert native['mismatch0'] is True and native['mismatch_count'] == 0
            result.update(native_vsref=17, mismatch0=True, mismatch_count=0)
            spec = importlib.util.spec_from_file_location('fb_installed_bootstrap', HERE/'bootstrap_test.py')
            bootstrap = importlib.util.module_from_spec(spec); spec.loader.exec_module(bootstrap)
            bootstrap_out = out/'bootstrap'; bootstrap_out.mkdir()
            result['bootstrap_run'] = True
            result['bootstrap'] = bootstrap.run_gate(compiler, out/'BUILD.json', bootstrap_out)
        compiler_after = compiler_identity(compiler)
        ownership.save(out/'COMPILER-after.json', compiler_after)
        assert compiler_before == compiler_after, 'compiler identity changed'
        after = snapshot(); ownership.save(out/'INPUTS-after.json', after)
        assert before == after, 'gate inputs changed'
        result['inputs_unchanged'] = True
        # Preparation is explicitly not an acceptance pass.
        result['passed'] = args.phase != 'prepare'
    except BaseException as error:
        result['error'] = type(error).__name__
        native_receipt = out/'native/RESULT.json'
        if native_receipt.exists():
            observed = json.loads(native_receipt.read_text())
            result['native_vsref'] = observed.get('native_vsref', 0)
            result['mismatch_count'] = observed.get('mismatch_count', 0)
        raise
    finally:
        ownership.save(out/'RESULT.json', result)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
