#!/usr/bin/env python3
"""Finite repo-relative witness CI gate, not activation or full acceptance.

Explicit stdin compiler only; no probing/fallback, lease, network or writes to
production. Reuse reviewed retained-file strict ownership and actual build.py
provenance; never admit a prebuilt ELF or Python model as TL execution.
Outer supervision remains necessary for SIGKILL/host death containment.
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

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
CHECKED = ('src-tl/rt.tl', 'src-tl/sys.tl', 'src-tl/exec/span.tl',
           'src-tl/witness_fix/bytes.tl', 'src-tl/fetch_witness/kernels.tl',
           'tests/node/fetch_witness/checked_driver.tl')
KERNELS = ('fwp_slot_is_word', 'fwp_request_id', 'fwp_numeric_id', 'fwp_insert_response')
MODELS = ('checked_test.py', 'model_test.py', 'numeric_model.py')
SUCCESS = ('normal', 'escaped-duplicate', 'retry', 'exponent-id', 'fraction-id',
           'signed-exponent-id', 'scaled-id', 'no-jsonrpc', 'duplicate-id',
           'unknown-id', 'empty-batch', 'partial-batch', 'ordered-nodes',
           'ordered-barrier', 'escaped-id-key')
FAILURE = ('error', 'malformed', 'fractional-id', 'huge-id', 'string-id',
           'invalid-utf8', 'oversized', 'early-exit', 'hang', 'descendant',
           'held-stderr', 'cancel')
CASES = ([(m, 1, 2, False) for m in SUCCESS + FAILURE]
         + [('normal', b, j, False) for b, j in ((2, 1), (3, 2), (40, 4))]
         + [(m, 3, 2, False) for m in ('partial-batch', 'duplicate-id', 'ordered-nodes')]
         + [('normal', 1, 2, True)])


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def read(path):
    return json.loads(path.read_text())


def save(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write('\n')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def frame(paths):
    return b''.join((ROOT / p).read_bytes() + b'\n\x1c' for p in paths)


def source_contract(reference, canonical, bootstrap):
    need(hashlib.sha256(reference).hexdigest() ==
         '7393062f173bef7101fdbfaf2f2bed26a5d2ca6768d0026378af823cbfc54e42',
         'original shell reference changed')
    need(canonical == bootstrap, 'canonical launcher must equal retained bootstrap proposal')
    lines = [line.strip() for line in bootstrap.decode().splitlines() if line.strip().startswith('exec ')]
    need(lines == ['exec "$B" "$R" "$1" "$2" "$3"'], 'public launcher must forward only RPC FIRST COUNT')


def snapshot(build):
    paths = set(build.SOURCES) | set(CHECKED)
    paths.update(p.relative_to(ROOT).as_posix() for p in HERE.iterdir() if p.is_file())
    paths.update(('src-tl/fetch_witness/sources.list', 'src-tl/fetch_witness/bootstrap.sh',
                  'src-tl/node/fetch_witness.sh', 'scripts/build0.sh', 'scripts/test.sh',
                  'tests/node/fetch_blocks/ownership.py', 'tests/node/witness_fix/build.py',
                  'tests/node/pcvec/native_gate.py'))
    source_contract((HERE / 'reference.sh').read_bytes(),
                    (ROOT / 'src-tl/node/fetch_witness.sh').read_bytes(),
                    (ROOT / 'src-tl/fetch_witness/bootstrap.sh').read_bytes())
    return {p: digest(ROOT / p) for p in sorted(paths)}


def owner_ok(path, expected):
    r = read(path)
    c = r['cleanup']
    need(type(r.get('returncode')) is int and r['returncode'] == expected
         and r.get('timed_out') is False and r.get('error') == ''
         and not r.get('pipe_close_error'), 'command exit/timeout/owner error')
    need(c.get('confirmed') is True and c.get('remaining') == []
         and not c.get('not_started') and not c.get('unexpected_survivors')
         and c.get('term', 0) == c.get('kill', 0) == 0 and not c.get('error'),
         'ownership rescue, survivor or unconfirmed cleanup')


def check0_report(text):
    summaries = re.findall(r'^summary .*\bviolations ([0-9]+)(?:\s|$)', text, re.M)
    need(summaries == ['0'] and not any(s.startswith('violation ') for s in text.splitlines()),
         'missing/ambiguous/nonzero check0 summary')
    records = {}
    for name in KERNELS:
        lines = [s for s in text.splitlines() if s.startswith('fn ' + name + ' ')]
        need(len(lines) == 1 and re.search(r'\bunproven 0 raw 0(?:\s|$)', lines[0])
             and '@total' in lines[0] and '@trusted' not in lines[0],
             'checked kernel record missing or weakened')
        records[name] = lines[0]
    return dict(summary_violations=[0], kernels=records)


def expected_cases():
    result = {}
    for mode, batch, jobs, broken in CASES:
        label = f'{mode}-b{batch}-j{jobs}' + ('-broken-output' if broken else '')
        rc = 141 if broken else 0 if mode in SUCCESS else 143 if mode == 'cancel' else 1
        result[label] = (rc, mode in SUCCESS and mode != 'retry' and not broken)
    return result


def check_native(directory, binary, owners):
    r = read(directory / 'RESULT.json')
    rows = r['results']
    expected = expected_cases()
    need(r['kind'] == 'ACTUAL native offline execution (not proof)'
         and r['binary_sha256'] == digest(binary), 'native ELF binding differs')
    need(len(rows) == len(expected) == 34 and {row['mode'] for row in rows} == set(expected),
         'native case membership differs')
    for row in rows:
        rc, reference = expected[row['mode']]
        need(type(row['exit']) is int and row['exit'] == rc
             and row.get('actual_reference_equal', False) is reference, 'native/ref outcome differs')
        owners[directory / row['mode'] / 'ownership.json'] = rc
        if reference:
            owners[directory / row['mode'] / 'reference/ownership.json'] = 0
    need(sum(ref for _, ref in expected.values()) == 20, 'reference membership differs')
    return len(rows), 20


def main():
    need(__debug__ and sys.flags.optimize == 0, 'optimized Python forbidden')
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--compiler', type=Path, required=True, help='explicit stdin build0/check0 compiler')
    ap.add_argument('--out', type=Path, required=True, help='NEW evidence directory outside repository')
    ap.add_argument('--phase', choices=('models', 'check0', 'build', 'all'), required=True)
    args = ap.parse_args()
    need(not os.environ.get('TLC'), 'TLC file-list frontend is not the node CI compiler contract')
    need(not any(os.environ.get(k) for k in ('PYTHONPATH', 'PYTHONHOME', 'PYTHONOPTIMIZE')),
         'unsafe Python environment')
    selected = shutil.which(str(args.compiler))
    need(selected is not None, 'explicit compiler is not executable')
    compiler = str(Path(selected).resolve(strict=True))
    build = load('fw_ci_build', HERE / 'build.py')
    owner = load('fw_ci_owner', ROOT / 'tests/node/fetch_blocks/ownership.py')
    before = snapshot(build)
    compiler_before = build.compiler_snapshot(compiler)
    out = owner.new_external(args.out)
    result = dict(passed=False, phase=args.phase, full_acceptance=False,
                  models_run=0, checked_programs=0, checked_runtime_cases=0,
                  built_artifacts=0, native_cases=0, actual_reference_equal=0,
                  bootstrap_run=False, public_cli_run=False, inputs_unchanged=False,
                  numeric_domain='safe integral JSON IDs; fractional binary64-rounding jq nonparity excluded',
                  gaps=['bootstrap/cache contracts and public CLI hex FIRST/ignored tail are not exercised',
                        'outer caller success, meter/scorecard and activation are separate gates'], error=None)
    owners = {}
    env = dict(os.environ, TL0C=compiler, TLC='', SHIPPY_REMOTE_BUILD='0', PYTHONDONTWRITEBYTECODE='1')

    def command(name, argv, timeout, input_path=None, silent=False):
        d = out / name
        need(owner.command(argv, d, timeout=timeout, env=env, input_path=input_path) == 0,
             name + ' exited nonzero')
        need(read(d / 'argv.json') == [str(a) for a in argv], 'actual argv differs')
        need(read(d / 'STATUS.json') == dict(passed=True, returncode=0, timeout_seconds=timeout,
             error=None, ownership='OWNERSHIP.json'), 'command status differs')
        owner_ok(d / 'OWNERSHIP.json', 0)
        owners[d / 'OWNERSHIP.json'] = 0
        if silent:
            need((d / 'stdout').stat().st_size == (d / 'stderr').stat().st_size == 0,
                 'checked driver must be silent')
        return d

    try:
        save(out / 'INPUTS-before.json', before)
        save(out / 'COMPILER-before.json', compiler_before)
        if args.phase in ('models', 'all'):
            for name in MODELS:
                command('model-' + name[:-3], [sys.executable, '-B', str(HERE / name)], 120)
                result['models_run'] += 1
        if args.phase in ('check0', 'all'):
            program = frame(CHECKED)
            unit = out / 'checked-program.tl'
            unit.write_bytes(program)
            save(out / 'CHECKED-SOURCES.json', dict(paths=list(CHECKED), suffix_hex='0a1c',
                 program_sha256=hashlib.sha256(program).hexdigest(), bytes=len(program)))
            d = command('checked-check0', [compiler, 'check0'], 300, unit)
            need((d / 'stderr').stat().st_size == 0, 'unexpected check0 stderr')
            save(out / 'CHECK0.json', check0_report((d / 'stdout').read_text()))
            result['checked_programs'] = 1
            production = build.source_stream()
            production_unit = out / 'production-program.tl'
            production_unit.write_bytes(production)
            save(out / 'PRODUCTION-SOURCES.json', dict(paths=list(build.SOURCES), suffix_hex='0a1c',
                 program_sha256=hashlib.sha256(production).hexdigest(), bytes=len(production)))
            d = command('production-check0', [compiler, 'check0'], 300, production_unit)
            need((d / 'stderr').stat().st_size == 0, 'unexpected production check0 stderr')
            save(out / 'PRODUCTION-CHECK0.json', check0_report((d / 'stdout').read_text()))
            need(production_unit.read_bytes() == build.source_stream() == production, 'production frame changed')
            result['checked_programs'] = 2
            if args.phase == 'all':
                d = command('checked-build', [compiler, 'build0'], 300, unit)
                need((d / 'stderr').stat().st_size == 0, 'unexpected checked build stderr')
                binary = d / 'stdout'
                with binary.open('rb') as stream:
                    header = stream.read(64)
                need(len(header) == 64 and header[:6] == b'\x7fELF\x02\x01'
                     and header[18:20] == b'\x3e\x00', 'checked build is not Linux x86-64 ELF')
                binary.chmod(0o700)
                os.link(binary, out / 'checked-driver')
                binary_before = digest(binary)
                save(out / 'CHECKED-BUILD.json', dict(compiler=compiler_before,
                     program_sha256=hashlib.sha256(program).hexdigest(), binary_sha256=binary_before,
                     kind='actual local compiler execution; not compiler authentication or full proof'))
                command('checked-runtime', [str(out / 'checked-driver')], 60, silent=True)
                need(digest(binary) == digest(out / 'checked-driver') == binary_before,
                     'checked ELF changed during runtime')
                need(unit.read_bytes() == frame(CHECKED) == program, 'checked frame changed')
                result.update(checked_runtime_cases=1, built_artifacts=1)
        if args.phase in ('build', 'all'):
            command('production-build', [sys.executable, '-B', str(HERE / 'build.py'),
                    '--tl0c', compiler, '--out', str(out / 'production')], 360)
            owners[out / 'production/OWNERSHIP.json'] = 0
            owner_ok(out / 'production/OWNERSHIP.json', 0)
            result['built_artifacts'] += 1
            if args.phase == 'all':
                binary = out / 'production/fetch_witness'
                command('native-command', [sys.executable, '-B', str(HERE / 'native.py'),
                        '--binary', str(binary), '--build-dir', str(out / 'production'),
                        '--out', str(out / 'native')], 1200)
                n, r = check_native(out / 'native', binary, owners)
                result.update(native_cases=n, actual_reference_equal=r)
        found = {p for p in out.rglob('*.json') if p.name.lower() == 'ownership.json'}
        need(found == set(owners), 'ownership receipt membership differs')
        for path, rc in owners.items():
            owner_ok(path, rc)
        after = snapshot(build)
        compiler_after = build.compiler_snapshot(compiler)
        save(out / 'INPUTS-after.json', after)
        save(out / 'COMPILER-after.json', compiler_after)
        need(after == before and compiler_after == compiler_before, 'source/helper/compiler changed')
        if args.phase == 'all':
            need(result['models_run'] == 3 and result['checked_programs'] == 2
                 and result['checked_runtime_cases'] == 1 and result['built_artifacts'] == 2
                 and result['native_cases'] == 34 and result['actual_reference_equal'] == 20,
                 'finite gate coverage incomplete')
        save(out / 'OWNERSHIP-INDEX.json', [dict(path=str(p.relative_to(out)), expected_exit=rc,
             sha256=digest(p)) for p, rc in sorted(owners.items())])
        result.update(passed=True, inputs_unchanged=True, ownership_receipts=len(owners))
    except BaseException as error:
        result['error'] = type(error).__name__
        raise
    finally:
        save(out / 'RESULT.json', result)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
