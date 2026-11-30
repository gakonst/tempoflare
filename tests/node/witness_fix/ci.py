#!/usr/bin/env python3
"""Source-bound offline CI gate. Local native execution requires root's heavy GO.

Reuses build.py's reviewed descendant owner and run.py's exact 40+24 fixtures.
The parent owns the complete worker with a 1200-second deadline, including all
compiler/fixture descendants. Per-command owners and the 180-second suite bound
remain active. SIGKILL/host death still requires the CI job/root outer owner.
"""
import argparse
from contextlib import contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def elf(path):
    path = path.resolve(strict=True)
    header = path.read_bytes()[:64]
    assert len(header) == 64 and header[:6] == b'\x7fELF\x02\x01' and header[18:20] == b'\x3e\x00'
    s = path.stat()
    return {'sha256': sha(path), 'dev': s.st_dev, 'ino': s.st_ino,
            'mtime_ns': s.st_mtime_ns, 'ctime_ns': s.st_ctime_ns, 'mode': s.st_mode}


def snapshot(build):
    paths = set(build.SOURCES) | {
        'src-tl/witness_fix/sources.list', 'src-tl/node/fetch_witness_fix.sh',
        'scripts/build0.sh', 'scripts/test.sh', 'tests/spf/tlc.sh',
        'tests/node/pcvec/native_gate.py', 'seed/tlc'}
    paths.update(p.relative_to(ROOT).as_posix() for p in HERE.iterdir() if p.is_file())
    return {p: sha(ROOT / p) for p in sorted(paths)}


@contextmanager
def compiler_environment(compiler, frontend=None):
    # Compiler contract selection only. Remote/rust wrapper values AND absence
    # are inherited exactly; no environment values or secret digests are logged.
    original = os.environ.copy()
    try:
        os.environ['TLC'] = str(frontend) if frontend is not None else ''
        os.environ['TL0C'] = str(compiler)
        yield
    finally:
        os.environ.clear()
        os.environ.update(original)


def suite(harness, binary, out):
    out.mkdir()
    native = harness.native(binary, out)
    cli = harness.cli_malformed(binary, out)
    assert len(native) == 40 and len(cli) == 24
    return {'native_cases': native, 'cli_malformed_cases': cli}


def lifecycle(harness, binary, out):
    # Extra real-process regressions; original 40+24 cases stay untouched.
    out.mkdir()
    rows = []
    for i in range(4):
        name = 'held_pipe_' + str(i)
        row, _, _ = harness.case(binary, out, name, {'held_pipe': True},
                                 text='B 9\nH marker\nR marker\n', success=False,
                                 args=('--child-ms', '1000'))
        descendant = int((out / name / 'descendant.pid').read_text())
        state = Path('/proc') / str(descendant) / 'stat'
        assert not state.exists() or state.read_text().split()[2] == 'Z', 'surviving descendant'
        rows.append(row)
    return rows


def cache_path(root, compiler, mode):
    paths = [compiler.resolve(), root / 'src-tl/witness_fix/sources.list',
             root / 'src-tl/node/fetch_witness_fix.sh', root / 'scripts/build0.sh']
    paths += [root / p for p in (root / 'src-tl/witness_fix/sources.list').read_text().splitlines()]
    framed = (mode + '\n').encode()
    for path in paths:
        assert '\n' not in str(path) and '\\' not in str(path)
        framed += (sha(path) + '  ' + str(path) + '\n').encode()
    return root / 'target/witness-fix' / hashlib.sha256(framed).hexdigest()


def bootstrap(build, compiler, mode, out):
    out.mkdir()
    root = out / 'repo space;literal$(no-command)'
    root.mkdir()
    for rel in (*build.SOURCES, 'src-tl/witness_fix/sources.list',
                'src-tl/node/fetch_witness_fix.sh', 'scripts/build0.sh',
                'tests/spf/tlc.sh', 'tests/node/witness_fix/build.py',
                'tests/node/pcvec/native_gate.py'):
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, dest)
    h = load('wf_bootstrap_' + mode, HERE / 'run.py')
    h.ROOT = root
    h.ENTRYPOINT = root / 'src-tl/node/fetch_witness_fix.sh'
    frontend = root / 'tests/spf/tlc.sh' if mode == 'files' else None
    selected = frontend if frontend is not None else compiler
    binary = cache_path(root, selected, mode)
    assert not (root / 'target/witness-fix').exists()
    with compiler_environment(compiler, frontend):
        cold, text, calls = h.case(binary, out, 'cold')
        identity = elf(binary)
        warm, warm_text, warm_calls = h.case(binary, out, 'warm')
        assert text == warm_text and calls == warm_calls and elf(binary) == identity
        original_case = h.case

        def cache_unchanged(*args, **kwargs):
            result = original_case(*args, **kwargs)
            assert elf(binary) == identity, 'warm fixture rebuilt/replaced canonical ELF'
            assert not list(binary.parent.glob('.build.*')), 'leaked build temporary'
            return result

        h.case = cache_unchanged
        try:
            result = suite(h, binary, out / 'full')
            result['lifecycle_cases'] = lifecycle(h, binary, out / 'lifecycle')
        finally:
            h.case = original_case
        assert elf(binary) == identity
        assert not list(binary.parent.glob('.build.*'))
        shutil.copy2(binary, out / 'retained.ELF')
        save(out / 'ELF.json', identity)
        result.update(cold=cold, warm=warm, cache_key=binary.name, ELF=identity)
        return result


def worker(compiler, out):
    out.mkdir()
    build = load('wf_ci_build', HERE / 'build.py')
    h = load('wf_ci_fixtures', HERE / 'run.py')
    result = {'static': h.static_controls()}
    models = [('build_contract_test.py', 28), ('bounded_test.py', 5),
              ('policy_test.py', 15), ('need_table_test.py', 6)]
    for name, count in models:
        rc, stdout, stderr = build.owned_communicate(
            [sys.executable, '-B', str(HERE / name)], 30,
            receipt=out / (name + '-OWNERSHIP.json'), cwd=ROOT,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        (out / (name + '.stdout')).write_bytes(stdout)
        (out / (name + '.stderr')).write_bytes(stderr)
        assert rc == 0 and f'Ran {count} tests'.encode() in stdout + stderr
        assert b'\nOK\n' in stdout + stderr
    with compiler_environment(compiler):
        rc, stdout, stderr = build.owned_communicate(
            [sys.executable, '-B', str(HERE / 'build.py'), '--tl0c', str(compiler), '--out', str(out / 'direct-build')],
            340, receipt=out / 'DIRECT-BUILD-OWNERSHIP.json', cwd=ROOT,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        (out / 'direct-build.stdout').write_bytes(stdout)
        (out / 'direct-build.stderr').write_bytes(stderr)
        assert rc == 0
        binary = out / 'direct-build/fetch_witness_fix'
        elf(binary)
        receipt = h.validate_build(binary)
        result['direct'] = suite(h, binary, out / 'direct')
        result['direct']['lifecycle_cases'] = lifecycle(h, binary, out / 'direct-lifecycle')
        assert h.validate_build(binary) == receipt
        result['direct']['build_receipt'] = receipt
    result['stdin'] = bootstrap(build, compiler, 'stdin', out / 'stdin')
    result['files'] = bootstrap(build, compiler, 'files', out / 'files')
    result['kind'] = '54 model controls; original40native+24CLI each direct/stdin/SPF; 12 extra held-pipe regressions; real cold/warm; offline only'
    save(out / 'RESULT.json', result)


def main():
    if not __debug__:
        raise SystemExit('assertion controls require non-optimized Python')
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--compiler', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--worker', action='store_true', help=argparse.SUPPRESS)
    args = ap.parse_args()
    compiler = args.compiler.resolve(strict=True)
    assert os.access(compiler, os.X_OK)
    compiler_before = elf(compiler)
    out = args.out.resolve()
    assert out != ROOT and ROOT not in out.parents, 'evidence must be outside worktree'
    if args.worker:
        worker(compiler, out)
        return
    out.mkdir(parents=True, exist_ok=False)
    build = load('wf_outer_build', HERE / 'build.py')
    before = snapshot(build)
    save(out / 'INPUTS.json', before)
    with (out / 'gate.stdout').open('xb') as stdout, (out / 'gate.stderr').open('xb') as stderr:
        rc, _, _ = build.owned_communicate(
            [sys.executable, '-B', str(Path(__file__).resolve()), '--worker',
             '--compiler', str(compiler), '--out', str(out / 'work')], 1200,
            receipt=out / 'OUTER-OWNERSHIP.json', cwd=ROOT,
            stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr)
    assert rc == 0, 'witness gate failed; inspect retained output/ownership'
    assert before == snapshot(build), 'gate inputs changed'
    assert compiler_before == elf(compiler), 'compiler identity changed'
    result = json.loads((out / 'work/RESULT.json').read_text())
    assert all(len(result[m]['native_cases']) == 40 and len(result[m]['cli_malformed_cases']) == 24
               for m in ('direct', 'stdin', 'files'))
    assert all(len(result[m]['lifecycle_cases']) == 4 for m in ('direct', 'stdin', 'files'))
    save(out / 'RESULT.json', {'passed': True, 'inputs_unchanged': True,
                              'compiler': compiler_before, 'coverage': result['kind']})
    print('witness_fix: 54 models; 3x(40 native+24 CLI); 12 extra held-pipe regressions; actual stdin/SPF cold+warm PASS')


if __name__ == '__main__':
    main()
