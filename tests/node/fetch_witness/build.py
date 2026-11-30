#!/usr/bin/env python3
"""Explicit native build gate. Never called by activation or static controls.

Nonempty TLC selects the historical FILES... -o OUT frontend. Otherwise an
explicit TL0C (or --tl0c) selects framed stdin build0. No compiler probing,
fallback build, wrapper removal, or automatic use of seed/tlc.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[3]
SOURCE_LIST = ROOT / 'src-tl/fetch_witness/sources.list'
SOURCES = tuple(SOURCE_LIST.read_text().splitlines())
assert len(SOURCES) == len(set(SOURCES)) == 12
assert all(p.startswith('src-tl/') and p.endswith('.tl') and '..' not in p for p in SOURCES)



def select_compiler(env, tl0c=None):
    # These are executable names/paths, NOT command strings to shell-split.
    if env.get('TLC'):
        return 'file-list', env['TLC']
    if tl0c or env.get('TL0C'):
        return 'stdin', str(tl0c or env['TL0C'])
    raise ValueError('set TLC=file-list-frontend or TL0C=stdin-compiler (or --tl0c)')


def source_stream(root=ROOT):
    # The same exact production bytes/order in both compiler contracts.
    return b''.join((root / f).read_bytes() + b'\n\x1c' for f in SOURCES)


def build_plan(mode, compiler, output, root=ROOT):
    if mode == 'file-list':
        return [compiler, 'build0', *(str(root / f) for f in SOURCES), '-o', str(output)]
    if mode == 'stdin':
        return [compiler, 'build0']
    raise ValueError('unknown compiler contract')


def load_owner():
    # Reuse the repository's reviewed exclusive-subreaper/pidfd ownership
    # implementation. Importing it performs no process or native work.
    spec = importlib.util.spec_from_file_location('wf_owner', ROOT / 'tests/node/pcvec/native_gate.py')
    owner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(owner)
    return owner


def owned_communicate(argv, timeout, *, input=None, receipt=None, **kwargs):
    # One command at a time; OwnedTree rejects preexisting children. Orphaned
    # compiler/fixture grandchildren are adopted, checked and pidfd-cleaned,
    # including setsid escapees. NEVER signal a numeric PID or process group.
    # Missing/unconfirmed cleanup blocks success; outer supervision is still
    # required for SIGKILL/host death or an uninterruptible kernel wait.
    owner = load_owner()
    tree = owner.OwnedTree()
    report = {'returncode': None, 'timed_out': False, 'error': ''}
    failure = None
    stdout = stderr = None
    with owner.interrupt_handlers():
        try:
            owner.check_interrupt()
            tree.start()
            owner.check_interrupt()
            tree.proc = subprocess.Popen(argv, start_new_session=True, **kwargs)
            stdout, stderr = tree.proc.communicate(input=input, timeout=timeout)
            report['returncode'] = tree.proc.returncode
            owner.check_interrupt()
        except BaseException as error:
            failure = error
            report['timed_out'] = isinstance(error, subprocess.TimeoutExpired)
            report['error'] = type(error).__name__ + ': command failed'
        finally:
            report['cleanup'] = tree.cleanup() if tree.active else {'confirmed': True, 'not_started': True}
            if tree.proc is not None:
                report['returncode'] = tree.proc.returncode
                for stream in (tree.proc.stdin, tree.proc.stdout, tree.proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError as error:
                            report['pipe_close_error'] = True
                            if failure is None:
                                failure = error
                                report['error'] = type(error).__name__ + ': pipe close failed'
        if receipt is not None:
            receipt.write_text(json.dumps(report, indent=2) + '\n')
        if failure is not None:
            # Preserve TimeoutExpired (and other original failures), even when
            # cleanup succeeds. Receipt must be examined before lane release.
            raise failure
        cleanup = report['cleanup']
        if not cleanup['confirmed'] or cleanup.get('unexpected_survivors') or cleanup.get('term', 0) or cleanup.get('kill', 0):
            raise RuntimeError('command exited but required descendant cleanup; inspect ownership receipt')
    return report['returncode'], stdout, stderr


def compiler_snapshot(path):
    # The selected executable only: a TLC wrapper's transitive tools are NOT
    # authenticated by this receipt. Hash before AND after actual compilation.
    path = Path(path)
    resolved = path.resolve(strict=True)
    with resolved.open('rb') as stream:
        before = os.fstat(stream.fileno())
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        after = os.fstat(stream.fileno())
    def identity(st):
        return (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    if identity(before) != identity(after) or path.resolve(strict=True) != resolved or identity(path.stat()) != identity(after):
        raise RuntimeError('compiler changed while snapshotting')
    return {'resolved': str(resolved), 'identity': list(identity(after)), 'sha256': digest}



def cache_key(mode, compiler, root=ROOT):
    # Content only, never environment values or git/mtime shortcuts. The
    # caller must keep these inputs stable through publication and exec.
    key = hashlib.sha256(b'fetch-witness-cache-v1\0' + mode.encode() + b'\0')
    selected = compiler_snapshot(compiler)
    key.update(selected['resolved'].encode() + b'\0' + selected['sha256'].encode())
    for relative in (*SOURCES, 'tests/node/fetch_witness/build.py',
                     'src-tl/node/fetch_witness.sh', 'src-tl/fetch_witness/bootstrap.sh', 'src-tl/fetch_witness/sources.list', 'scripts/build0.sh', 'tests/node/pcvec/native_gate.py'):
        with (root / relative).open('rb') as stream:
            data = stream.read(8388609)
        if len(data) > 8388608:
            raise ValueError('build input exceeds 8 MiB')
        key.update(relative.encode() + b'\0' + len(data).to_bytes(8, 'little') + data)
    return key.hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--tl0c', type=Path, help='explicit stdin compiler; nonempty TLC still wins')
    ap.add_argument('--out', type=Path, help='new output directory')
    ap.add_argument('--cache-key', action='store_true', help='hash build inputs only; never compile')
    args = ap.parse_args()
    try:
        mode, requested = select_compiler(os.environ, args.tl0c)
    except ValueError as error:
        ap.error(str(error))
    compiler = shutil.which(requested)
    if compiler is None:
        ap.error('selected compiler executable not found')
    # Resolve relative executable before changing cwd, without changing env.
    compiler = str(Path(compiler).absolute())
    if args.cache_key:
        if args.out is not None:
            ap.error('--cache-key and --out are mutually exclusive')
        print(cache_key(mode, compiler))
        return
    if args.out is None:
        ap.error('build requires --out NEW_DIRECTORY')
    compiler_before = compiler_snapshot(compiler)
    source = source_stream()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    (out / 'compiler-before.json').write_text(json.dumps(compiler_before, indent=2) + '\n')
    (out / 'program.tl').write_bytes(source)
    (out / 'sources.json').write_text(json.dumps({
        'kind': 'production source assembly; no proof claim',
        'compiler_contract': mode,
        'program_sha256': hashlib.sha256(source).hexdigest(),
        'sources': [{'path': f, 'sha256': hashlib.sha256((ROOT / f).read_bytes()).hexdigest()}
                    for f in SOURCES],
    }, indent=2) + '\n')
    stage = out / 'fetch_witness.partial'
    argv = build_plan(mode, compiler, stage)
    try:
        with (stage if mode == 'stdin' else out / 'build.out').open('xb') as stdout, (out / 'build.err').open('xb') as err:
            returncode, _, _ = owned_communicate(
                argv, 300, input=source if mode == 'stdin' else None,
                receipt=out / 'OWNERSHIP.json', cwd=ROOT,
                stdin=subprocess.PIPE if mode == 'stdin' else subprocess.DEVNULL,
                stdout=stdout, stderr=err)
            if returncode != 0:
                raise RuntimeError(f'build failed ({returncode}); see build.err')
        with stage.open('rb') as stream:
            header = stream.read(64)
        if len(header) != 64 or header[:6] != b'\x7fELF\x02\x01' or header[18:20] != b'\x3e\x00':
            raise RuntimeError('compiler did not produce a Linux x86-64 ELF')
        stage.chmod(0o700)
        # A local reproducibility receipt, NOT compiler authenticity or proof.
        with stage.open('rb') as stream:
            binary_digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        compiler_after = compiler_snapshot(compiler)
        (out / 'compiler-after.json').write_text(json.dumps(compiler_after, indent=2) + '\n')
        if compiler_before != compiler_after:
            raise RuntimeError('compiler changed during build')
        # Reject changes during compilation; file-list and stdin must describe
        # the same current production bytes recorded before the build.
        if source_stream() != source:
            raise RuntimeError('source changed during build')
        stage.rename(out / 'fetch_witness')
        (out / 'BUILD.json').write_text(json.dumps({
            'kind': 'local compiler execution receipt; NOT proof or compiler authentication',
            'compiler_contract': mode, 'compiler_sha256': compiler_before['sha256'],
            'compiler_before': compiler_before, 'compiler_after': compiler_after,
            'program_sha256': hashlib.sha256(source).hexdigest(),
            'binary_sha256': binary_digest, 'exit': returncode,
        }, indent=2) + '\n')
    finally:
        stage.unlink(missing_ok=True)


if __name__ == '__main__':
    main()
