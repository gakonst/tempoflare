"""Retained-file adapter around the existing reviewed strict command owner.

At f19, tests/node/witness_fix/ownership.py does not exist. The actual API is
witness_fix/build.py:owned_communicate, using pcvec/native_gate.py:OwnedTree.
Importing either module launches no command. Never weaken survivor rejection.
"""
import importlib.util
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[3]


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def owner_module():
    spec = importlib.util.spec_from_file_location('fb_reviewed_witness_owner', ROOT / 'tests/node/witness_fix/build.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def command(argv, out, *, timeout, env=None, input_path=None):
    """NEW command dir; all bytes/status survive failures and interrupts.

    stdin/out/err are regular files, not capture pipes. The reviewed owner
    still rejects every unexpected survivor, required TERM/KILL or missing
    cleanup confirmation even when the direct child returns zero.
    """
    out.mkdir(parents=True, exist_ok=False)
    save(out / 'argv.json', [str(arg) for arg in argv])
    report = {'passed': False, 'returncode': None, 'timeout_seconds': timeout,
              'error': None, 'ownership': 'OWNERSHIP.json'}
    stdin = None
    try:
        stdin = input_path.open('rb') if input_path else open('/dev/null', 'rb')
        with stdin, (out / 'stdout').open('xb') as stdout, (out / 'stderr').open('xb') as stderr:
            rc, _, _ = owner_module().owned_communicate(
                [str(arg) for arg in argv], timeout, receipt=out / 'OWNERSHIP.json',
                cwd=ROOT, env=env, stdin=stdin, stdout=stdout, stderr=stderr)
        report.update(returncode=rc, passed=True)
        return rc
    except BaseException as error:
        # Do not log environment values, exception command text or secrets.
        report['error'] = type(error).__name__
        receipt = out / 'OWNERSHIP.json'
        if receipt.exists():
            report['returncode'] = json.loads(receipt.read_text()).get('returncode')
        raise
    finally:
        save(out / 'STATUS.json', report)


def new_external(value):
    out = Path(value).expanduser().resolve()
    if out == ROOT or ROOT in out.parents:
        raise ValueError('--out must be outside candidate worktree')
    out.mkdir(parents=True, exist_ok=False)
    return out
