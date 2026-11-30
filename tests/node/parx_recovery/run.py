#!/usr/bin/env python3
"""One full-source native primitive build/run; not EVM/block replay.

Wrapper presence and values are retained IN MEMORY ONLY. No wrapper values
are put into command arguments, logs, source manifests or other files here.
The supervisor remains responsible for a full source freeze and containment.
"""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[3]
SUCCESS = "PASS 38 native primitive assertions; real child publication/reaping; not EVM/block replay"


def need(condition, message):
    if not condition:
        raise ValueError(message)


def environment():
    # Copy neither arbitrary TL_* modes nor external node source overrides.
    # Retain present-but-empty wrapper values as well as nonempty values.
    names = ("PATH", "HOME", "SHIPPY_REMOTE", "CARGO_BUILD_RUSTC_WRAPPER", "RUSTC_WRAPPER")
    env = {name: os.environ[name] for name in names if name in os.environ}
    env.update(LC_ALL="C", SHIPPY_REMOTE_BUILD="0")
    return env


def invoke(command, env, out, name):
    with (out / (name + ".out")).open("wb") as stdout, \
            (out / (name + ".err")).open("wb") as stderr:
        result = subprocess.run(command, cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                                stdout=stdout, stderr=stderr, check=False)
    need(result.returncode == 0, name + " failed; see retained output")
    need((out / (name + ".err")).stat().st_size == 0,
         name + " emitted diagnostics; see retained output")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("compiler", type=Path, help="raw stdin-build0 compiler, NOT the FILES/-o adapter")
    parser.add_argument("out", type=Path, help="new evidence directory outside the source tree")
    args = parser.parse_args()
    compiler, out = args.compiler.resolve(strict=True), args.out.resolve()
    need(os.access(compiler, os.X_OK), "compiler is not executable")
    need(out != ROOT and ROOT not in out.parents, "evidence must be outside the source tree")
    out.mkdir(parents=True, exist_ok=False)
    (out / "tmp").mkdir()
    inputs = [compiler, ROOT / "tests/crypto/tlc.sh", *sorted(Path(__file__).parent.iterdir()),
              ROOT / "src-tl/node/import.tl", ROOT / "src-tl/node/handler_par_tail.tl",
              ROOT / "src-tl/exec/tempo.tl", ROOT / "src-tl/exec/par_ahead.tl"]
    (out / "inputs.sha256").write_text("".join(
        digest(path) + "  " + str(path) + "\n" for path in inputs if path.is_file()))
    env = environment()
    with (out / "head.txt").open("wb") as stream:
        subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, env=env, stdout=stream, check=True)
    with (out / "working.patch").open("wb") as stream:
        subprocess.run(["git", "diff", "--binary"], cwd=ROOT, env=env, stdout=stream, check=True)
    build_env = dict(env, TMPDIR=str(out / "tmp"), STATE_FILES="full", TL0C=str(compiler),
                     DRIVER=str(ROOT / "tests/node/parx_recovery/driver.tl"))
    # Production FILES/-o adapter receives file arguments; only TL0C is raw.
    invoke(["timeout", "-k", "10", "300", "sh", "scripts/node-follow/build.sh",
            "tests/crypto/tlc.sh", str(out / "native")], build_env, out, "build")
    invoke(["timeout", "-k", "5", "30", str(out / "native")], env, out, "run")
    (out / "want").write_bytes(b"TXG 0 0 0\nTXG 0 0 0\n38 0\n")
    need((out / "run.out").read_bytes() == b"TXG 0 0 0\nTXG 0 0 0\n38 0\n", "expected two accepted-record diagnostics then exactly 38 assertions, zero failures")
    print(SUCCESS)


if __name__ == "__main__":
    main()
