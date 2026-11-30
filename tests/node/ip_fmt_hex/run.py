#!/usr/bin/env python3
"""Native production-helper regression, not a proof or performance measurement."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

SOURCE = "src-tl/node/pc_ip.tl"
PREFIXES = (0, 1, 20015998343868, 281474976710655)
CASES = 65536 * len(PREFIXES)
RECORD = 17  # one length byte, then the entire 16-byte canary buffer
ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent


def digest(data):
    return hashlib.sha256(data).hexdigest()


def git_file(commit, path):
    return subprocess.run(
        ["git", "show", f"{commit}:{path}"], cwd=ROOT,
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
    ).stdout


def extract(source):
    # Preserve exact bytes, including annotations. Production's function
    # terminator is at column zero; no helper body is copied into this test.
    lines = source.splitlines(keepends=True)
    starts = [i for i, line in enumerate(lines) if re.fullmatch(
        rb"(?:@[^\n]* )?fn ip_fmt_hex\(dst: u64, v: u64\) -> u64 \{\r?\n", line)]
    if len(starts) != 1:
        raise RuntimeError("expected exactly one production ip_fmt_hex")
    start = starts[0]
    end = next(i for i in range(start + 1, len(lines)) if lines[i].strip(b"\r\n") == b"}")
    return b"".join(lines[start:end + 1])


def oracle(output):
    if output.stat().st_size != CASES * RECORD:
        raise RuntimeError(f"{output}: wrong output size")
    with output.open("rb") as stream:
        for high in PREFIXES:
            block = stream.read(65536 * RECORD)
            for low in range(65536):
                digits = format(low, "x").encode("ascii")
                want = bytes([len(digits)]) + b"\xa5" * 3 + digits + b"\xa5" * (13 - len(digits))
                got = block[low * RECORD:(low + 1) * RECORD]
                if got != want:
                    raise RuntimeError(
                        f"high={high} low={low}: got {got.hex()}, want {want.hex()}")
        if stream.read(1):
            raise RuntimeError("unexpected trailing output")


def run_arm(name, runtime, helper, driver, compiler, out):
    # Manual comparisons use the same runtime and driver; only the extracted
    # helper differs. Unit separators match tests/crypto/tlc.sh's build0 convention.
    # Preserve the production file legacy context in each helper unit.
    # Candidate @total remains explicitly checked inside that context.
    helper_unit = helper + b"\n@legacy;\n"
    program = b"\n\x1c".join((runtime, helper_unit, driver)) + b"\n\x1c"
    unit = out / f"{name}.tl"
    unit.write_bytes(program)
    binary = out / name
    build_err = out / f"{name}.build.err"
    with binary.open("wb") as elf, build_err.open("wb") as err:
        subprocess.run([str(compiler), "build0"], cwd=ROOT, input=program,
                       stdout=elf, stderr=err, check=True, timeout=300)
    if build_err.stat().st_size:
        raise RuntimeError(f"compiler diagnostics: {build_err}")
    with binary.open("rb") as elf:
        if elf.read(4) != b"\x7fELF":
            raise RuntimeError(f"{binary}: not a native ELF")
    binary.chmod(0o700)
    output = out / f"{name}.out"
    run_err = out / f"{name}.run.err"
    with output.open("wb") as stdout, run_err.open("wb") as stderr:
        subprocess.run([str(binary)], cwd=ROOT, stdin=subprocess.DEVNULL,
                       stdout=stdout, stderr=stderr, check=True, timeout=60)
    if run_err.stat().st_size:
        raise RuntimeError(f"native diagnostics: {run_err}")
    oracle(output)
    return {"cases": CASES, "helper_sha256": digest(helper),
            "translation_unit_sha256": digest(program),
            "output_sha256": digest(output.read_bytes())}


def run(args, out):
    runtime = (ROOT / "src-tl/rt.tl").read_bytes()
    driver = (HERE / "driver.tl").read_bytes()
    helpers = {}
    if args.baseline is not None:
        baseline_rt = git_file(args.baseline, "src-tl/rt.tl")
        if runtime != baseline_rt:
            raise RuntimeError("runtime differs from baseline; isolate the helper change")
        helpers["baseline"] = extract(git_file(args.baseline, SOURCE))
    helpers["candidate"] = extract((ROOT / SOURCE).read_bytes())
    compiler = Path(args.compiler).resolve()
    arms = {name: run_arm(name, runtime, helper, driver, compiler, out)
            for name, helper in helpers.items()}
    # Each output is independently checked; manual comparisons also check
    # equality of all native bytes. None means no comparison was requested.
    native_outputs_equal = None
    if args.baseline is not None:
        native_outputs_equal = ((out / "baseline.out").read_bytes() ==
                                (out / "candidate.out").read_bytes())
        if not native_outputs_equal:
            raise RuntimeError("baseline/candidate native outputs differ")
    report = {"baseline": args.baseline, "high_prefixes": PREFIXES,
              "low16_values_per_prefix": 65536, "cases_per_arm": CASES,
              "runtime_sha256": digest(runtime), "driver_sha256": digest(driver),
              "arms": arms, "oracle": "Python format(low16, 'x'); full canary buffer",
              "native_outputs_equal": native_outputs_equal}
    text = json.dumps(report, indent=2) + "\n"
    (out / "result.json").write_text(text)
    print(text, end="")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("compiler", nargs="?", default=os.environ.get("TL0C", ROOT / "seed/tlc"))
    parser.add_argument("--out", type=Path, help="new evidence directory; otherwise temporary")
    parser.add_argument("--baseline", metavar="COMMIT",
                        help="optional full 40-hex commit for manual comparison; requires local Git history")
    args = parser.parse_args()
    if args.baseline is not None and re.fullmatch(r"[0-9a-fA-F]{40}", args.baseline) is None:
        parser.error("--baseline must be a full 40-hex commit")
    if args.out is not None:
        out = args.out.resolve()
        out.mkdir(parents=True, exist_ok=False)
        run(args, out)
    else:
        with tempfile.TemporaryDirectory(prefix="ip-fmt-hex-") as temp:
            run(args, Path(temp))


if __name__ == "__main__":
    main()
