#!/usr/bin/env python3
"""Static launcher composition controls, NOT a compiler/proof/native test.

This pins the canonical kernel snapshot and actual ordered build inputs.
The kernel is a proof-repair candidate: its actual check0 gate is pending.
An authorized compiler/native gate must validate every @total candidate later.
"""
import ast
import hashlib
from pathlib import Path
import re
import shlex

ROOT = Path(__file__).resolve().parents[2]
KERNEL = "src-tl/fetch_live/bytes.tl"
KERNEL_SHA = "36ed05e072937a8a465a832af83b881d0fee9ebe79f417ebb76a4a02cb3e5202"
INPUTS = (
    "src-tl/rt.tl", "src-tl/sys.tl", KERNEL, "src-tl/exec/span.tl",
    "src-tl/lib/json.tl", "src-tl/launcher/linux.tl",
    "src-tl/launcher/config.tl", "src-tl/drivers/validator_launcher.tl",
)
checks = 0


def check(ok, label):
    global checks
    if not ok:
        raise AssertionError(label)
    checks += 1


def string_tuples(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Tuple) and all(
            isinstance(item, ast.Constant) and isinstance(item.value, str)
            for item in node.elts
        ):
            yield tuple(item.value for item in node.elts)


def main():
    kernel = (ROOT / KERNEL).read_bytes()
    check(hashlib.sha256(kernel).hexdigest() == KERNEL_SHA,
          "canonical-kernel-snapshot-must-be-explicitly-refreshed")
    text = kernel.decode()
    check("@legacy" not in text and "@trusted" not in text,
          "no-new-kernel-legacy-or-trust-exception")
    recipe = (ROOT / "scripts/node-devnet/build-launcher.sh").read_text()
    match = re.search(r"sources\(\) \{\s*printf '%s\\n' (.*?)\n\}", recipe, re.S)
    check(match is not None, "one-explicit-ordered-source-boundary")
    actual = tuple("src-tl/" + p for p in shlex.split(match.group(1)))
    check(actual == INPUTS, "canonical-source-once-after-rt-sys-before-adapter")
    check(recipe.count("$(sources)") == 2,
          "cache-key-and-real-compile-use-same-source-list")
    diff = ast.parse((ROOT / "tests/launcher/differential.py").read_text())
    tuples = [items for items in string_tuples(diff) if KERNEL in items]
    check(len(tuples) == 2, "bootstrap-copy-and-key-mutation-boundaries")
    check(tuples[0] == ("seed/tlc",) + INPUTS and tuples[1] == INPUTS,
          "bootstrap-copies-and-mutates-every-real-input-exactly-once")
    life = ast.parse((ROOT / "tests/launcher/process_lifecycle.py").read_text())
    tuples = [items for items in string_tuples(life) if KERNEL in items]
    check(tuples == [INPUTS[:3] + ("src-tl/launcher/linux.tl",)],
          "lifecycle-compiles-the-real-adapter-and-canonical-kernel")
    linux = (ROOT / "src-tl/launcher/linux.tl").read_text()
    check(not re.search(r"\bfn flb_", linux), "do-not-fork-canonical-kernels")
    for call in ("flb_cat(q, cap, p, n, bufaddr(lp_empty), 0)",
                 "flb_cat(q, cap, a, n, b, m)",
                 "flb_env_match(sp, pn, sn, n)",
                 "flb_fmt(q, 32, v, 10)"):
        check(call in linux, "real-capacity-call: " + call)
    check("flb_num(" not in linux,
          "launcher-full-u64-empty-zero-decimal-is-not-fetch-signed63-hex")
    check("lp_decimal_bytes(s, n, bufaddr(lp_decimal_out))" in linux,
          "full-u64-value-has-separate-status-not-U64_ALL-sentinel")
    # A u64 address variable is never a byte array. Check only declarations
    # in these candidate files; this is not a type checker for the language.
    for path in ("src-tl/launcher/linux.tl", "src-tl/launcher/config.tl",
                 "src-tl/drivers/validator_launcher.tl", "tests/launcher/checked_cases.tl"):
        source = (ROOT / path).read_text()
        scalars = set(re.findall(r"\bvar\s+(\w+)\s*:\s*u64\s*[;=]", source))
        addresses = set(re.findall(r"\bbufaddr\((\w+)\)", source))
        check(not (scalars & addresses), "no-scalar-bufaddr: " + path)
        for name, size, literal in re.findall(
            r'\bvar\s+(\w+)\s*:\s*\[u8;\s*(\d+)\]\s*=\s*("(?:[^"\\]|\\.)*")',
            source,
        ):
            check(len(ast.literal_eval(literal).encode()) <= int(size),
                  "literal-fits-actual-byte-array: " + name)
    runner = (ROOT / "tests/node/launcher/run.sh").read_text()
    check("python3 -B tests/launcher/build_contract_test.py" in runner,
          "composition-controls-wired-before-native-gate")
    flat = runner.replace("\\\n", " ")
    edge = re.search(r'scripts/build0.sh -o "\$OUT/checked-cases"\s+([^\n]+)', flat)
    check(edge is not None, "native-edge-driver-is-wired")
    check(tuple(shlex.split(edge.group(1))) == INPUTS[:-1] + ("tests/launcher/checked_cases.tl",),
          "native-edge-cases-use-production-sources-not-mocks")
    check('timeout -k 5 30 "$OUT/checked-cases"' in runner,
          "native-edge-driver-has-explicit-time-bound")
    check('timeout -k 5 180 python3 -B tests/launcher/differential.py "$OUT/launcher"' in runner,
          "original-offline-differential-gate-is-not-weakened")
    print(f"PASS launcher static composition controls ({checks}; NOT TL proof/native validation)")


if __name__ == "__main__":
    main()
