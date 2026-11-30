#!/usr/bin/env python3
"""Prepare UNREFERENCED native inputs; not part of run.sh's *.txt glob.

Not executed during static preparation. When authorized, run with one NEW
output path outside the source tree. This writes inputs only, never .ref.
Reference status/gas/logs/storage MUST come from the real tl-evm-ref.
The fixed CALL gas budgets are unclassified probes, NOT proven boundaries.
Full 524288-element ABI coverage is NOT represented by these transactions:
constructing its buffer exceeds Tempo's 30000000 transaction gas cap.
That needs a separate native real-decoder/ABI driver, not a raised tx cap.
"""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[4]
SELECTOR = "a783dc99"
REGISTRY = "403c000000000000000000000000000000000000"
PATHUSD = "20c0000000000000000000000000000000000000"
A = "20c0000000000000000000000000000000000051"
B = "20c0000000000000000000000000000000000052"
UNDEPLOYED = "20c0000000000000000000000000000000000053"
BAD_PREFIX = "20c0000000000000000000010000000000000054"
PROXY = "0000000000000000000000000000000000001000"
# Existing registry.ref, T9 three entries: mapping(pathUSD, registry slot 4).
PATH_BINDING = "17648b3b61f8fe900798e74fbbdda887d48f20fccb35b92b34fb383dbf6f4457"
CAPTURE = "6000553d6001553d600060003e3d60002060025560005160035500"
BASE_LABEL = "case T9 403 migrateTransferPolicyIds three entries"


def word(value):
    return f"{value:064x}"


def abi(addresses):
    return SELECTOR + word(32) + word(len(addresses)) + "".join(word(int(a, 16)) for a in addresses)


def push(value):
    size = max(1, (value.bit_length() + 7) // 8)
    return f"{95 + size:02x}{value:0{2 * size}x}"


def proxy(static=False, gas=None):
    args = "60006000366000" + ("" if static else "6000")
    return "366000600037" + args + "73" + REGISTRY + ("5a" if gas is None else push(gas)) + ("fa" if static else "f1") + CAPTURE


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: prepare_tip403_migration.py NEW-OUTSIDE-TREE.txt")
    output = Path(sys.argv[1]).expanduser().resolve()
    if output == ROOT or ROOT in output.parents:
        raise SystemExit("write pending inputs outside source tree; do not activate without .ref")
    source = (ROOT / "tests/node/pcvec/registry.txt").read_text()
    matches = ["case " + part for part in source.split("case ")[1:] if ("case " + part).splitlines()[0] == BASE_LABEL]
    if len(matches) != 1:
        raise SystemExit("existing three-entry base missing or ambiguous")
    base = matches[0].splitlines()
    cases = []

    def emit(fork, title, data, code=None, slots=()):
        lines = []
        for line in base:
            if line.startswith("case "):
                line = f"case {fork} 403 pending migrateTransferPolicyIds {title}"
            elif line.startswith("fork "):
                line = "fork " + fork
            elif line.startswith("acct 0x" + PROXY + " "):
                line = f"acct 0x{PROXY} 0x1 0x0 0x{code or proxy()}"
            elif line.startswith("tx data "):
                line = "tx data 0x" + data
            if line.startswith("env coinbase "):
                lines += [f"acct 0x{address} 0x1 0x0 0xef" for address in (A, B, BAD_PREFIX)]
                # Arbitrary neighbors, not clean-storage assumptions. The
                # legacy policy field is BE bytes 4..11; all else survives.
                for address, policy in ((A, 42), (B, 99)):
                    packed = bytearray(range(128, 160))
                    packed[4:12] = policy.to_bytes(8, "big")
                    lines.append(f"slot 0x{address} 0x7 0x{packed.hex()}")
                lines += list(slots)
            lines.append(line)
        cases.append("\n".join(lines) + "\n")

    for fork in ("T9", "T11", "T12"):
        emit(fork, "empty", abi([]))
        emit(fork, "arbitrary legacy neighbors", abi([A]))
        emit(fork, "eligible duplicates", abi([A, A, B, A]))
        bound = "41" * 23 + "ff" + "0000000000000001"
        emit(fork, "already bound noncanonical bool and reserved", abi([PATHUSD, PATHUSD]),
             slots=[f"slot 0x{REGISTRY} 0x{PATH_BINDING} 0x{bound}"])
        emit(fork, "mixed prefix undeployed bound and duplicates", abi([BAD_PREFIX, UNDEPLOYED, PATHUSD, A, A, B]),
             slots=[f"slot 0x{REGISTRY} 0x{PATH_BINDING} 0x{bound}"])
        dirty = "41" * 23 + "00" + "0000000000000007"
        emit(fork, "dirty unbound reserved must zero whole binding", abi([PATHUSD, A]),
             slots=[f"slot 0x{REGISTRY} 0x{PATH_BINDING} 0x{dirty}"])
        emit(fork, "dirty address high bytes", SELECTOR + word(32) + word(1) + word((1 << 248) | int(A, 16)))
        for name, data in (
            ("missing head", SELECTOR),
            ("offset high word", SELECTOR + word(1 << 255)),
            ("offset zero", SELECTOR + word(0)),
            ("unaligned offset", SELECTOR + word(33) + word(0) + "00"),
            ("missing length", SELECTOR + word(32)),
            ("length high word", SELECTOR + word(32) + word(1 << 255)),
            ("truncated element", SELECTOR + word(32) + word(1) + "00" * 31),
        ):
            emit(fork, name, data)
        emit(fork, "STATICCALL empty", abi([]), code=proxy(static=True))
        emit(fork, "STATICCALL eligible", abi([A]), code=proxy(static=True))
        for budget in (1, 2500, 6000, 20000, 45000):
            emit(fork, f"CALL gas budget {budget} unclassified rollback probe", abi([A, B]), code=proxy(gas=budget))
    emit("T8", "before selector fork", abi([]))
    with output.open("x") as stream:
        stream.write("".join(cases))
    print(f"Prepared {len(cases)} UNREFERENCED cases at {output}; native/reference NOT RUN")


if __name__ == "__main__":
    main()
