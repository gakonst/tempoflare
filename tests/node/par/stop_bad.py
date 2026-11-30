#!/usr/bin/env python3
"""Q stop-at-first-bad must reap Y workers before exit 7 (Linux).

Run from the repository root with an already-built STATE_FILES=full follower:
  python3 -I -B tests/node/par/stop_bad.py /path/to/nf /outside/tree/new-output
This does not build. Reuses the existing native gate's owned-process cleanup;
any required cleanup after a natural follower exit makes the regression fail.
"""
import argparse
import gzip
import importlib.util
import json
import os
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]


def load_gate():
    spec = importlib.util.spec_from_file_location(
        "native_gate", ROOT / "tests/node/pcvec/native_gate.py")
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    return gate


def need(condition, message):
    if not condition:
        raise ValueError(message)


def blocks(text):
    return [line.split(" us=", 1)[0] for line in text.splitlines()
            if line.startswith("blk ")]


def counters(text):
    return {key: int(value) for key, value in
            re.findall(r"\b([a-z][a-z0-9_]*)=([0-9]+)\b", text)}


def fixture(out):
    # Same genesis/Y extraction as tests/node/par/run.sh, not a synthetic chain.
    raw = gzip.decompress((ROOT / "tests/node/val_full/mix.txt.gz").read_bytes())
    (out / "mix.txt").write_bytes(raw)
    genesis, encoded = [], []
    after_genesis = False
    for line in raw.splitlines(keepends=True):
        if re.match(rb"^B [1-9]", line):
            after_genesis = True
        if not after_genesis:
            genesis.append(line)
        elif line.startswith(b"R "):
            encoded.append(bytes.fromhex(line.split()[1].decode().removeprefix("0x")))
    need(len(encoded) == 1200, "mixed fixture no longer contains 1200 Y blocks")
    rlp = out / "mix.rlp"
    rlp.write_bytes(b"".join(encoded))
    stream = out / "y.txt"
    stream.write_bytes(b"".join(genesis) + b"Q 1000000000 1 1\nL\nY "
                       + os.fsencode(rlp) + b"\n")
    return out / "mix.txt", stream


def check_cleanup(result, name):
    cleanup = result["cleanup"]
    need(cleanup["confirmed"] and not cleanup.get("unexpected_survivors")
         and cleanup.get("term", 0) == 0 and cleanup.get("kill", 0) == 0,
         name + ": workers outlived the follower or cleanup was unconfirmed")


def run_case(gate, out, binary, name, stream, switches):
    env = gate.gate_environment()
    env.update(switches)
    log = out / (name + ".log")
    with log.open("wb") as sink:
        result = gate.run_owned(
            ["sh", "-c", 'exec "$1" < "$2"', "stop_bad", str(binary), str(stream)],
            sink, 30, env)
    text = log.read_text(errors="replace")
    result["counters"] = counters(text)
    result["tl_environment"] = {key: value for key, value in env.items() if key.startswith("TL")}
    (out / (name + ".json")).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    check_cleanup(result, name)
    need(not result.get("error") and not result.get("timed_out")
         and not result.get("interrupted"), name + ": interrupted/failed invocation")
    return result, text


def active(result):
    c = result["counters"]
    # WAIT1 need not block when a worker's record is already ready.
    # Require its actual child environment, not scheduler-dependent waits.
    need(result["tl_environment"] == {
        "TL_PAR": "0", "TL_VPX": "0", "TL_PARX": "2", "TL_PARX_WIN": "32768",
        "TL_PARX_WAIT": "1", "TL_PARX_PIN": "0", "TL_PX_PERSIST": "0",
        **({"TL_PAR_CANARY": "1"} if "TL_PAR_CANARY" in result["tl_environment"] else {})},
         "WAIT1 child environment changed")
    need(c.get("parx_workers") == 2 and c.get("parx_forks") == 1
         and c.get("parx_rep", 0) > 0 and c.get("parx_late") == 0,
         "WAIT1 two-worker path did not activate")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    binary, out = args.binary.resolve(strict=True), args.out.resolve()
    need(ROOT not in out.parents and out != ROOT, "output must be outside source tree")
    need(not any(char.isspace() for char in str(out)), "Y path cannot contain whitespace")
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "coverage": "Q state_root exit 7, PARX2 WAIT1 default fork path"}
    try:
        gate = load_gate()
        mix, stream = fixture(out)
        seq, seq_text = run_case(gate, out, binary, "sequential", mix, {"TL_PAR": "0"})
        need(seq["returncode"] == 0 and seq["counters"].get("all_ok") == 1201,
             "external-hash sequential fixture failed")
        switches = {"TL_PAR": "0", "TL_VPX": "0", "TL_PARX": "2",
                    "TL_PARX_WIN": "32768", "TL_PARX_WAIT": "1", "TL_PARX_PIN": "0",
                    "TL_PX_PERSIST": "0"}
        good, good_text = run_case(gate, out, binary, "wait1", stream, switches)
        active(good)
        need(good["returncode"] == 0 and good["counters"].get("all_ok") == 1201
             and len(blocks(good_text)) == 1201 and blocks(good_text) == blocks(seq_text),
             "WAIT1 positive fixture differs from the external-hash reference")
        bad, bad_text = run_case(gate, out, binary, "read-canary", stream,
                                 dict(switches, TL_PAR_CANARY="1"))
        active(bad)
        verdicts = blocks(bad_text)
        # The existing read canary corrupts state at block 81. Do not accept
        # an arbitrary nonzero exit, timeout or a mere summary count drop.
        need(bad["returncode"] == 7 and len(verdicts) == 82,
             "read canary did not stop at the known first failing block")
        last = verdicts[-1].split()
        need(last[:2] == ["blk", "81"] and last[2] == blocks(seq_text)[81].split()[2]
             and all(field in last for field in (
            "link=ok", "hdr=ok", "body=ok", "txroot=ok", "senders=ok", "exec=ok",
            "gas=ok", "rcpt=ok", "bloom=ok", "state=bad", "code=state_root")),
             "read canary did not produce the intended semantic state_root mismatch")
        need(verdicts[:-1] == blocks(seq_text)[:81], "canary changed an earlier verdict")
        # all_ok currently increments before first receives the state error;
        # require the actual verdict and state counters, not that known gap.
        need(bad["counters"].get("executed") == 81
             and bad["counters"].get("state_ok") == 80,
             "state-root mismatch counters do not match block 81")
        report["passed"] = True
    except Exception as error:
        report["error"] = f"{type(error).__name__}: {error}"
    (out / "result.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
