#!/usr/bin/env python3
"""Structured fake commands for differential.py; authored, NOT RUN.
Never record the validator key, SECRET, or the unrestricted environment.
"""
import json
import os
from pathlib import Path
import signal
import sys
import time

ROOT = Path(os.environ["FIXTURE_ROOT"])
CASE = json.loads(os.environ["FIXTURE_CASE"])
NAME = Path(sys.argv[0]).name
ARGS = sys.argv[1:]
ENV_KEYS = ("RPC", "BIN", "BIN_DIR", "AGE", "MEMPOOL", "CACHE", "SNAP",
            "TL_FOLLOW_BIN", "TL_PAR", "EXPORTED_EMPTY", "EXPORTED_SENTINEL")


def event(kind, args, **extra):
    safe = {k: os.environ[k] for k in ENV_KEYS if k in os.environ}
    # Deliberately record only these two booleans, NEVER SECRET's value.
    secret = {"present": "SECRET" in os.environ,
              "default_equal": os.environ.get("SECRET") == "tempo-localnet-signing-key-secret"}
    record = {"kind": kind, "argv": args, "env": safe, "secret": secret, **extra}
    # One append write, no stdout logs. Test data has no real secrets.
    data = json.dumps(record, sort_keys=True).encode() + b"\n"
    fd = os.open(ROOT / "events", os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


if NAME == "git":
    print("fixture")
elif NAME == "nice":
    # Preserve nice selection in trace; never include downstream SK args.
    event("nice", ARGS[:2])
    os.execvp(ARGS[2], ARGS[2:])
elif NAME == "curl":
    event("curl", ARGS)
    endpoint = ARGS[-1]
    result = CASE.get("responses", {}).get(endpoint, "fail")
    if result == "fail":
        raise SystemExit(22)
    if result == "null":
        print('{"jsonrpc":"2.0","id":1,"result":null}')
    elif result == "malformed":
        print('{"result":')
    else:
        padding = CASE.get("response_padding", {}).get(endpoint, 0)
        print(json.dumps({"result": {"number": hex(result), "padding": "p" * padding}}, separators=(",", ":")))
elif NAME == "sh":
    helper = Path(ARGS[0]).name
    args = ARGS[1:]
    if helper == "val-input.sh":
        event("input", args)
        if CASE.get("helper_failure"):
            raise SystemExit(9)
        text = "C fixture\nE fixture\n" if args[1] == "-" else "C fixture\nB 7 hash\nR fixture\n"
        cache = os.environ.get("CACHE")
        if cache:
            Path(cache).write_text(text)
        print(text, end="")
    elif helper == "mempool-feed.sh":
        event("feed-start", args)
        def stop(sig, frame):
            event("feed-stop", [])
            raise SystemExit(0)
        signal.signal(signal.SIGTERM, stop)
        while True:
            time.sleep(0.025)
    elif helper == "tl-follow.sh":
        event("follow", args)
        raise SystemExit(CASE.get("follow_status", 0))
    else:
        # Never silently call a real build/compiler/helper.
        raise SystemExit(126)
elif NAME in ("validator", "sx_validator_full-fixture"):
    assert len(ARGS[1]) == 64  # Never log this argument, even fake key bytes.
    safe_args = list(ARGS)
    safe_args[1] = "<redacted>"
    event("validator", safe_args, node=sys.stdin.read())
    time.sleep(0.2)  # Give background feed its start/termination opportunity.
    raise SystemExit(CASE.get("status", 0))
else:
    raise SystemExit(126)
