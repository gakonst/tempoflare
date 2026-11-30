#!/usr/bin/env python3
"""UNEXECUTED differential source. Requires explicitly authorized built TL.
Usage: differential.py /absolute/launcher [--shell-baseline /original.sh]
Optionally --bootstrap /candidate.sh exercises the real sh-to-ELF cache-hit path.
No compiler, network, seed, age, real validator or production write is used.
"""
import argparse
import ctypes
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time

REPO = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("launcher", type=Path)
parser.add_argument("--shell-baseline", type=Path,
                    default=REPO / "tests/launcher/reference.sh")
parser.add_argument("--bootstrap", type=Path,
                    help="also compare through the real sh bootstrap/cache-hit boundary")
parser.add_argument("--ownership-dir", type=Path,
                    default=os.environ.get("LAUNCHER_OWNERSHIP_DIR"),
                    help="fresh persistent per-case ownership receipts; defaults outside fixture tempdirs")
args = parser.parse_args()
OWNERSHIP = args.ownership_dir
if OWNERSHIP is None:
    OWNERSHIP = Path(tempfile.mkdtemp(prefix="launcher-ownership-"))
else:
    OWNERSHIP = OWNERSHIP.resolve()
    OWNERSHIP.mkdir(mode=0o700, parents=False, exist_ok=False)
print("launcher ownership receipts: " + str(OWNERSHIP), file=sys.stderr)
# Same Linux subreaper boundary as the existing lifecycle harness. This test
# process launches one fixture at a time and owns no unrelated child process.
libc = ctypes.CDLL(None, use_errno=True)
old_subreaper = ctypes.c_int()
assert libc.prctl(37, ctypes.byref(old_subreaper), 0, 0, 0) == 0
assert libc.prctl(36, 1, 0, 0, 0) == 0
assert hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal")
OWNERSHIP_FAILURES = []
CHILD_LIST_METHODS = set()
LAUNCHER = str(args.launcher.resolve(strict=True))
BASELINE = args.shell_baseline.resolve(strict=True)
# Never quietly compare native TL with its own bootstrap after activation.
assert b"follow() {" in BASELINE.read_bytes(), "explicit original shell baseline required"
BOOTSTRAP = args.bootstrap.resolve(strict=True) if args.bootstrap else None
FAKE = REPO / "tests/launcher/fake_command.py"
CASES = [
    {"name": "genesis-no-rpc", "env": {"RPC": "-"}},
    {"name": "null", "env": {"RPC": "http://one"}, "responses": {"http://one": "null"}},
    {"name": "highest-first-tie", "env": {"RPC": "http://low,http://best,http://tie"},
     "responses": {"http://low": 2, "http://best": 7, "http://tie": 7}},
    {"name": "cache-last-B", "cache": "B 2 a\nR a\nB 9 b\nR b\n",
     "env": {"RPC": "http://down"}},
    {"name": "cache-last-zero", "cache": "B 9 a\nB 0 b\n", "env": {"RPC": "-"}},
    {"name": "all-prefixes", "env": {"RPC": "-", "DEVP2P": "1", "HTTP": "8545", "RPC_RING": "1000",
     "GOSSIP": "aa,,*,bb,", "DEVP2P_PEERS": "enode://aa@host:1,,enode://bb@host:2",
     "RECW": "0", "SPEC": "2", "BUILD_MS": "300", "BLOCK_MS": "550", "VXLOG": "1",
     "STREAM": "0", "OVERLAP": "1", "BP": "2", "MEMPOOL": "1"}},
    {"name": "empty-defaults", "env": {"RPC": "", "CACHE": "", "MEMPOOL": "", "SECONDS_RUN": "",
     "HTTP": "", "RPC_RING": "", "ON_REMOVED": ""}},
    {"name": "absent-optional-env", "env": {"RPC": "-", "MEMPOOL": "0"}},
    {"name": "preseed-share-status9", "preseed": True, "share": True,
     "env": {"RPC": "-", "MEMPOOL": "2"}, "status": 9},
    {"name": "removed-new-follow", "status": 3, "env": {"RPC": "-"}},
    {"name": "removed-new-exit", "status": 3, "env": {"RPC": "-", "ON_REMOVED": "exit"}},
    {"name": "removed-existing", "removed": True, "env": {"RPC": "http://one,http://two"}},
    {"name": "follow-overrides", "status": 3,
     "env": {"RPC": "-", "TL_FOLLOW_BIN": "${ROOT}/custom follower"}},
    {"name": "helper-error", "helper_failure": True, "env": {"RPC": "-"}},
    {"name": "large-genesis-1450000", "genesis_padding": 1450000,
     "env": {"RPC": "-", "DEVP2P": "1"}},
    {"name": "large-high-finalized-response", "env": {"RPC": "http://low,http://best"},
     "responses": {"http://low": 2, "http://best": 7},
     "response_padding": {"http://best": 1450000}},
    {"name": "exported-empty-assignment-defaults", "env": {"RPC": "", "BIN_DIR": "", "BIN": "",
     "AGE": "", "SECRET": "", "MEMPOOL": ""}},
    {"name": "absent-assignment-defaults", "unset": ["RPC", "BIN_DIR", "BIN", "AGE", "SECRET", "MEMPOOL"]},
    {"name": "exported-mempool-fallback-secret-default", "env": {"RPC": "-", "MEMPOOL": "1", "SECRET": ""}},
    {"name": "exported-secret-nondefault-bool-only", "env": {"RPC": "-", "SECRET": "synthetic-fixture-only"}},
]


def normalize(value, root):
    if isinstance(value, str):
        return value.replace(str(root), "${ROOT}")
    if isinstance(value, list):
        return [normalize(x, root) for x in value]
    if isinstance(value, dict):
        return {k: normalize(v, root) for k, v in value.items()}
    return value



# Identity/stat traversal and atomic receipts are the existing lifecycle
# helpers, scoped to this exclusive fixture subtree. Never read argv/env or
# terminal bytes. pidfd signaling follows the existing OwnedTree pattern.
def atomic_json(path, data):
    part = path.with_name(path.name + ".part")
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as stream:
        json.dump(data, stream, sort_keys=True)
        stream.write("\n")
    os.rename(part, path)


def proc_identity(pid):
    try:
        text = Path(f"/proc/{pid}/stat").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return None
    tail = text[text.rindex(")") + 2:].split()
    return {"pid": pid, "state": tail[0], "ppid": int(tail[1]),
            "pgrp": int(tail[2]), "sid": int(tail[3]), "start": int(tail[19])}


def same_process(witness):
    current = proc_identity(witness["pid"])
    return current if current and current["start"] == witness["start"] else None


def child_ids(parent):
    # Pin the parent identity across enumeration: ENOENT can mean exit/reuse,
    # but a live parent's children interface may also be absent on this host.
    if isinstance(parent, int):
        pid = parent
        parent = proc_identity(pid)
        if parent is None:
            if pid == os.getpid():
                raise RuntimeError("fixture-observer-identity-unavailable")
            return []
    elif same_process(parent) is None:
        return []
    pid = parent["pid"]
    try:
        children = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
        CHILD_LIST_METHODS.add("task-children")
    except (FileNotFoundError, ProcessLookupError):
        if same_process(parent) is None:
            return []
        # Some procfs implementations omit task/children even for self. Scan
        # stat only (never argv/env), and retain children only of this same
        # witnessed parent. Permission/parse failures remain fatal, not empty.
        CHILD_LIST_METHODS.add("stat-ppid")
        children = [entry.name for entry in Path("/proc").iterdir()
                    if entry.name.isdecimal()]
    result = []
    for raw in children:
        child = proc_identity(int(raw))
        if child is not None and child["ppid"] == pid:
            result.append(raw)
    if same_process(parent) is None:
        # Exiting descendants are found again via adoption by our subreaper.
        return []
    return result


def observe_tree(witnesses, transitions):
    observer = proc_identity(os.getpid())
    if observer is None:
        raise RuntimeError("fixture-observer-identity-unavailable")
    todo = [observer]
    visited = set()
    while todo:
        parent = todo.pop()
        key = (parent["pid"], parent["start"])
        if key in visited:
            continue
        visited.add(key)
        for raw in child_ids(parent):
            child = proc_identity(int(raw))
            if (child is None or child["ppid"] != parent["pid"]
                    or same_process(parent) is None):
                continue
            previous = witnesses.get(child["pid"])
            if previous is not None and previous["start"] != child["start"]:
                raise RuntimeError("fixture-pid-reused")
            if previous is None:
                witnesses[child["pid"]] = child
            try:
                exe = Path(os.readlink(f"/proc/{child['pid']}/exe")).name
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                exe = None
            # Do not attribute an executable read across PID exit/reuse.
            if same_process(child) is None:
                exe = None
            sample = dict(child, exe=exe)
            prior = next((row for row in reversed(transitions) if row["pid"] == child["pid"]), None)
            if prior is None or any(prior.get(k) != v for k, v in sample.items()):
                if len(transitions) >= 8192:
                    raise RuntimeError("ownership-observation-cap")
                transitions.append(dict(sample, monotonic=time.monotonic()))
            todo.append(child)


def reap_adopted(proc, witnesses):
    # Popen alone reaps its direct child, so its exit status cannot be lost.
    proc.poll()
    for witness in witnesses.values():
        current = same_process(witness)
        if current and current["pid"] != proc.pid and current["ppid"] == os.getpid() and current["state"] == "Z":
            try:
                os.waitpid(current["pid"], os.WNOHANG)
            except ChildProcessError:
                pass


def signal_owned(witness, sig, signals):
    current = same_process(witness)
    if current is None or current["state"] == "Z":
        return
    try:
        fd = os.pidfd_open(witness["pid"])
    except ProcessLookupError:
        return
    try:
        if same_process(witness) is not None:
            signal.pidfd_send_signal(fd, sig)
            signals.append({"pid": witness["pid"], "start": witness["start"], "signal": int(sig)})
    except ProcessLookupError:
        pass
    finally:
        os.close(fd)


def run_owned(command, env, case, kind):
    if child_ids(os.getpid()):
        raise RuntimeError("fixture-preexisting-child")
    record = {"case": case["name"], "kind": kind, "state": "STARTING", "signals": [],
              "identities": [], "transitions": [], "survivors_before_cleanup": [],
              "remaining": [], "failure": None, "failures": [], "returncode": None,
              "baseline_cleanup_expected": False,
              "observer": proc_identity(os.getpid()), "child_list_methods": []}
    path = OWNERSHIP / (case["name"] + "." + kind + ".json")
    atomic_json(path, record)
    witnesses = {}
    proc = None
    last_save = 0

    def fail(reason):
        # Cleanup may add evidence, but can never erase the original failure.
        if reason not in record["failures"]:
            record["failures"].append(reason)
        if record["failure"] is None:
            record["failure"] = reason

    def observe():
        nonlocal last_save
        observe_tree(witnesses, record["transitions"])
        record["identities"] = list(witnesses.values())
        record["child_list_methods"] = sorted(CHILD_LIST_METHODS)
        if time.monotonic() - last_save >= 0.1:
            atomic_json(path, record)
            last_save = time.monotonic()

    def owned_remaining():
        # Keep current parent/session/state, not only the first-seen witness.
        remaining = []
        for witness in witnesses.values():
            current = same_process(witness)
            if current is not None:
                remaining.append(current)
        return remaining

    try:
        proc = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, start_new_session=True)
        record["state"] = "RUNNING"
        direct = proc_identity(proc.pid)
        if direct is None:
            raise RuntimeError("fixture-direct-identity-unavailable")
        witnesses[proc.pid] = direct
        record["direct"] = direct
        deadline = time.monotonic() + 15
        while proc.poll() is None:
            observe()
            if time.monotonic() >= deadline:
                raise RuntimeError("fixture-deadline")
            time.sleep(0.005)
        record["returncode"] = proc.returncode
        record["state"] = "POST_EXIT_REAP"
        deadline = time.monotonic() + 2
        while True:
            observe()
            reap_adopted(proc, witnesses)
            remaining = owned_remaining()
            if (not remaining and not child_ids(os.getpid())) or time.monotonic() >= deadline:
                break
            time.sleep(0.005)
        record["survivors_before_cleanup"] = remaining
        if remaining and kind != "shell":
            fail("native-owned-descendant-survived")
        record["baseline_cleanup_expected"] = bool(remaining and kind == "shell")
    except BaseException as exc:
        fail(str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__)
    finally:
        # Even a failing native case is cleaned by exact witnessed pidfd, but
        # retains its failure. No numeric kill/killpg or unowned target exists.
        try:
            if proc is not None:
                deadline = time.monotonic() + 3
                sent = set()
                while True:
                    try:
                        observe()
                    except Exception as exc:
                        fail("cleanup-observation:" + type(exc).__name__ + ":" + str(exc))
                    reap_adopted(proc, witnesses)
                    remaining = owned_remaining()
                    root_children = child_ids(os.getpid())
                    if not remaining and not root_children:
                        break
                    # Catch a late adoption too: native cleanup is a failure,
                    # never silently excused because the first scan was empty.
                    if remaining:
                        if kind != "shell":
                            fail("native-owned-descendant-survived")
                        else:
                            record["baseline_cleanup_expected"] = True
                        seen = {(w["pid"], w["start"]) for w in record["survivors_before_cleanup"]}
                        record["survivors_before_cleanup"].extend(
                            w for w in remaining if (w["pid"], w["start"]) not in seen)
                    now = time.monotonic()
                    sig = signal.SIGTERM if now < deadline - 2 else signal.SIGKILL
                    for witness in remaining:
                        key = (witness["pid"], witness["start"], int(sig))
                        if key not in sent:
                            signal_owned(witness, sig, record["signals"])
                            sent.add(key)
                    if now >= deadline:
                        fail("fixture-cleanup-deadline")
                        break
                    time.sleep(0.005)
                proc.poll()
                if record["returncode"] is None:
                    record["returncode"] = proc.returncode
        except BaseException as exc:
            fail("cleanup:" + type(exc).__name__ + ":" + str(exc))
        finally:
            # Retain a receipt even when observation or cleanup itself fails.
            record["identities"] = list(witnesses.values())
            record["remaining"] = owned_remaining()
            record["child_list_methods"] = sorted(CHILD_LIST_METHODS)
            record["unreaped_root_children"] = [int(pid) for pid in child_ids(os.getpid())]
            if record["remaining"] or record["unreaped_root_children"]:
                fail("fixture-retained-child")
            record["state"] = "FAIL" if record["failure"] else "COMPLETE"
            atomic_json(path, record)
    if record["failure"]:
        OWNERSHIP_FAILURES.append({"case": case["name"], "kind": kind,
                                   "ownership_failures": record["failures"]})
    if record["remaining"] or record["unreaped_root_children"]:
        raise RuntimeError("fixture-cleanup-incomplete; receipt=" + str(path))
    return record["returncode"]


def run(case, kind):
    with tempfile.TemporaryDirectory(prefix="launcher fixture ; ") as directory:
        root = Path(directory)
        helpers = root / "scripts/node-devnet"
        helpers.mkdir(parents=True)
        original = helpers / "tl-validator-full.sh"
        shutil.copyfile(BOOTSTRAP if kind == "bootstrap" else BASELINE, original)
        if kind == "bootstrap":
            # Preserve root discovery, including a symlinked entrypoint with spaces.
            # Populate an actual content-keyed cache; no compiler can run here.
            build_script = REPO / "scripts/node-devnet/build-launcher.sh"
            shutil.copyfile(build_script, helpers / build_script.name)
            for rel in ("seed/tlc", "src-tl/rt.tl", "src-tl/sys.tl", "src-tl/fetch_live/bytes.tl", "src-tl/exec/span.tl",
                        "src-tl/lib/json.tl", "src-tl/launcher/linux.tl",
                        "src-tl/launcher/config.tl", "src-tl/drivers/validator_launcher.tl"):
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(REPO / rel, target)
            # seed/tlc intentionally remains nonexecutable: a cache miss fails closed.
            def content_key():
                key = subprocess.check_output(["/bin/sh", str(helpers / build_script.name), "--key"],
                                              env={"PATH": os.defpath, **{k: os.environ[k] for k in (
                                                  "SHIPPY_REMOTE", "SHIPPY_REMOTE_BUILD",
                                                  "CARGO_BUILD_RUSTC_WRAPPER", "RUSTC_WRAPPER")
                                                  if k in os.environ}}, text=True).strip()
                assert len(key) == 64 and all(c in "0123456789abcdef" for c in key)
                return key
            key = content_key()
            if case["name"] == "genesis-no-rpc":
                # All source/compiler/recipe edits, not only git HEAD, invalidate cache.
                inputs = [root / "seed/tlc", helpers / build_script.name]
                inputs += [root / rel for rel in (
                    "src-tl/rt.tl", "src-tl/sys.tl", "src-tl/fetch_live/bytes.tl", "src-tl/exec/span.tl", "src-tl/lib/json.tl",
                    "src-tl/launcher/linux.tl", "src-tl/launcher/config.tl",
                    "src-tl/drivers/validator_launcher.tl")]
                for source in inputs:
                    before = source.read_bytes()
                    source.write_bytes(before + b"\n# key-invalidation-control\n"
                                       if source.name == build_script.name else before + b"\n")
                    assert content_key() != key, "cache key ignored input edit"
                    source.write_bytes(before)
                    assert content_key() == key, "cache key did not restore"
            cache = root / "launcher cache"
            cache.mkdir()
            native = cache / ("validator-launcher-" + key)
            shutil.copyfile(LAUNCHER, native)
            native.chmod(0o700)
            entry = root / "symlinked entry ; literal.sh"
            entry.symlink_to(original)
        commands = root / "commands"
        commands.mkdir()
        stub = commands / "fake"
        shutil.copyfile(FAKE, stub)
        stub.chmod(0o700)
        for name in ("git", "nice", "curl", "sh", "validator"):
            (commands / name).symlink_to(stub)
        # Empty/absent BIN and BIN_DIR must use computed defaults without
        # accidentally invoking a real compiler/build. Pre-place both forms.
        for bindir in (root / "bin", root / "mixnet/net/bin"):
            bindir.mkdir(parents=True, exist_ok=True)
            (bindir / "sx_validator_full-fixture").symlink_to(stub)
        slot = root / "slot ; literal:12300"
        slot.mkdir()
        (slot / "signing.key").write_text("0x" + "a" * 64 + "\n")
        if case.get("share"):
            (slot / "signing.share").write_text("fixture-share")
        genesis = root / "genesis ; literal.json"
        genesis.write_text(json.dumps({"timestamp": "0x10", "config": {"firstBlock": 0, "secondTime": 20,
                           "ignored": 30, "laterBlock": 9}, "padding": "p" * case.get("genesis_padding", 0)},
                          separators=(",", ":")))
        journal = root / "journal literal"
        if case.get("removed"):
            Path(str(journal) + ".removed").touch()
        if "cache" in case:
            Path(str(journal) + ".input").write_text(case["cache"])
        # Explicit whitelist, never inherit real member credentials/SECRET.
        env = {"PATH": str(commands) + os.pathsep + os.defpath,
               "HOME": str(root), "BIN": str(commands / "validator"),
               "BIN_DIR": str(root / "bin"), "RPC_WAIT": "0", "REFRESH": "30",
               "TL_LAUNCHER_ROOT": str(root), "TL_PAR": "7", "EXPORTED_EMPTY": "",
               "EXPORTED_SENTINEL": "a ; $literal ' with spaces", "FIXTURE_ROOT": str(root),
               "FIXTURE_CASE": json.dumps(case)}
        # Keep build-wrapper entries exactly inherited; never record them.
        for key in ("SHIPPY_REMOTE", "SHIPPY_REMOTE_BUILD", "CARGO_BUILD_RUSTC_WRAPPER", "RUSTC_WRAPPER"):
            if key in os.environ:
                env[key] = os.environ[key]
        for key, value in case.get("env", {}).items():
            env[key] = value.replace("${ROOT}", str(root))
        for key in case.get("unset", []):
            env.pop(key, None)
        if case.get("preseed"):
            pre = root / "pre ; literal"
            pre.write_text("tx fixture\n")
            env["MEMPOOL_PRE"] = str(pre)
        if kind == "bootstrap":
            env["TL_LAUNCHER_CACHE"] = str(cache)
            env["TL_LAUNCHER_ROOT"] = "/must-not-use-stale-exported-root"
            command = ["/bin/sh", str(entry)]
        else:
            command = ["/bin/sh", str(original)] if kind == "shell" else [LAUNCHER]
        status = run_owned(command + [str(slot), str(genesis), str(journal)], env, case, kind)
        events_path = root / "events"
        events = [json.loads(line) for line in events_path.read_text().splitlines()] if events_path.exists() else []
        # Background start order is not guaranteed even in original. Compare
        # lifecycle separately; preserve exact foreground event order/argv/env.
        background = [e for e in events if e["kind"].startswith("feed-")]
        foreground = [e for e in events if not e["kind"].startswith("feed-")]
        for event in foreground:
            # Not vacuous: fake event includes independently computed secret
            # presence/default-equivalence booleans, without secret bytes.
            assert "SECRET" not in event["env"]
            assert event["secret"]["present"] == ("SECRET" in env)
            expected_default = "SECRET" in env and env["SECRET"] in ("", "tempo-localnet-signing-key-secret")
            assert event["secret"]["default_equal"] == expected_default
        removed = Path(str(journal) + ".removed").exists()
        return normalize({"status": status, "events": foreground, "removed": removed,
                          "feed_events": sorted(background, key=lambda e: e["kind"])}, root)


failures = []
for case in CASES:
    shell = run(case, "shell")
    tl = run(case, "tl")
    if shell != tl:
        failures.append({"case": case["name"], "shell": shell, "tl": tl})
    if BOOTSTRAP:
        bootstrap = run(case, "bootstrap")
        if shell != bootstrap:
            failures.append({"case": case["name"], "shell": shell, "bootstrap": bootstrap})
failures.extend(OWNERSHIP_FAILURES)
assert not child_ids(os.getpid()), "fixture suite retained a child"
assert libc.prctl(36, old_subreaper.value, 0, 0, 0) == 0
print(json.dumps({"cases": len(CASES), "failures": failures}, indent=2))
raise SystemExit(bool(failures))
