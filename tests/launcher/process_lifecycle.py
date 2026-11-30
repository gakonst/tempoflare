#!/usr/bin/env python3
"""UNEXECUTED production-adapter gates. No mock lp_* implementation.

Requires Linux, an explicitly supplied real compiler and strace, and an
explicit --authorized-run. Never invoke this gate without the heavy token.
Only --syntax-check is light: AST parsing, not a test or proof of TL validity.
"""
from __future__ import annotations

import argparse
import ast
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import signal
import subprocess
import sys
import time

# SYNTHETIC test string; never use actual credentials with this fixture.
SYNTHETIC = b"lp-fixture-ONLY-never-log-74919"
LITERAL = "literal ; $x"
TRACE_CALLS = "kill,wait4,waitid,fork,vfork,clone,setpgid,setsid"
SOURCES = ("src-tl/rt.tl", "src-tl/sys.tl", "src-tl/fetch_live/bytes.tl", "src-tl/launcher/linux.tl")
MAX_LOG = 2 * 1024 * 1024


def check(condition, code):
    # Codes never interpolate arbitrary data, terminal input, or environment.
    if not condition:
        raise RuntimeError(code)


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
    except FileNotFoundError:
        return None
    tail = text[text.rindex(")") + 2:].split()
    return {"pid": pid, "state": tail[0], "ppid": int(tail[1]),
            "pgrp": int(tail[2]), "sid": int(tail[3]), "start": int(tail[19])}


def observe_tree(tracer, witnesses):
    # Read only this fixture subtree, including children adopted by our
    # subreaper. No full-workspace ps/proc scan and no command/environment read.
    todo = [os.getpid()]
    visited = set()
    while todo:
        parent = todo.pop()
        if parent in visited:
            continue
        visited.add(parent)
        try:
            children = Path(f"/proc/{parent}/task/{parent}/children").read_text().split()
        except FileNotFoundError:
            continue
        for raw in children:
            child = proc_identity(int(raw))
            if child is None:
                continue
            # Caller owns a dedicated process tree; the tracer and all its
            # tracees are fixture-owned. No other workloads are created here.
            if tracer is None or child["pid"] != tracer["pid"]:
                previous = witnesses.get(child["pid"])
                check(previous is None or previous["start"] == child["start"],
                      "fixture-pid-reused")
                witnesses[child["pid"]] = previous or child
            todo.append(child["pid"])


def same_process(witness):
    current = proc_identity(witness["pid"])
    return current if current and current["start"] == witness["start"] else None


def env_ok():
    return ("SECRET" not in os.environ and "LP_LIFECYCLE_ABSENT" not in os.environ
            and os.environ.get("LP_LIFECYCLE_EMPTY") == ""
            and os.environ.get("LP_LIFECYCLE_VALUE") == LITERAL)


def emit_event(root, role, **safe):
    # Only literal roles, numeric process identity, times, and booleans here.
    witness = proc_identity(os.getpid())
    check(witness is not None, "helper-no-proc")
    event = dict(witness, role=role, time=time.monotonic(), wall=time.time(), **safe)
    sequence = 0
    while (root / f"event-{os.getpid()}-{sequence}.json").exists():
        sequence += 1
    atomic_json(root / f"event-{os.getpid()}-{sequence}.json", event)
    return event


def acknowledge(root, witness):
    deadline = time.monotonic() + 3
    ack = root / f"ack-{witness['pid']}"
    while not ack.exists():
        check(time.monotonic() < deadline, "helper-ack-deadline")
        time.sleep(0.005)


def await_file(path, seconds=3):
    deadline = time.monotonic() + seconds
    while not path.exists():
        check(time.monotonic() < deadline, "helper-file-deadline")
        time.sleep(0.005)


def descendant(root):
    pid = os.fork()
    if pid == 0:
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        event = emit_event(root, "descendant")
        acknowledge(root, event)
        (root / "descendant-ready").touch(exist_ok=False)
        # Bounded even if production loses the group. Harness still FAILS if
        # this process survives the tested operation and kills it by identity.
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            time.sleep(0.05)
        os._exit(91)
    await_file(root / "descendant-ready")


def helper_main(mode, root):
    check(env_ok(), "helper-env")
    event = emit_event(root, "helper", env_ok=True)
    acknowledge(root, event)
    if mode == "wait-group":
        descendant(root)
    if mode in ("wait-cancel", "wait-timeout"):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        (root / "cancel-ready").touch(exist_ok=False)
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            time.sleep(0.05)
        return 92
    return 37


def age_main(args):
    check(len(args) == 4 and args[0:2] == ["-d", "-o"], "age-argv")
    output = Path(args[2])
    mode = args[3]
    root = output.parent
    check(env_ok(), "age-env")
    ident = proc_identity(os.getpid())
    check(ident["pgrp"] == ident["pid"] == ident["sid"], "age-session")
    tty = os.open("/dev/tty", os.O_RDWR | os.O_CLOEXEC)
    check(os.isatty(tty), "age-no-controlling-tty")
    inherited = signal.pthread_sigmask(signal.SIG_BLOCK, [])
    check(not inherited.intersection({signal.SIGHUP, signal.SIGINT, signal.SIGTERM}),
          "age-blocked-signals")
    event = emit_event(root, "age", env_ok=True, tty_ok=True)
    acknowledge(root, event)
    if mode == "age-cancel":
        # Echo flood must not starve production cancel/wait/deadline checks.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        os.set_blocking(tty, False)
        (root / "cancel-ready").touch(exist_ok=False)
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            try:
                os.write(tty, b"fixture-no-secret-output\n" * 128)
            except BlockingIOError:
                pass
            time.sleep(0.001)
        return 93
    if mode == "age-exit":
        # Nonempty output with terminal nonzero exit before delayed send.
        output.write_bytes(b"x" * 32)
        return 37
    data = bytearray()
    deadline = time.monotonic() + 12
    os.set_blocking(tty, False)
    while not data.endswith(b"\n"):
        check(time.monotonic() < deadline and len(data) <= len(SYNTHETIC),
              "age-input-deadline-or-size")
        try:
            block = os.read(tty, 1)
        except BlockingIOError:
            time.sleep(0.005)
            continue
        check(bool(block), "age-input-eof")
        data.extend(block)
    good = data == SYNTHETIC + b"\n"
    for index in range(len(data)):
        data[index] = 0
    check(good, "age-secret-mismatch")
    emit_event(root, "received", secret_ok=True)
    os.close(tty)
    if mode == "age-group":
        descendant(root)
    size = 0 if mode == "age-empty" else 1 if mode == "age-partial" else 32
    output.write_bytes(b"x" * size)
    return 7 if size != 32 else 0


def explicit_executable(value):
    path = Path(value)
    check(path.is_absolute() and path.is_file() and os.access(path, os.X_OK),
          "absolute-executable-required")
    return path.resolve()


def file_hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def safe_logs(directory):
    for path in directory.rglob("*"):
        if path.is_file() and path.name != "lifecycle-driver":
            check(path.stat().st_size <= MAX_LOG, "artifact-size-cap")
            check(SYNTHETIC not in path.read_bytes(), "synthetic-secret-in-artifact")


def reap_adopted():
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid == 0:
            return


def compile_driver(args, artifact, harness):
    source_root = Path(args.source_root).resolve(strict=True)
    paths = [source_root / name for name in SOURCES] + [harness.with_name("lifecycle_driver.tl")]
    check(all(p.is_file() for p in paths), "production-source-missing")
    records = [{"path": str(p), "sha256": file_hash(p)} for p in paths]
    source = artifact / "assembled.tl"
    with source.open("xb") as stream:
        for path in paths:
            # Exactly the production launcher's build0 source boundary form.
            for line in path.read_bytes().splitlines(keepends=True):
                if re.match(rb"^\s*//", line):
                    stream.write(b"\n")
                else:
                    stream.write(line)
            stream.write(b"\n\x1c")
    binary = artifact / "lifecycle-driver"
    # Never edit/unset SHIPPY_REMOTE or either wrapper. Exact inherited
    # compiler env is retained; test programs receive a separate whitelist.
    with source.open("rb") as inp, binary.open("xb") as out, (artifact / "compiler.stderr").open("xb") as err:
        proc = subprocess.Popen([str(args.compiler), "build0"], stdin=inp,
                                stdout=out, stderr=err, env=os.environ.copy(),
                                start_new_session=True)
        compiler_witness = proc_identity(proc.pid)
        if compiler_witness is not None:
            atomic_json(artifact / "compiler-witness.json", compiler_witness)
        try:
            status = proc.wait(timeout=args.compile_timeout)
        except subprocess.TimeoutExpired:
            raise RuntimeError("compiler-deadline") from None
        finally:
            if proc.poll() is None and compiler_witness and same_process(compiler_witness):
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=3)
    check(status == 0 and binary.stat().st_size > 0, "compiler-failed")
    check(SYNTHETIC not in (artifact / "compiler.stderr").read_bytes(),
          "synthetic-secret-in-compiler-log")
    binary.chmod(0o700)
    atomic_json(artifact / "provenance.json", {
        "source": records, "assembly_sha256": file_hash(source),
        "compiler": str(args.compiler), "compiler_sha256": file_hash(args.compiler),
        "binary_sha256": file_hash(binary), "native_executed": False})
    # Source contains the literal SYNTHETIC by design; not a runtime log.
    source.unlink()
    return binary, records


def traced_echild(case, root, driver):
    lost = int((root / "lost.pid").read_text())
    trace = (root / f"trace.{driver['pid']}").read_text()
    lines = trace.splitlines()
    echild = [i for i, line in enumerate(lines)
              if re.search(r"\bwaitid\(P_PID, " + str(lost) + r",", line)
              and "ECHILD" in line]
    check(len(echild) == 1, "echild-not-observed")
    # No kill syscall at all after ownership loss (stronger than checking
    # return values); syscall-only tracing never captures secret I/O.
    check(not any(re.search(r"\bkill\(", line) for line in lines[echild[0] + 1:]),
          "signal-after-echild")
    check(not any(re.search(r"\bkill\((?:-?" + str(lost) + r"|0|-1),", line)
                  for line in lines), "signal-of-lost-or-global-target")


def case_main(args, binary, harness, artifacts, mode, close_mask=0, cancel_signal=signal.SIGTERM):
    name = mode + (f"-closed-{close_mask}" if close_mask else "")
    if mode in ("wait-cancel", "age-cancel"):
        name += "-" + signal.Signals(cancel_signal).name
    root = artifacts / name
    root.mkdir(mode=0o700)
    fake_age = root / "fixture-age"
    fake_age.write_text("#!/bin/sh\nexec " + shlex.quote(sys.executable) + " "
                        + shlex.quote(str(harness)) + ' --age-helper "$@"\n')
    fake_age.chmod(0o700)
    env = {"PATH": os.defpath, "HOME": str(root), "LC_ALL": "C",
           "LP_LIFECYCLE_EMPTY": "", "LP_LIFECYCLE_VALUE": LITERAL}
    # Preserve the wrapper transport contract, including absent versus empty.
    # Never serialize or print these inherited values in fixture evidence.
    for env_name in ("SHIPPY_REMOTE", "CARGO_BUILD_RUSTC_WRAPPER", "RUSTC_WRAPPER"):
        if env_name in os.environ:
            env[env_name] = os.environ[env_name]
    command = [str(args.strace), "-ff", "-qq", "-e", "trace=" + TRACE_CALLS,
               "-o", str(root / "trace"), sys.executable, str(harness),
               "--exec-driver", str(close_mask), str(binary), mode, str(root),
               sys.executable, str(harness), str(fake_age), str(close_mask), str(int(cancel_signal))]
    witnesses = {}
    seen_events = set()
    events = []
    driver = None
    cancelled_at = None
    deadline = time.monotonic() + (25 if mode == "age-empty" else 10)
    failure = None
    with (root / "stdout").open("xb") as stdout, (root / "stderr").open("xb") as stderr:
        proc = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=stdout,
                                stderr=stderr, env=env, start_new_session=True)
        tracer = proc_identity(proc.pid)
        try:
            while True:
                observe_tree(tracer, witnesses)
                check(time.monotonic() < deadline, "case-deadline")
                if driver is None and (root / "driver.pid").exists():
                    raw = (root / "driver.pid").read_text()
                    if raw:
                        driver = proc_identity(int(raw))
                        check(driver is not None, "driver-exited-before-witness")
                        atomic_json(root / "driver-witness.json", driver)
                        witnesses[driver["pid"]] = driver
                        (root / "start").touch(exist_ok=False)
                for path in sorted(root.glob("event-*.json")):
                    if path in seen_events:
                        continue
                    event = json.loads(path.read_text())
                    seen_events.add(path)
                    retained = witnesses.get(event["pid"])
                    check(same_process(event) is not None or
                          (retained is not None and retained["start"] == event["start"]),
                          "event-without-live-start-witness")
                    witnesses[event["pid"]] = event
                    events.append(event)
                    ack = root / f"ack-{event['pid']}"
                    if not ack.exists():
                        ack.touch(exist_ok=False)
                if (mode in ("wait-cancel", "age-cancel") and driver
                        and (root / "cancel-ready").exists() and cancelled_at is None):
                    check(same_process(driver) is not None, "cancel-driver-identity-lost")
                    cancelled_at = time.monotonic()
                    os.kill(driver["pid"], cancel_signal)
                # No raw stdout/stderr or terminal bytes are ever reported.
                check(sum(p.stat().st_size for p in root.glob("trace.*")) < MAX_LOG,
                      "trace-size-cap")
                status = proc.poll()
                if status is not None:
                    break
                time.sleep(0.005)
            check(status == 0 and driver is not None, "driver-or-tracer-failed")
            if cancelled_at is not None:
                check(time.monotonic() - cancelled_at < 4, "cancellation-not-prompt")
            if mode in ("wait-cancel", "age-cancel"):
                check(cancelled_at is not None, "cancel-not-delivered")
            # Child-tree disappearance, not only driver exit. As a subreaper
            # we can drain orphan zombies ourselves within a bounded interval.
            drain_deadline = time.monotonic() + 2
            while True:
                observe_tree(tracer, witnesses)
                reap_adopted()
                remaining = [w for w in witnesses.values() if same_process(w)]
                if not remaining:
                    break
                check(time.monotonic() < drain_deadline, "retained-process-survived")
                time.sleep(0.01)
            roles = [e["role"] for e in events]
            if mode in ("echild", "age-echild"):
                traced_echild(mode, root, driver)
            if mode == "age-pre-cancel":
                check(not events and not (root / "output").exists(), "pre-cancel-spawned")
            elif mode.startswith("age-") and mode != "age-echild":
                age_events = [e for e in events if e["role"] == "age"]
                received = [e for e in events if e["role"] == "received"]
                count = 4 if mode == "age-empty" else 1
                check(len(age_events) == count, "wrong-attempt-count")
                check(len({e["pid"] for e in age_events}) == count, "retry-reused-pid")
                if mode not in ("age-cancel", "age-exit"):
                    check(len(received) == count, "wrong-delayed-receive-count")
                    for index, event in enumerate(received):
                        # Linux proc start ticks and monotonic share boot
                        # epoch absent suspend. 100ms tolerance is explicit.
                        delay = 2 ** index
                        elapsed = event["time"] - event["start"] / os.sysconf("SC_CLK_TCK")
                        check(delay - 0.1 <= elapsed < delay + 4, "retry-send-timing")
                if mode not in ("age-cancel",):
                    expected_size = 0 if mode == "age-empty" else 1 if mode == "age-partial" else 32
                    check((root / "output").stat().st_size == expected_size, "wrong-output-size")
            else:
                check("helper" in roles or mode == "short-writes", "helper-not-executed")
            if mode in ("wait-group", "age-group"):
                check(roles.count("descendant") == 1, "group-test-vacuous")
                leader = next(e["pid"] for e in events if e["role"] in ("age", "helper"))
                trace = (root / f"trace.{driver['pid']}").read_text()
                lines = trace.splitlines()
                kills = [i for i, line in enumerate(lines)
                         if re.search(r"\bkill\(-" + str(leader) + r", SIGKILL\)", line)]
                reaps = [i for i, line in enumerate(lines)
                         if re.search(r"\bwait4\(" + str(leader) + r",", line)]
                check(kills and reaps and kills[-1] < reaps[-1], "group-kill-not-before-reap")
            safe_logs(root)
        except BaseException as exc:
            failure = type(exc).__name__ + (":" + str(exc) if isinstance(exc, RuntimeError) else "")
        finally:
            # Kill only identities witnessed live, never numeric PID guesses.
            # Any cleanup here is a failed test, not a passing production reap.
            observe_tree(tracer, witnesses)
            survivors = [w for w in witnesses.values() if same_process(w)]
            if survivors and failure is None:
                failure = "harness-cleanup-was-required"
            for witness in survivors:
                if same_process(witness):
                    try:
                        os.kill(witness["pid"], signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            if proc.poll() is None and tracer and same_process(tracer):
                os.kill(proc.pid, signal.SIGKILL)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                failure = "cleanup-tracer-deadline"
            cleanup_deadline = time.monotonic() + 2
            while time.monotonic() < cleanup_deadline:
                reap_adopted()
                if not any(same_process(w) for w in witnesses.values()):
                    break
                time.sleep(0.01)
            if any(same_process(w) for w in witnesses.values()):
                failure = "cleanup-retained-survivor"
    result = {"case": name, "passed": failure is None, "failure": failure,
              "witnesses": list(witnesses.values()), "event_count": len(events),
              "driver_pid": driver["pid"] if driver else None,
              "cleanup_needed": bool(survivors)}
    atomic_json(root / "result.json", result)
    check(failure is None, "case-failed:" + name)
    return result


def external_cancel(_signal, _frame):
    raise RuntimeError("external-cancel")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True, type=explicit_executable)
    parser.add_argument("--strace", required=True, type=explicit_executable)
    parser.add_argument("--source-root", required=True)
    parser.add_argument("--artifacts", required=True)
    parser.add_argument("--compile-timeout", type=int, default=90)
    parser.add_argument("--authorized-run", action="store_true")
    args = parser.parse_args()
    check(args.authorized_run, "heavy-token-authorization-required")
    for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, external_cancel)
    check(sys.platform == "linux" and os.uname().machine == "x86_64", "linux-x86-64-required")
    check(1 <= args.compile_timeout <= 120, "compile-timeout-out-of-range")
    # Reap deliberately orphaned group descendants rather than accepting
    # indefinitely live/zombie processes as successful cleanup.
    libc = ctypes.CDLL(None, use_errno=True)
    check(libc.prctl(36, 1, 0, 0, 0) == 0, "subreaper-required")
    artifact = Path(args.artifacts).resolve()
    artifact.mkdir(mode=0o700, parents=False, exist_ok=False)
    os.umask(0o077)
    harness = Path(__file__).resolve()
    results = []
    try:
        binary, records = compile_driver(args, artifact, harness)
        cases = [(name, 0, signal.SIGTERM) for name in (
            "env", "wait-exit", "wait-timeout", "wait-group", "echild", "age-echild",
            "short-writes", "age-success", "age-exit", "age-partial", "age-group",
            "age-empty", "age-pre-cancel")]
        cases += [(mode, 0, sig) for mode in ("wait-cancel", "age-cancel")
                  for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)]
        cases += [("age-success", mask, signal.SIGTERM) for mask in range(1, 8)]
        suite_deadline = time.monotonic() + 180
        for mode, mask, sig in cases:
            check(time.monotonic() < suite_deadline, "suite-deadline")
            results.append(case_main(args, binary, harness, artifact, mode, mask, sig))
        check(all(file_hash(Path(r["path"])) == r["sha256"] for r in records),
              "source-changed-during-run")
        # Store post-run source/binary binding without a machine-proof claim.
        atomic_json(artifact / "summary.json", {"passed": True, "cases": len(results),
                    "binary_sha256": file_hash(binary), "source": records})
        print(json.dumps({"passed": True, "cases": len(results), "artifacts": str(artifact)}))
        return 0
    except BaseException:
        atomic_json(artifact / "summary.json", {"passed": False, "completed_cases": len(results)})
        # Never print traceback/local variables or caught arbitrary text.
        print(json.dumps({"passed": False, "artifacts": str(artifact)}))
        return 1


if __name__ == "__main__":
    if sys.argv[1:] == ["--syntax-check"]:
        ast.parse(Path(__file__).read_text())
        print("Python AST syntax only: PASS; no native/PTY/compiler workload executed")
    elif len(sys.argv) > 1 and sys.argv[1] == "--helper":
        try:
            raise SystemExit(helper_main(sys.argv[2], Path(sys.argv[3])))
        except RuntimeError:
            raise SystemExit(94) from None
    elif len(sys.argv) > 1 and sys.argv[1] == "--age-helper":
        try:
            raise SystemExit(age_main(sys.argv[2:]))
        except RuntimeError:
            raise SystemExit(95) from None
    elif len(sys.argv) > 1 and sys.argv[1] == "--exec-driver":
        # This trampoline closes descriptors AFTER strace starts, immediately
        # before exec, so strace cannot reuse a supposedly closed 0/1/2.
        mask = int(sys.argv[2])
        for descriptor in range(3):
            if mask & (1 << descriptor):
                os.close(descriptor)
        os.execve(sys.argv[3], sys.argv[3:], os.environ)
    else:
        raise SystemExit(main())
