"""Opt-in diagnostic; not CI, a native-bug assertion, or benchmark-cause proof.

Use an ELF compiled with src-tl/drivers/rpc_front_check.tl over the validator
source composition in scripts/node-witness/build-valrpc.sh. For the current
stdin-only self-hosted compiler, assemble that source list with scripts/build0.sh;
the older build-valrpc.sh file-argv invocation cannot call it directly.
From the repository root, reuse that two-worker-capable test ELF:
  python3 tests/node/rpc_front/accept_diagnostic.py "$OUT/front" "$OUT/accept-evidence"
The evidence directory must not already exist. This script never builds.

Three fresh processes: normal, two silent clients + a third normal query,
then two partial-header clients + a third normal query. No transactions.
Each query gets ONE absolute 0.3s connect/send/read budget; no retries.
A 30s shard alarm includes cleanup; new work stops at 24s. Invalid normal
controls, setup or cleanup make the outcome INCONCLUSIVE (exit 2).
Raw procfs evidence identifies advertised PIDs and shared FD-table holders,
NOT which actor accepted/read a socket. A fixed settle is not accept proof.
"""
import gzip
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time


elf, out = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
repo = Path(__file__).resolve().parents[3]
out.mkdir()  # Fresh evidence only: never overwrite another run.
started = time.monotonic()
deadline = started + 24
p = None
rows = []


def save(name, data):
    (out / name).write_text(json.dumps(data, indent=2) + "\n")


def kill_owned():
    # Kill even when the leader has exited: its workers may still be alive.
    if p is not None:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def alarm(*_):
    try:
        kill_owned()
        save("result.json", {"status": "INCONCLUSIVE", "reason": "30s hard deadline",
             "cases_completed": [r["case"] for r in rows if r.get("complete")],
             "causes_original_benchmark_failure": "UNKNOWN"})
    finally:
        os.write(2, b"rpc_front diagnostic: 30s hard deadline; owned group kill attempted\n")
        os._exit(124)


signal.signal(signal.SIGALRM, alarm)
signal.setitimer(signal.ITIMER_REAL, 30)
save("result.json", {"status": "INCONCLUSIVE", "reason": "run incomplete"})


def remaining(end):
    left = min(end, deadline) - time.monotonic()
    if left <= 0:
        raise TimeoutError("absolute budget exhausted")
    return left


def line():
    data = bytearray()
    end = min(deadline, time.monotonic() + 3)
    while len(data) < 1024:
        if not select.select([p.stdout], [], [], remaining(end))[0]:
            raise TimeoutError("fixture control reply")
        c = p.stdout.read(1)
        if not c:
            raise RuntimeError(f"fixture exited {p.poll()}")
        if c == b"\n":
            return data.decode().split()
        data.extend(c)
    raise RuntimeError("oversize fixture control reply")


def read(path):
    try:
        return Path(path).read_text()
    except OSError as e:
        return {"unavailable": repr(e)}


def link(path):
    try:
        return os.readlink(path)
    except OSError as e:
        return {"unavailable": repr(e)}


def snapshot(ids, port):
    result = {"monotonic": time.monotonic(), "processes": []}
    for i, pid in enumerate(ids):
        base = Path(f"/proc/{pid}")
        fds = {}
        try:
            for fd in (base / "fd").iterdir():
                fds[fd.name] = {"target": link(fd), "fdinfo": read(base / "fdinfo" / fd.name)}
        except OSError as e:
            fds["unavailable"] = repr(e)
        result["processes"].append({"pid": pid, "role": "driver" if i == 0 else "advertised_worker",
            "exe": link(base / "exe"), "status": read(base / "status"), "stat": read(base / "stat"),
            "syscall": read(base / "syscall"), "wchan": read(base / "wchan"),
            "limits": read(base / "limits"), "fds": fds})
    # Keep raw kernel columns as well as the fixture-port subset; the netstat
    # overflow/drop counters are namespace-wide and do not establish causality.
    tcp = result["tcp"] = read("/proc/net/tcp")
    result["port_sockets"] = []
    if isinstance(tcp, str):
        for raw in tcp.splitlines()[1:]:
            cols = raw.split()
            if len(cols) < 10 or int(cols[1].split(":")[1], 16) != port:
                continue
            tx, rx = cols[4].split(":")
            inode = cols[9]
            result["port_sockets"].append({"raw": raw, "state_hex": cols[3], "inode": inode,
                "tx_queue": int(tx, 16), "rx_queue": int(rx, 16),
                "listener": cols[3] == "0A", "fd_table_holders": [
                    {"pid": proc["pid"], "fd": fd}
                    for proc in result["processes"] for fd, info in proc["fds"].items()
                    if isinstance(info, dict) and info.get("target") == f"socket:[{inode}]"],
                "attribution": "FD-table presence only; not accept/read actor proof"})
    result["netstat"] = read("/proc/net/netstat")
    return result


def query(port):
    begin = time.monotonic()
    end = min(deadline, begin + 0.3)
    phase = "connect"
    data = bytearray()
    result = {"start_monotonic": begin, "budget_seconds": 0.3}
    try:
        with socket.socket() as s:
            s.settimeout(remaining(end)); s.connect(("127.0.0.1", port))
            result["local_endpoint"] = s.getsockname()
            body = b'{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}'
            packet = (f"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {len(body)}\r\n"
                      "Content-Type: application/json\r\nConnection: close\r\n\r\n").encode() + body
            phase = "send"
            s.settimeout(remaining(end)); s.sendall(packet)
            phase = "read_response"
            while len(data) < 65536:
                s.settimeout(remaining(end))
                chunk = s.recv(65536 - len(data))
                if not chunk:
                    raise RuntimeError("EOF before complete response")
                data.extend(chunk)
                if b"\r\n\r\n" not in data:
                    continue
                head, raw = bytes(data).split(b"\r\n\r\n", 1)
                headers = dict(h.lower().split(b":", 1) for h in head.split(b"\r\n")[1:])
                n = int(headers[b"content-length"])
                if n < 0 or n > 65536:
                    raise RuntimeError("invalid content length")
                if len(raw) < n:
                    continue
                phase = "validate"
                value = json.loads(raw[:n])
                if not (head.startswith(b"HTTP/1.1 200 ") and isinstance(value, dict)
                        and value.get("id") == 1 and value.get("jsonrpc") == "2.0"
                        and "error" not in value and isinstance(value.get("result"), str)
                        and value["result"].startswith("0x") and len(value["result"]) > 2):
                    raise RuntimeError(f"invalid blockNumber response: {value!r}")
                int(value["result"][2:], 16)
                remaining(end)
                result.update(success=True, response=value)
                break
            else:
                raise RuntimeError("response exceeds 65536 bytes")
    except Exception as e:
        result.update(success=False, error=repr(e), phase=phase)
    result.update(elapsed_seconds=time.monotonic() - begin, response_bytes=data.hex())
    return result


def run_case(case):
    global p
    parked, ids = [], []
    control = write_control = None
    row = {"case": case, "transactions_submitted": 0, "complete": False}
    rows.append(row)
    try:
        remaining(deadline)
        control, write_control = os.pipe()
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0)); port = reserve.getsockname()[1]
        row["port"] = port
        with tempfile.TemporaryFile() as genesis, (out / f"{case}.stderr").open("wb") as err:
            with gzip.open(repo / "tests/node/rpc_pool/input.txt.gz", "rt") as source:
                for text in source:
                    if text.startswith("B 1 "): break
                    if not text.startswith("J "): genesis.write(text.encode())
            genesis.seek(0)
            env = dict(os.environ, TL_RPCW="2", TL_RPC_HOLD_MS="0", TL_SPLITVAL="0")
            p = subprocess.Popen([str(elf), str(port), str(control)], stdin=genesis,
                stdout=subprocess.PIPE, stderr=err, pass_fds=(control,), env=env,
                start_new_session=True, bufsize=0)
        row["driver_pid"] = p.pid
        os.close(control); control = None
        ready = line()
        row["ready_reply"] = ready
        if not (len(ready) == 3 and ready[0] == "R"):
            raise RuntimeError("expected two-worker driver ready reply")
        ids = [p.pid, *map(int, ready[1:])]
        if len(set(ids)) != 3 or any(pid <= 1 or os.getpgid(pid) != p.pid for pid in ids):
            raise RuntimeError("invalid advertised worker identities/process group")
        row["advertised_worker_pids"] = ids[1:]
        row["identity_limit"] = "source-reported slots; CLONE_FILES shares FD tables, not actor attribution"
        row["ready"] = snapshot(ids, port)
        save(f"{case}.json", row)
        row["normal_before"] = query(port)
        if not row["normal_before"]["success"]:
            raise RuntimeError("normal-before failed; no valid control")
        row["parked_clients"] = []
        if case != "normal":
            for _ in range(2):
                begin = time.monotonic()
                end = begin + 0.3
                s = socket.socket(); parked.append(s)
                s.settimeout(remaining(end)); s.connect(("127.0.0.1", port))
                partial = b"POST / HTTP/1.1\r\nContent-Length: 80\r\n" if case == "partial_header" else b""
                if partial:
                    s.settimeout(remaining(end)); s.sendall(partial)
                row["parked_clients"].append({"local_endpoint": s.getsockname(),
                    "sent_hex": partial.hex(), "elapsed_seconds": time.monotonic() - begin,
                    "accepted_by_server": "UNKNOWN"})
                time.sleep(0.05)  # Fixed settle, NOT readiness evidence or retry.
        row["before_probe"] = snapshot(ids, port)
        save(f"{case}.json", row)
        row["probe"] = query(port)
        row["after_probe"] = snapshot(ids, port)
        save(f"{case}.json", row)
        for s in parked: s.close()
        parked.clear()
        time.sleep(0.05)
        row["normal_after"] = query(port)  # Distinct post-release control, never a probe retry.
        os.write(write_control, b"S")
        row["stats"] = line()
        if row["stats"] != ["S", "0", "0", "0", "0", "0", str(ids[1])]:
            raise RuntimeError("unexpected admission/ring stats or worker identity")
        if not row["normal_after"]["success"] or p.poll() is not None:
            raise RuntimeError("normal-after failed or driver exited; recovery unproved")
        row["complete"] = True
    except Exception as e:
        row["error"] = repr(e)
    finally:
        for s in parked: s.close()
        if p is not None:
            try:
                kill_owned()
                row["cleanup_exit"] = p.wait(timeout=1)
            except Exception as e:
                row["cleanup_error"] = repr(e)
            if p.stdout is not None: p.stdout.close()
            p = None
        if control is not None: os.close(control)
        if write_control is not None: os.close(write_control)
        save(f"{case}.json", row)


try:
    save("manifest.json", {"elf": str(elf), "repo": str(repo), "started_monotonic": started,
        "sha256": {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in (
            elf, Path(__file__), repo / "src-tl/drivers/rpc_front_check.tl",
            repo / "tests/node/rpc_front/run.sh", repo / "scripts/node-witness/build-valrpc.sh")},
        "build_provenance": "ELF hash recorded; caller must establish matching source/build",
        "diagnostic_only": True, "ci_regression_assertion": False})
    for case in ("normal", "silent", "partial_header"):
        run_case(case)
        if time.monotonic() >= deadline:
            break
    valid = (len(rows) == 3 and all(r["complete"] and "cleanup_error" not in r for r in rows)
             and rows[0]["probe"]["success"])
    stalled = [r["case"] for r in rows if "probe" in r and not r["probe"]["success"]]
    status = "INCONCLUSIVE" if not valid else "OBSERVED_PROBE_FAILURE" if stalled else "NOT_REPRODUCED"
    save("result.json", {"status": status, "controls_valid": valid, "failed_cases": stalled,
        "cases": [r["case"] for r in rows], "transactions_submitted": 0,
        "causes_original_benchmark_failure": "UNKNOWN", "native_bug_established": False,
        "ci_regression_assertion": False, "elapsed_seconds": time.monotonic() - started})
    print(status, out)
    sys.exit(0 if valid else 2)
finally:
    signal.setitimer(signal.ITIMER_REAL, 0)
