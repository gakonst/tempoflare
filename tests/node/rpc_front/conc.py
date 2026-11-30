"""Many keep-alive connections at once, each with pipelined single-call
requests, through the front workers (node/rpc_fw.tl): every answer must come
back on its own connection in request order, framed, and right.

Two workers (TL_RPCW=2) over the rpc_pool genesis. Five transactions are
admitted first (their hashes are the fixture's Rust answers). Then CONNS
connections each write PIPE requests, in pieces cut at random points (a
request split across reads, several in one; headers in either order),
every request one call with a unique id: a resend of an admitted
transaction (staged, admitted: "already known"), raw bytes that are no
transaction (staged: "failed to decode signed transaction"), an empty or
bad hex parameter (answered at once by the worker, so behind staged requests
on the same connection it must wait its turn), and on some connections an
eth_chainId in the middle (the connection and every request after it go to
the validator, which hands it back after). Each connection must get exactly
its answers, ids in order; every staged call before a hand-off (and maybe
some after it) must have gone through a ring, and worker 0's posted and
done words must agree after.
usage: python3 tests/node/rpc_front/conc.py <rpc_front_check driver>
"""
import copy
import gzip
import json
import os
from pathlib import Path
import random
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading

CONNS = int(os.environ.get("CONNS", "128"))
PIPE = int(os.environ.get("PIPE", "24"))
fixture = Path("tests/node/rpc_pool")
lines = gzip.open(fixture / "input.txt.gz", "rt").readlines()
queries = [json.loads(line[2:]) for line in lines if line.startswith("J ")]
answers = [json.loads(line) for line in gzip.open(fixture / "expected.jsonl.gz", "rt")]
cases = {q["id"]: (q, r) for q, r in zip(queries, answers)}


def packet(q, style=0):
    data = json.dumps(q, separators=(",", ":")).encode()
    if style == 1:
        # curl's order: the length last, just before the blank line
        return (f"POST / HTTP/1.1\r\nHost: localhost\r\nAccept: */*\r\nconnection: Keep-Alive\r\n"
                f"content-type: application/json\r\ncontent-length:{len(data)}\r\n\r\n").encode() + data
    return (f"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {len(data)}\r\n"
            "Content-Type: application/json\r\n\r\n").encode() + data


def raw_call(ident, raw):
    return {"jsonrpc": "2.0", "id": ident, "method": "eth_sendRawTransaction", "params": [raw]}


def read_answer(f):
    status = f.readline()
    assert status.startswith(b"HTTP/1.1 200"), status
    n = None
    while True:
        h = f.readline()
        assert h, "truncated head"
        if h == b"\r\n":
            break
        k, v = h.decode().split(":", 1)
        if k.lower() == "content-length":
            n = int(v)
        if k.lower() == "connection":
            assert v.strip().lower() != "close", h
    body = f.read(n)
    assert len(body) == n
    return json.loads(body)


with socket.socket() as reserve:
    reserve.bind(("127.0.0.1", 0))
    port = reserve.getsockname()[1]
control, write_control = os.pipe()
p = None
try:
    with tempfile.TemporaryFile() as genesis:
        for line in lines:
            if line.startswith("B 1 "):
                break
            if not line.startswith("J "):
                genesis.write(line.encode())
        genesis.seek(0)
        env = dict(os.environ, TL_RPCW="2", TL_RPC_HOLD_MS="0", TL_SPLITVAL="0")
        p = subprocess.Popen([sys.argv[1], str(port), str(control)], stdin=genesis,
                             stdout=subprocess.PIPE, stderr=None, env=env,
                             pass_fds=(control,), start_new_session=True, bufsize=0)
    os.close(control)
    control = None

    def line():
        result = bytearray()
        while True:
            assert select.select([p.stdout], [], [], 60)[0], "driver reply timeout"
            c = p.stdout.read(1)
            assert c, f"driver exited {p.poll()}"
            if c == b"\n":
                return result.decode()
            result.extend(c)

    ready = line().split()
    assert ready[0] == "R" and len(ready) == 3, ready

    def command(cmd):
        os.write(write_control, cmd.encode())
        reply = line().split()
        assert reply[0] == cmd, reply
        return list(map(int, reply[1:]))

    # the admitted transactions, one at a time
    raws = []
    with socket.create_connection(("127.0.0.1", port), timeout=30) as s:
        f = s.makefile("rb")
        for case in (7, 10, 11, 12, 13):
            q, r = cases[case]
            q = copy.deepcopy(q)
            q["id"] = case
            s.sendall(packet(q))
            got = read_answer(f)
            assert got == {"jsonrpc": "2.0", "id": case, "result": r["result"]}, got
            raws.append(q["params"][0])

    rng = random.Random(7)
    plans = []
    for c in range(CONNS):
        reqs = []
        handed = c % 10 == 3 and os.environ.get("NOHAND") is None
        for k in range(PIPE):
            ident = c * 1000 + k
            kind = rng.choice(["dup", "dup", "dup", "garbage", "empty", "badhex"])
            if handed and k == PIPE // 2:
                kind = "chain"
            if kind == "dup":
                q = raw_call(ident, rng.choice(raws))
            elif kind == "garbage":
                q = raw_call(ident, "0x" + os.urandom(rng.randint(1, 40)).hex())
            elif kind == "empty":
                q = raw_call(ident, "0x")
            elif kind == "badhex":
                q = raw_call(ident, "0xzz")
            else:
                q = {"jsonrpc": "2.0", "id": ident, "method": "eth_chainId", "params": []}
            reqs.append((ident, kind, packet(q, rng.randint(0, 1))))
        plans.append(reqs)

    def check(ident, kind, a):
        assert a.get("id") == ident and a.get("jsonrpc") == "2.0", (ident, a)
        if kind == "chain":
            assert a.get("result") == "0x539", a
            return
        assert "result" not in a, (kind, a)
        e = a["error"]
        if kind == "dup":
            assert e["message"] == "already known", a
        elif kind == "garbage":
            assert e["message"] == "failed to decode signed transaction", a
        else:
            assert e["code"] == -32602, a

    socks = [socket.create_connection(("127.0.0.1", port), timeout=60) for _ in range(CONNS)]
    errors = []

    def writer():
        try:
            pending = [b"".join(x[2] for x in reqs) for reqs in plans]
            while any(pending):
                for i in range(CONNS):
                    if pending[i]:
                        cut = rng.randint(1, max(1, len(pending[i]) // 3))
                        socks[i].sendall(pending[i][:cut])
                        pending[i] = pending[i][cut:]
        except Exception as e:  # pragma: no cover
            errors.append(e)

    def reader(lo, hi):
        try:
            for i in range(lo, hi):
                f = socks[i].makefile("rb")
                for ident, kind, _ in plans[i]:
                    check(ident, kind, read_answer(f))
        except Exception as e:
            errors.append(e)

    w = threading.Thread(target=writer)
    w.start()
    readers = [threading.Thread(target=reader, args=(i, min(CONNS, i + 25))) for i in range(0, CONNS, 25)]
    for t in readers:
        t.start()
    w.join()
    for t in readers:
        t.join()
    assert not errors, errors[:3]
    for s in socks:
        s.close()
    # every staged call went through a worker's ring (the 5 admitted first
    # too), but those after a connection's hand-off, which the validator served
    # (the validator hands a connection back when it has answered what it
    # read, so calls after a hand-off may come through a ring again)
    staged = 5
    most = 5
    for reqs in plans:
        before = True
        for _, kind, _ in reqs:
            before = before and kind != "chain"
            staged += before and kind in ("dup", "garbage")
            most += kind in ("dup", "garbage")
    got = command("S")
    assert staged <= got[0] <= most and got[2] == got[3], (got, staged, most)
    n = CONNS * PIPE
    print(f"rpc_front conc: ok ({CONNS} connections x {PIPE} pipelined requests, {n} answers in order, {staged} through the rings)")
    os.write(write_control, b"Q")
    assert p.wait(timeout=30) == 0
finally:
    if p is not None and p.poll() is None:
        os.killpg(p.pid, signal.SIGKILL)
        p.wait()
    if control is not None:
        os.close(control)
    os.close(write_control)
