"""Exercise the production HTTP/front/ring/admission path, not a mock ACK."""
import copy
import gzip
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile

fixture = Path("tests/node/rpc_pool")
lines = gzip.open(fixture / "input.txt.gz", "rt").readlines()
queries = [json.loads(line[2:]) for line in lines if line.startswith("J ")]
answers = [json.loads(line) for line in gzip.open(fixture / "expected.jsonl.gz", "rt")]
assert len(queries) == len(answers)
cases = {q["id"]: (q, r) for q, r in zip(queries, answers)}


def tx(case, ident):
    q, expected = cases[case]
    q = copy.deepcopy(q)
    q["id"] = ident
    assert isinstance(expected.get("result"), str), expected
    return q, expected["result"]


def success(actual, ident, expected):
    assert actual == {"jsonrpc": "2.0", "id": ident, "result": expected}, actual


def error(actual, ident, code):
    assert actual.get("id") == ident and actual.get("jsonrpc") == "2.0", actual
    assert "result" not in actual and actual["error"]["code"] == code, actual


def packet(q):
    data = json.dumps(q, separators=(",", ":")).encode()
    return (f"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {len(data)}\r\n"
            "Content-Type: application/json\r\nConnection: keep-alive\r\n\r\n").encode() + data


# Let the OS choose an available local port, then fail (never use another
# service) if the driver cannot bind it before our connection opens.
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
        env = dict(os.environ, TL_RPCW="1", TL_RPC_HOLD_MS="0", TL_SPLITVAL="0")
        p = subprocess.Popen([sys.argv[1], str(port), str(control)], stdin=genesis,
                             stdout=subprocess.PIPE, stderr=None, env=env,
                             pass_fds=(control,), start_new_session=True, bufsize=0)
    os.close(control)
    control = None

    def line():
        # Read exactly one line: no buffered prefetch can hide a later reply
        # from select. A hung/crashed worker is a failure, not an infinite wait.
        result = bytearray()
        while True:
            assert select.select([p.stdout], [], [], 15)[0], "driver reply timeout"
            c = p.stdout.read(1)
            assert c, f"driver exited {p.poll()}: {result!r}"
            if c == b"\n":
                return result.decode()
            result.extend(c)

    ready = line().split()
    assert ready[0] == "R" and len(ready) == 2, ready
    worker = int(ready[1])

    def command(cmd):
        os.write(write_control, cmd.encode())
        reply = line().split()
        assert reply[0] == cmd, reply
        return list(map(int, reply[1:]))

    def stats(admitted, shed, sink):
        # ring calls, shed calls, posted, done, successful pool->mempool sink,
        # same worker pid throughout (one generation, no accidental refresh).
        got = command("S")
        assert got[:6] == [admitted, shed, admitted, admitted, sink, worker], got
        print("stats", *got, flush=True)

    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        incoming = sock.makefile("rb")

        def receive():
            status = incoming.readline()
            assert status.startswith(b"HTTP/1.1 200"), status
            headers = {}
            while True:
                h = incoming.readline()
                assert h, "truncated HTTP headers"
                if h == b"\r\n":
                    break
                k, v = h.decode().split(":", 1)
                headers[k.lower()] = v.strip()
            # HTTP/1.1 persists by default; production omits this header.
            # Subsequent and pipelined requests prove actual socket reuse.
            assert headers.get("connection", "").lower() in ("", "keep-alive"), headers
            n = int(headers["content-length"])
            data = incoming.read(n)
            assert len(data) == n, (n, data)
            return json.loads(data)

        def call(q):
            sock.sendall(packet(q))
            return receive()

        warm, h0 = tx(7, 101)
        fresh, h1 = tx(10, 102)
        fresh2, h2 = tx(11, 103)
        assert len({h0, h1, h2}) == 3
        success(call(warm), 101, h0)
        stats(1, 0, 1)
        command("H")
        # Critical regression: before the fix this fresh transaction receives
        # h0 (the previous request's ACK), despite zero new ring admissions.
        rejected = call(fresh)
        print("fully_shed_fresh", json.dumps(rejected), flush=True)
        error(rejected, 102, -32003)
        assert rejected["error"]["message"] == "txpool is full", rejected
        stats(1, 1, 1)

        empty = {"jsonrpc": "2.0", "id": 104, "method": "eth_sendRawTransaction", "params": ["0x"]}
        missing = dict(empty, id=105, params=[])
        badhex = dict(empty, id=106, params=["0xzz"])
        mixed = call([fresh, empty, fresh2, missing, badhex, 7])
        assert len(mixed) == 6, mixed
        for actual, ident, code in zip(mixed, [102, 104, 103, 105, 106, None],
                                       [-32003, -32602, -32003, -32602, -32602, -32600]):
            error(actual, ident, code)
        # Keep this repository's current no-id convention (id:null); do not
        # accidentally introduce a stale success while fixing hold responses.
        noid = dict(fresh)
        del noid["id"]
        error(call(noid), None, -32003)
        error(call(empty), 104, -32602)
        error(call(7), None, -32600)
        # Two requests in one write must produce two correctly framed replies.
        sock.sendall(packet(fresh) + packet(fresh2))
        error(receive(), 102, -32003)
        error(receive(), 103, -32003)
        stats(1, 6, 1)

        command("U")
        # Retrying the held raw bytes now admits them and returns THEIR hash,
        # not the warmed hash and not 'already known' (not admitted while held).
        success(call(fresh), 102, h1)
        mixed = call([empty, fresh2, badhex])
        assert len(mixed) == 3, mixed
        error(mixed[0], 104, -32602)
        success(mixed[1], 103, h2)
        error(mixed[2], 106, -32602)
        noid, h3 = tx(12, 107)
        del noid["id"]
        success(call(noid), None, h3)
        error(call(missing), 105, -32602)
        stats(4, 6, 4)
        # A non-raw method hands the whole batch to the validator as before;
        # mixed method batches must not accidentally reuse staging's JSON.
        other, h4 = tx(13, 108)
        chain = {"jsonrpc": "2.0", "id": 109, "method": "eth_chainId", "params": []}
        mixed = call([other, chain])
        success(mixed[0], 108, h4)
        success(mixed[1], 109, "0x539")
        stats(4, 6, 5)

    chain = {"jsonrpc": "2.0", "id": 110, "method": "eth_chainId", "params": []}

    def chain_id(timeout):
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as c:
            c.sendall(packet(chain))
            data = b""
            while b"0x539" not in data:
                d = c.recv(4096)
                assert d, data
                data += d

    # A client that opens its connection before it has a request (a pool
    # opened ahead) must not hold the one worker in read: the next client
    # is answered at once, not after the 5 s receive timeout.
    import time
    idle = socket.create_connection(("127.0.0.1", port), timeout=10)
    time.sleep(0.2)
    t0 = time.monotonic()
    chain_id(10)
    took = time.monotonic() - t0
    assert took < 2, f"idle connection held the worker {took:.1f} s"
    idle.close()
    # A client gone before its pipelined answers: the worker's writes fail
    # (EPIPE), it must not take a SIGPIPE; the same worker answers after.
    for _ in range(3):
        with socket.create_connection(("127.0.0.1", port), timeout=10) as c:
            c.sendall(packet(chain) * 64)
            c.shutdown(socket.SHUT_RD)
        time.sleep(0.2)
    chain_id(5)
    got = command("S")
    assert got[5] == worker, (got, worker)
    print("idle_and_gone_clients", f"{took:.3f}", flush=True)
    os.write(write_control, b"Q")
    assert p.wait(timeout=15) == 0
    print("rpc_front: ok (fresh hashes, fully shed, mixed/malformed/no-id, keepalive/pipeline, unhold, idle and gone clients)")
finally:
    if p is not None and p.poll() is None:
        os.killpg(p.pid, signal.SIGKILL)
        p.wait()
    if control is not None:
        os.close(control)
    os.close(write_control)
