"""Admission with and without the front worker's sender: identical answers.

Sends tests/node/rpc_front/mix.txt.gz (gen_mix.py: direct secp256k1, keychain,
P256, WebAuthn and bad-signature 0x76 transactions, EIP-1559 ones, duplicates
and a 24-call JSON array) to two fresh drivers over the same genesis: "front"
sends each call alone, so the front worker stages it and recovers its sender
in a batch (node/rpc_workers.tl rfr_dispatch) and admission takes that sender;
"main" sends each with an eth_chainId call, so the whole request goes to the
validator and admission recovers every sender itself. Every answer (result or
code, message and data), the pool afterwards (txpool_content) and every
pooled transaction (eth_getTransactionByHash: its sender) must be the same,
and only the front run may take workers' senders: one per call whose worker
recovered a sender (direct secp256k1 0x76 and EIP-1559), none for keychain,
P256 or WebAuthn signatures. With MIX_OLD=<driver> the front run of that
driver (one built before the change) must answer the same too.
usage: python3 tests/node/rpc_front/mix.py <rpc_front_check driver>
"""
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
genesis_lines = []
for line in lines:
    if line.startswith("B 1 "):
        break
    if not line.startswith("J "):
        genesis_lines.append(line)
mix = [l.split() for l in gzip.open("tests/node/rpc_front/mix.txt.gz", "rt").read().splitlines()]
# the calls admitted with the sender a front worker recovered: a valid
# secp256k1 signature of a direct 0x76 or an EIP-1559 transaction, whatever
# admission says next (a duplicate EIP-1559 one's sender comes from the
# builder's sender cache first)
WORKER = {"aa_direct", "aa_direct_2d", "aa_dup", "aa_other_sender", "aa_v_parity", "eip1559", "eip1559_bad"}


def packet(q):
    data = json.dumps(q, separators=(",", ":")).encode()
    return (f"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {len(data)}\r\n"
            "Content-Type: application/json\r\nConnection: keep-alive\r\n\r\n").encode() + data


def run(elf, mode):
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    control, write_control = os.pipe()
    p = None
    try:
        with tempfile.TemporaryFile() as genesis:
            genesis.write("".join(genesis_lines).encode())
            genesis.seek(0)
            env = dict(os.environ, TL_RPCW="1", TL_RPC_HOLD_MS="0", TL_SPLITVAL="0")
            p = subprocess.Popen([elf, str(port), str(control)], stdin=genesis, stdout=subprocess.PIPE,
                                 stderr=None, env=env, pass_fds=(control,), start_new_session=True, bufsize=0)
        os.close(control)
        control = None

        def line():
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
        ident = [1000]

        def call_of(raw):
            ident[0] += 1
            return {"jsonrpc": "2.0", "id": ident[0], "method": "eth_sendRawTransaction", "params": [raw]}

        chain = {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []}
        out = []
        taken = []

        def stats():
            # an old driver (MIX_OLD) prints no worker-sender count: 0
            os.write(write_control, b"S")
            return (list(map(int, line().split()[1:])) + [0] * 7)[:7]
        with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
            incoming = sock.makefile("rb")

            def call(q):
                sock.sendall(packet(q))
                status = incoming.readline()
                assert status.startswith(b"HTTP/1.1 200"), status
                n = None
                while True:
                    h = incoming.readline()
                    assert h, "truncated HTTP headers"
                    if h == b"\r\n":
                        break
                    k, v = h.decode().split(":", 1)
                    if k.lower() == "content-length":
                        n = int(v)
                return json.loads(incoming.read(n))

            i = 0
            while i < len(mix):
                if mix[i][0] == "BATCH":
                    k = int(mix[i][1])
                    rows = mix[i + 1:i + 1 + k]
                    i += 1 + k
                else:
                    rows = [mix[i]]
                    i += 1
                qs = [call_of(r[1]) for r in rows]
                t0 = stats()[6]
                if mode == "main":
                    got = call(qs + [chain])
                    assert got[-1]["result"] == "0x539", got
                    got = got[:-1]
                elif len(qs) == 1:
                    got = [call(qs[0])]
                else:
                    got = call(qs)
                assert [g["id"] for g in got] == [q["id"] for q in qs], got
                out += [(r[0], g) for r, g in zip(rows, got)]
                taken.append((sum(1 for r in rows if r[0] in WORKER), stats()[6] - t0, [r[0] for r in rows]))
            pool = call({"jsonrpc": "2.0", "id": 2, "method": "txpool_content", "params": []})
            txs = [call({"jsonrpc": "2.0", "id": 3, "method": "eth_getTransactionByHash", "params": [g["result"]]})
                   for _, g in out if "result" in g]
        s = stats()
        os.write(write_control, b"Q")
        assert p.wait(timeout=15) == 0
        return out, pool, txs, s, taken
    finally:
        if p is not None and p.poll() is None:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
        if control is not None:
            os.close(control)
        os.close(write_control)


front = run(sys.argv[1], "front")
main = run(sys.argv[1], "main")
for (label, a), (_, b) in zip(front[0], main[0]):
    assert a == b, (label, a, b)
assert front[1] == main[1], "txpool_content differs"
assert front[2] == main[2], "pooled transactions differ"
calls = len(front[0])
want = sum(1 for label, _ in front[0] if label in WORKER)
# the S line's ring calls, and per request the calls admitted with the
# worker's sender (none through the validator's own admission)
assert front[3][0] == calls and front[3][6] == want, (front[3], calls, want)
for w, got, labels in front[4]:
    assert got == w, ("calls admitted with the worker's sender", labels, got, w)
assert main[3][0] == 0 and main[3][6] == 0, main[3]
if os.environ.get("MIX_OLD"):
    old = run(os.environ["MIX_OLD"], "front")
    assert old[0] == front[0] and old[1] == front[1] and old[2] == front[2], "the old driver answers differently"
ok = sum(1 for _, a in front[0] if "result" in a)
errors = sorted({a["error"]["message"][:40] for _, a in front[0] if "error" in a})
print("answers", json.dumps(errors), flush=True)
print(f"rpc_front mix: ok ({calls} calls, {ok} admitted, {want} with the worker's sender, the same as admission's own{', and as the old driver' if os.environ.get('MIX_OLD') else ''})")
