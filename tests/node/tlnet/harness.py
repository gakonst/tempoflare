#!/usr/bin/env python3
# The checks of tests/node/tlnet/harness.sh (see there), against validators
# already running: python3 harness.py <rpc base port> <amount>
# <token> [<token> ...]. Stdlib only.
import base64, concurrent.futures as cf, json, os, socket, struct, sys, time, urllib.request

# no proxy: every address here is this host
urllib.request.install_opener(urllib.request.build_opener(urllib.request.ProxyHandler({})))

B = int(sys.argv[1]); AMOUNT = int(sys.argv[2], 0); TOKENS = sys.argv[3:]
SLOTS = [2, 3, 4, 5, 6]
N = int(os.environ.get("NFUND", "1000"))
fail = 0

def check(name, ok, extra=""):
    global fail
    print(f"{name}: {'ok' if ok else 'FAIL ' + extra}", flush=True)
    if not ok:
        fail = 1

def call(port, method, params, host="127.0.0.1", timeout=30):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(f"http://{host}:{port}", body, {"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())

def lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()

# ---- bind address, client version, second port, WebSocket newHeads ----
ip = lan_ip()
if ip and not ip.startswith("127."):
    try:
        r = call(B + 3, "eth_blockNumber", [], host=ip, timeout=5)
        check(f"RPC answers on a non-loopback address ({ip}, bound 0.0.0.0)", "result" in r)
    except Exception as e:
        check(f"RPC answers on a non-loopback address ({ip})", False, repr(e))
r = call(B + 3, "web3_clientVersion", [])
check(f"web3_clientVersion {r.get('result')!r}", isinstance(r.get("result"), str) and r["result"].startswith("tempolang/"))
r = call(B + 103, "eth_chainId", [])
check(f"second port (J) answers HTTP: eth_chainId {r.get('result')}", r.get("result") == hex(1337))
r = call(B + 3, "txpool_status", [])
check(f"txpool_status shape {r.get('result')}", set(r.get("result", {})) == {"pending", "queued"} and all(v.startswith("0x") for v in r["result"].values()))

def ws_heads(port, want=2, timeout=60):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall((f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        buf += s.recv(4096)
    head, buf = buf.split(b"\r\n\r\n", 1)
    if b" 101 " not in head.split(b"\r\n")[0]:
        raise RuntimeError(head[:80])
    def send(obj):
        p = json.dumps(obj).encode(); m = os.urandom(4)
        hdr = bytes([0x81]) + (bytes([0x80 | len(p)]) if len(p) < 126 else bytes([0x80 | 126]) + struct.pack(">H", len(p)))
        s.sendall(hdr + m + bytes(b ^ m[i % 4] for i, b in enumerate(p)))
    def frame():
        nonlocal buf
        def need(n):
            nonlocal buf
            while len(buf) < n:
                d = s.recv(65536)
                if not d:
                    raise RuntimeError("closed")
                buf += d
        need(2); n = buf[1] & 127; o = 2
        if n == 126: need(4); n = struct.unpack(">H", buf[2:4])[0]; o = 4
        elif n == 127: need(10); n = struct.unpack(">Q", buf[2:10])[0]; o = 10
        need(o + n); p = buf[o:o + n]; buf = buf[o + n:]
        return json.loads(p)
    send({"jsonrpc": "2.0", "id": 1, "method": "eth_subscribe", "params": ["newHeads"]})
    sub = frame().get("result"); heads = []
    t0 = time.time()
    while len(heads) < want and time.time() - t0 < timeout:
        m = frame()
        if m.get("method") == "eth_subscription" and m["params"]["subscription"] == sub:
            heads.append(int(m["params"]["result"]["number"], 16))
    s.close()
    return sub, heads

try:
    sub, heads = ws_heads(B + 103)
    check(f"eth_subscribe newHeads over WebSocket on the second port: {sub}, heads {heads}", len(heads) == 2 and heads[1] > heads[0])
except Exception as e:
    check("eth_subscribe newHeads over WebSocket on the second port", False, repr(e))

# ---- metrics ----
def metrics(port):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=10) as r:
        return r.status, r.read().decode()

def mval(text, name):
    for line in text.splitlines():
        if line.startswith(name):
            return int(line.split()[-1])
    return None

for i in SLOTS:
    st, tx = metrics(B + 200 + i)
    st2, tx2 = metrics(B + 300 + i)
    fin = mval(tx, 'reth_sync_checkpoint{stage="Finish"}')
    bs = mval(tx2, "tempo_consensus_finalized_blocks_proposed_by_self_total")
    check(f"slot {i} metrics: {st}/{st2}, Finish checkpoint {fin}, proposed by self {bs}", st == 200 and st2 == 200 and fin is not None and fin > 0 and bs is not None)

# ---- the faucet: N concurrent tempo_fundAddress, the pool drains, balances ----
addrs = ["0x" + os.urandom(20).hex() for _ in range(N)]
# as txgen's fund does: a request that fails is retried (here after a 10 s
# timeout, up to 5 times), counted as retries. Retries here came from the
# host, not the RPC: a full nf_conntrack table drops SYNs (harness.sh
# prints the limits); with it sized, 0 retries
retries = 0
def fund(a):
    global retries
    for k in range(5):
        try:
            return a, call(B + 2, "tempo_fundAddress", [a], timeout=10)
        except Exception as e:
            err = repr(e)
            retries += 1
    return a, {"error": err}
t0 = time.time()
with cf.ThreadPoolExecutor(int(os.environ.get("NCONC", "64"))) as ex:
    res = list(ex.map(fund, addrs))
dt = time.time() - t0
okr = [(a, r["result"]) for a, r in res if isinstance(r.get("result"), list) and len(r["result"]) == 1]
errs = [r.get("error") for a, r in res if "result" not in r]
check(f"{N} concurrent tempo_fundAddress: {len(okr)} answered one hash each in {dt:.1f}s ({retries} retried requests)", len(okr) == N, f"errors {errs[:3]}")
print("example answer:", json.dumps(res[0][1]))
t0 = time.time(); last = None
while time.time() - t0 < 300:
    st = [call(B + i, "txpool_status", [])["result"] for i in SLOTS]
    last = st
    if all(int(s["pending"], 16) == 0 and int(s["queued"], 16) == 0 for s in st):
        break
    time.sleep(1)
check(f"every pool drains to 0 pending, 0 queued after {time.time() - t0:.0f}s: {last}", all(int(s["pending"], 16) == 0 and int(s["queued"], 16) == 0 for s in last))
time.sleep(3)
def bal(tok, a):
    d = "0x70a08231" + "0" * 24 + a[2:]
    return int(call(B + 3, "eth_call", [{"to": tok, "data": d}, "latest"])["result"], 16)
def rc(h):
    return call(B + 4, "eth_getTransactionReceipt", [h]).get("result")
with cf.ThreadPoolExecutor(32) as ex:
    bals = list(ex.map(lambda a: [bal(t, a) for t in TOKENS], [a for a, _ in okr]))
    rcs = list(ex.map(lambda x: rc(x[1][0]), okr[:100]))
good = sum(1 for b in bals if all(v == AMOUNT for v in b))
check(f"balances: {good} of {len(okr)} funded addresses hold {AMOUNT} of each of {len(TOKENS)} tokens", good == len(okr), f"sample {bals[:2]}")
st1 = sum(1 for r in rcs if r and r.get("status") == "0x1")
check(f"receipts (another validator): {st1} of {len(rcs)} sampled faucet transactions status 1", st1 == len(rcs))
if okr:
    tx = call(B + 5, "eth_getTransactionByHash", [okr[0][1][0]]).get("result") or {}
    check(f"eth_getTransactionByHash on another validator: type {tx.get('type')}, from {tx.get('from')}", tx.get("type") == "0x76")

sys.exit(fail)
