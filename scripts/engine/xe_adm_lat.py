import socket, sys, threading, time
# xe_adm_lat.py <port> <txs file> <rate> <out>: every line of <txs file> one
# eth_sendRawTransaction request, over ONE keep-alive HTTP/1.1 connection
# (one sender pipe), sent open-loop at <rate> requests a second (a chunk
# each millisecond, no cap on the requests in flight); each request's
# latency is its answer's arrival less its send. Writes per-request
# "<latency us> <admitted 0/1>" lines to <out> and prints one summary line:
#   lat n= adm= sent_s= rate= p50_us= p90_us= p99_us= max_us=
port, txf, rate, outf = int(sys.argv[1]), sys.argv[2], float(sys.argv[3]), sys.argv[4]
txs = [l.strip() for l in open(txf) if l.strip()]
n = len(txs)
reqs = []
for i, t in enumerate(txs):
    b = ('{"jsonrpc":"2.0","id":%d,"method":"eth_sendRawTransaction","params":["%s"]}' % (i + 1, t)).encode()
    reqs.append(b'POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n' % len(b) + b)
ts = [0.0] * n
tr = [0.0] * n
ok = [0] * n
s = socket.create_connection(('127.0.0.1', port), timeout=120)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
done = threading.Event()
def recv():
    buf = b''; got = 0
    while got < n:
        try:
            d = s.recv(1 << 20)
        except socket.timeout:
            break
        if not d:
            break
        now = time.perf_counter()
        buf += d
        while True:
            he = buf.find(b'\r\n\r\n')
            if he < 0:
                break
            cl = 0
            for h in buf[:he].split(b'\r\n')[1:]:
                if h[:15].lower() == b'content-length:':
                    cl = int(h[15:])
            if len(buf) < he + 4 + cl:
                break
            body = buf[he + 4:he + 4 + cl]
            tr[got] = now
            ok[got] = 1 if b'"result":"0x' in body else 0
            buf = buf[he + 4 + cl:]
            got += 1
    done.set()
th = threading.Thread(target=recv)
th.start()
t0 = time.perf_counter()
per = rate / 1000.0
i = 0; k = 0
while i < n:
    k += 1
    want = int(k * per)
    m = min(n, want) - i
    if m > 0:
        now = time.perf_counter()
        for j in range(i, i + m):
            ts[j] = now
        s.sendall(b''.join(reqs[i:i + m]))
        i += m
    nxt = t0 + k / 1000.0
    d = nxt - time.perf_counter()
    if d > 0:
        time.sleep(d)
sent = time.perf_counter() - t0
done.wait(180)
s.close()
lat = sorted((tr[j] - ts[j]) * 1e6 for j in range(n) if tr[j] > 0)
with open(outf, 'w') as f:
    for j in range(n):
        f.write('%d %d\n' % (int((tr[j] - ts[j]) * 1e6) if tr[j] > 0 else -1, ok[j]))
def q(p):
    return int(lat[min(len(lat) - 1, int(p * len(lat)))]) if lat else -1
print('lat n=%d answered=%d adm=%d sent_s=%.2f rate=%d p50_us=%d p90_us=%d p99_us=%d max_us=%d' % (n, len(lat), sum(ok), sent, int(n / sent) if sent > 0 else 0, q(0.5), q(0.9), q(0.99), int(lat[-1]) if lat else -1))
