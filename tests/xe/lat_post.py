import socket, sys, time
# lat_post.py <port> <txs file> <warm> <max mean us>: each line of <txs file>
# one eth_sendRawTransaction request over one keep-alive HTTP/1.1
# connection, the next sent once the previous one's answer is read; the
# first <warm> are not timed. Prints the timed ones' answer times and
# "lat_send: ok" (all admitted, mean under <max mean us>) or "lat_send: FAIL".
port, txf, warm, mx = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
txs = [l.strip() for l in open(txf) if l.strip()]
s = socket.create_connection(('127.0.0.1', port), timeout=60)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
buf = b''
def answer():
    global buf
    while True:
        he = buf.find(b'\r\n\r\n')
        if he >= 0:
            cl = 0
            for h in buf[:he].split(b'\r\n')[1:]:
                if h.lower().startswith(b'content-length:'):
                    cl = int(h.split(b':', 1)[1])
            if len(buf) >= he + 4 + cl:
                body = buf[he + 4:he + 4 + cl]
                buf = buf[he + 4 + cl:]
                return body
        d = s.recv(1 << 16)
        if not d:
            raise SystemExit('lat_send: FAIL the connection closed')
        buf += d
lat = []; bad = []
for i, tx in enumerate(txs):
    b = ('{"jsonrpc":"2.0","id":%d,"method":"eth_sendRawTransaction","params":["%s"]}' % (i + 1, tx)).encode()
    req = b'POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n' % len(b) + b
    t0 = time.perf_counter()
    s.sendall(req)
    body = answer()
    t1 = time.perf_counter()
    if b'"result":"0x' not in body:
        bad.append(body[:200])
    if i >= warm:
        lat.append((t1 - t0) * 1e6)
lat.sort()
n = len(lat); mean = sum(lat) / n if n else 0
print('lat_send: %d requests, one at a time: mean %.0f us, p50 %.0f, p90 %.0f, p99 %.0f, max %.0f' % (n, mean, lat[n // 2], lat[n * 9 // 10], lat[min(n - 1, n * 99 // 100)], lat[-1]))
if bad:
    print('lat_send: FAIL %d not admitted: %s' % (len(bad), bad[0]))
    sys.exit(1)
if n == 0 or mean > mx:
    print('lat_send: FAIL mean answer time %.0f us over %d us' % (mean, mx))
    sys.exit(1)
print('lat_send: ok every one admitted, mean answer time %.0f us (at most %d)' % (mean, mx))
