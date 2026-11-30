import socket, sys, threading
# send.py <port> <txs file> <answers file> <connections> <window>: each
# line of <txs file> one eth_sendRawTransaction request, pipelined (at most
# <window> unanswered) over <connections> keep-alive HTTP/1.1 connections;
# each answer's body one line of <answers file>, in the order of the txs
port, txf, ansf, nc, win = int(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
txs = [l.strip() for l in open(txf) if l.strip()]
ans = [None] * len(txs)
def req(i):
    b = ('{"jsonrpc":"2.0","id":%d,"method":"eth_sendRawTransaction","params":["%s"]}' % (i + 1, txs[i])).encode()
    return b'POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n' % len(b) + b
def run(k):
    idx = list(range(k, len(txs), nc))
    s = socket.create_connection(('127.0.0.1', port), timeout=120)
    buf = b''; sent = 0; got = 0
    while got < len(idx):
        if sent < len(idx) and sent - got < win:
            n = min(len(idx), got + win) - sent
            s.sendall(b''.join(req(idx[j]) for j in range(sent, sent + n)))
            sent += n
        while True:
            he = buf.find(b'\r\n\r\n')
            if he >= 0:
                cl = 0
                for h in buf[:he].split(b'\r\n')[1:]:
                    if h.lower().startswith(b'content-length:'):
                        cl = int(h.split(b':', 1)[1])
                if len(buf) >= he + 4 + cl:
                    ans[idx[got]] = buf[he + 4:he + 4 + cl].decode(errors='replace').replace('\n', ' ')
                    buf = buf[he + 4 + cl:]; got += 1
                    continue
            break
        if got < sent and (sent == len(idx) or sent - got >= win):
            d = s.recv(1 << 20)
            if not d:
                break
            buf += d
    s.close()
ts = [threading.Thread(target=run, args=(k,)) for k in range(nc)]
for t in ts: t.start()
for t in ts: t.join()
with open(ansf, 'w') as f:
    for a in ans:
        f.write((a if a is not None else '{"error":"no answer"}') + '\n')
