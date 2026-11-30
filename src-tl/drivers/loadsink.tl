// A JSON-RPC sink for measuring drivers/loadgen.tl alone: it accepts and
// discards. loadsink <port> [<workers>] listens on 127.0.0.1:<port> with
// <workers> processes (default 2, forked, sharing the listening socket),
// each polling its own keep-alive connections. Every HTTP/1.1 request is
// read whole (by its Content-Length; pipelined requests one after another)
// and answered 200 at once: a batch (a body starting with '[') with one
// {"jsonrpc":"2.0","id":0,"result":"0x0"} per call in it (the calls are
// counted by their "id": keys), anything else with one such object. It
// checks nothing and keeps nothing. Each worker prints, when its last
// connection closes after at least one request, "S <worker> requests=<n>
// calls=<n>". Build: rt.tl lib/mem.tl node/hex.tl sys.tl
// drivers/loadsink.tl. Names ls_.
//
// Every answer is one contiguous write from ls_bodyb: the header is copied
// into the LS_PAD bytes just before the body it heads (the answer bodies,
// "[" E ("," E)*, are built once), and a batch's closing "]" overwrites the
// byte after its last call for the write and is put back after it.

const LS_MAXC = 1023;        // connections per worker (poll takes 1 + LS_MAXC <= 1024 fds)
const LS_RCAP = 16777216;    // request bytes buffered per connection
const LS_POOL = 17163091968; // LS_MAXC * LS_RCAP: every connection's buffer, one mapping
const LS_MAXB = 4096;        // calls answered per batch at most
const LS_PAD = 256;          // header room before the bodies
const LS_BODYN = 524288;     // LS_PAD + "[" + LS_MAXB * (64 + 1) + "]" fits
var ls_ts: [u8; 16];
var ls_sa: [u8; 16];
var ls_fd: [u64; 1024];      // per connection: fd + 1 (0: free), bytes, parse offset
@range(16777216) var ls_n: [u64; 1024];
@range(16777216) var ls_off: [u64; 1024];
var ls_pfd: [u8; 8192];      // pollfds: the listener, then one per connection
var ls_bodyb: [u8; 524288];
@range(64) var ls_el: u64;   // E's length
var ls_e: [u8; 64] = "{\"jsonrpc\":\"2.0\",\"id\":0,\"result\":\"0x0\"}";
var ls_h: [u8; 96] = "HTTP/1.1 200 OK|Content-Type: application/json|Content-Length: ";
var ls_hdr: [u8; 128];       // ls_h with "|" as CRLF, ls_hl bytes
@range(128) var ls_hl: u64;
var ls_cl: [u8; 24] = "content-length:";
var ls_reqs: u64;
var ls_calls: u64;
var ls_k: [u8; 32] = "requests\0calls\0";

fn ls_bad(r: u64) -> u64 {
    return r >= 0xfffffffffffff000;
}

// Decimal argument i: its leading digits (at most 24); halts past 2^64.
fn ls_num(i: u64) -> u64 {
    let n = sys_argv_raw(i);
    let v = 0;
    let k = 0;
    while k < 24 && k < n fuel 24 {
        let c = sys_arg[k];
        if c >= '0' && c <= '9' && v <= 1844674407370955160 {
            v = v * 10 + (c - '0');
        } else if c >= '0' && c <= '9' {
            // the old v * 10 + c - '0' trapped
            rt_fatal(1);
            return 0;
        } else {
            break;
        }
        k = k + 1;
    }
    return v;
}

// The answer bodies ("[" E, then ",E" up to LS_MAXB calls) at LS_PAD in
// ls_bodyb, the header up to its Content-Length value in ls_hdr, and E's
// length in ls_el.
fn ls_init() -> u64 {
    let body = bufaddr(ls_bodyb);
    let el = 0;
    while el < 64 && ls_e[el] != 0 fuel 64 {
        el = el + 1;
    }
    if el <= 64 {
        ls_el = el;
    } else {
        rt_fatal(1);
        return 0;
    }
    let e = ls_el;
    store8(body + LS_PAD, '[');
    let k = 0;
    while k < LS_MAXB fuel LS_MAXB {
        let o = LS_PAD + 1 + k * (e + 1);
        if k > 0 {
            store8(body + o - 1, ',');
        }
        let i = 0;
        while i < e fuel 64 {
            store8(body + o + i, ls_e[i]);
            i = i + 1;
        }
        k = k + 1;
    }
    let w = 0;
    let q = 0;
    while q < 96 && w < 126 && ls_h[q] != 0 fuel 96 {
        if ls_h[q] == '|' {
            ls_hdr[w] = 13;
            ls_hdr[w + 1] = 10;
            w = w + 2;
        } else {
            ls_hdr[w] = ls_h[q];
            w = w + 1;
        }
        q = q + 1;
    }
    if w <= 128 {
        ls_hl = w;
    } else {
        rt_fatal(1);
    }
    return 0;
}

// Byte p of a connection's buffer b (0 past its end).
@span(b, LS_RCAP) fn ls_at(b: u64, p: u64) -> u64 {
    if p < LS_RCAP {
        return load8(b + p);
    }
    return 0;
}

// Whether the bytes at p of b are "content-length:", ignoring case.
@span(b, LS_RCAP) fn ls_ieq(b: u64, p: u64) -> u64 {
    let i = 0;
    while i < 24 && ls_cl[i] != 0 fuel 24 {
        let c = ls_at(b, wadd(p, i));
        if c >= 'A' && c <= 'Z' {
            c = c + 32;
        }
        if c != ls_cl[i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@span(b, LS_RCAP) @pre(to <= LS_RCAP) fn ls_isid(b: u64, i: u64, to: u64) -> u64 {
    if to >= 5 {
        let l = to - 5;
        if i <= l && load8(b + i) == '"' && load8(b + i + 1) == 'i' && load8(b + i + 2) == 'd' && load8(b + i + 3) == '"' && load8(b + i + 4) == ':' {
            return 1;
        }
    }
    return 0;
}

// The "id": keys in b[from..to), eight bytes a step: only words holding a
// '"' are looked at byte by byte.
@span(b, LS_RCAP) @pre(from <= to && to <= LS_RCAP) fn ls_count(b: u64, from: u64, to: u64) -> u64 {
    let m = 0;
    let i = from;
    if to >= 8 {
        let lim = to - 8;
        while i <= lim fuel 1073741824 {
            let v = load64(b + i) ^ 0x2222222222222222;
            let t = wsub(v, 0x0101010101010101) & (v ^ 0xffffffffffffffff) & 0x8080808080808080;
            if t != 0 {
                let j = 0;
                while j < 8 fuel 8 {
                    m = wadd(m, ls_isid(b, i + j, to));
                    j = j + 1;
                }
            }
            i = i + 8;
        }
    }
    let r = 0;
    while i < to && r < 8 fuel 8 {
        m = wadd(m, ls_isid(b, i, to));
        i = i + 1;
        r = r + 1;
    }
    return m;
}

// The answer to a request: one write of the header and body (both inside
// ls_bodyb); 1 when the connection is to be dropped.
fn ls_answer(fd: u64, calls: u64, batch: u64) -> u64 {
    let body = bufaddr(ls_bodyb);
    let el = ls_el;
    let start = LS_PAD + 1;
    let bl = el;                 // body bytes before the closing "]" (if any)
    let tail = 0;
    if batch == 1 {
        let cn = 1;
        if calls >= 1 && calls <= LS_MAXB {
            cn = calls;
        } else if calls > LS_MAXB {
            cn = LS_MAXB;
        }
        start = LS_PAD;
        bl = 1 + el + (cn - 1) * (el + 1);
        tail = 1;
    }
    let cl = bl + tail;
    let c10 = cl / 10;
    let d = 1;
    let nd = 1;
    while d <= c10 && nd < 20 fuel 20 {
        d = d * 10;
        nd = nd + 1;
    }
    let hl = ls_hl;
    if nd > 20 {
        rt_fatal(1);
        return 1;
    }
    let w = hl + nd + 4;
    let hs = start - w;
    let i = 0;
    while i < hl fuel 128 {
        store8(body + hs + i, ls_hdr[i]);
        i = i + 1;
    }
    let o = hs + hl;
    let j = 0;
    while d > 0 && j < nd fuel 20 {
        store8(body + o + j, '0' + (cl / d) % 10);
        d = d / 10;
        j = j + 1;
    }
    let o4 = hs + hl + nd;
    store8(body + o4, 13);
    store8(body + o4 + 1, 10);
    store8(body + o4 + 2, 13);
    store8(body + o4 + 3, 10);
    let te = start + bl;
    let saved = load8(body + te);
    if tail == 1 {
        store8(body + te, ']');
    }
    let total = w + cl;
    let s = mem_sl(body, LS_BODYN, hs, total);
    let k = 0;
    let it = 0;
    let drop = 0;
    while k < total && it < 1073741824 fuel 1073741824 {
        it = it + 1;
        let x = syscall6(1, fd, s + k, total - k, 0, 0, 0);
        if ls_bad(x) || x == 0 || x > total - k {
            drop = 1;
            break;
        }
        k = k + x;
    }
    store8(body + te, saved);
    store8(body + LS_PAD, '[');
    return drop;
}

// Answers every whole request buffered on connection c (its buffer b);
// 1 when the connection is to be dropped.
@span(b, LS_RCAP) @pre(c < LS_MAXC) fn ls_serve(b: u64, c: u64) -> u64 {
    let it = 0;
    while it < 1073741824 fuel 1073741824 {
        it = it + 1;
        let off = ls_off[c];
        let nn = ls_n[c];
        if off >= nn {
            break;
        }
        let he = 0;
        let i = off + 3;
        while i < nn fuel LS_RCAP {
            if load8(b + i) == 10 && load8(b + i - 1) == 13 && load8(b + i - 2) == 10 && load8(b + i - 3) == 13 {
                he = i + 1;
                break;
            }
            i = i + 1;
        }
        if he == 0 || he <= off {
            return 0;
        }
        let hn = he - off;
        if hn > 65536 {
            // the old header loop's fuel ran out
            rt_fatal(1);
            return 1;
        }
        let cl = 0;
        i = 0;
        while i < hn fuel 65536 {
            let p = off + i;
            if ls_at(b, p) == 10 && ls_ieq(b, p + 1) == 1 {
                let j = p + 16;
                let q = 0;
                while q < 16 && ls_at(b, j) == ' ' fuel 16 {
                    j = j + 1;
                    q = q + 1;
                }
                cl = 0;
                q = 0;
                while q < 20 fuel 20 {
                    let ch = ls_at(b, j);
                    if ch < '0' || ch > '9' {
                        break;
                    }
                    if cl <= 1099511627776 {
                        cl = cl * 10 + (ch - '0');
                    }
                    j = j + 1;
                    q = q + 1;
                }
            }
            i = i + 1;
        }
        if cl > 1099511627776 {
            cl = 1099511627776;
        }
        let end = he + cl;
        if end > nn {
            if wsub(end, off) > LS_RCAP {
                return 1;
            }
            return 0;
        }
        let x = he;
        let q = 0;
        while q < 1048576 && x < end && (ls_at(b, x) == ' ' || ls_at(b, x) == 10 || ls_at(b, x) == 13) fuel 1048576 {
            x = x + 1;
            q = q + 1;
        }
        let batch = 0;
        let calls = 1;
        if x < end && ls_at(b, x) == '[' && end <= LS_RCAP && he <= end {
            batch = 1;
            calls = ls_count(b, he, end);
        }
        ls_reqs = wadd(ls_reqs, 1);
        ls_calls = wadd(ls_calls, calls);
        if ls_answer(wsub(ls_fd[c], 1), calls, batch) == 1 {
            return 1;
        }
        if end <= LS_RCAP {
            ls_off[c] = end;
        } else {
            rt_fatal(1);
            return 1;
        }
    }
    ls_off[c] = 0;
    ls_n[c] = 0;
    return 0;
}

@pre(c < LS_MAXC) fn ls_drop(c: u64) -> u64 {
    syscall6(3, wsub(ls_fd[c], 1), 0, 0, 0, 0, 0);
    ls_fd[c] = 0;
    ls_n[c] = 0;
    ls_off[c] = 0;
    return 0;
}

// " <name>=<v>", the name at offset o of ls_k.
@pre(o < 32) fn ls_kv(o: u64, v: u64) -> u64 {
    put(' ');
    let i = 0;
    let p = o;
    while i < 16 && p < 32 && ls_k[p] != 0 fuel 16 {
        put(ls_k[p]);
        p = p + 1;
        i = i + 1;
    }
    put('=');
    put_num(v);
    return 0;
}

fn ls_worker(lfd: u64, wid: u64) -> u64 {
    ls_init();
    let pool = nd_mmap_shared(LS_POOL);
    let pfd = bufaddr(ls_pfd);
    let live = 0;
    let it = 0;
    while it < 4611686018427387904 fuel 4611686018427387904 {
        it = it + 1;
        store64(pfd, lfd | (1 << 32));
        let c = 0;
        while c < LS_MAXC fuel LS_MAXC {
            if ls_fd[c] != 0 {
                store64(pfd + (c + 1) * 8, wsub(ls_fd[c], 1) | (1 << 32));
            } else {
                store64(pfd + (c + 1) * 8, 0xffffffff);
            }
            c = c + 1;
        }
        let r = syscall6(7, pfd, LS_MAXC + 1, 1000, 0, 0, 0);
        if ls_bad(r) {
            r = 0;
        }
        if r > 0 && ((load64(pfd) >> 48) & 65535) != 0 {
            // accept4 on the nonblocking listener: another worker may have it
            let fd = syscall6(288, lfd, 0, 0, 0, 0, 0);
            if fd < 0xfffffffffffff000 {
                c = 0;
                while c < LS_MAXC && ls_fd[c] != 0 fuel LS_MAXC {
                    c = c + 1;
                }
                if c >= LS_MAXC {
                    syscall6(3, fd, 0, 0, 0, 0, 0);
                } else {
                    store64(bufaddr(ls_ts), 1);
                    syscall6(54, fd, 6, 1, bufaddr(ls_ts), 4, 0);
                    ls_fd[c] = fd + 1;
                    ls_n[c] = 0;
                    ls_off[c] = 0;
                    live = wadd(live, 1);
                }
            }
        }
        c = 0;
        while c < LS_MAXC && r > 0 fuel LS_MAXC {
            if ls_fd[c] != 0 && ((load64(pfd + (c + 1) * 8) >> 48) & 65535) != 0 {
                let b = mem_sl(pool, LS_POOL, c * LS_RCAP, LS_RCAP);
                let n0 = ls_n[c];
                let o0 = ls_off[c];
                if n0 == LS_RCAP && o0 > 0 {
                    let i = 0;
                    let m = LS_RCAP - o0;
                    while i < m fuel LS_RCAP {
                        let p = o0 + i;
                        if p < LS_RCAP {
                            store8(b + i, load8(b + p));
                        }
                        i = i + 1;
                    }
                    ls_n[c] = m;
                    ls_off[c] = 0;
                }
                let nn = ls_n[c];
                let k = syscall6(0, wsub(ls_fd[c], 1), b + nn, LS_RCAP - nn, 0, 0, 0);
                let drop = 0;
                if k >= 0xfffffffffffff000 || k == 0 || k > LS_RCAP {
                    drop = 1;
                } else {
                    let n2 = nn + k;
                    if n2 <= LS_RCAP {
                        ls_n[c] = n2;
                        drop = ls_serve(b, c);
                    } else {
                        drop = 1;
                    }
                }
                if drop == 1 {
                    ls_drop(c);
                    live = wsub(live, 1);
                    if live == 0 && ls_reqs > 0 {
                        put('S');
                        put(' ');
                        put_num(wid);
                        ls_kv(0, ls_reqs);
                        ls_kv(9, ls_calls);
                        put(10);
                        flush();
                        ls_reqs = 0;
                        ls_calls = 0;
                    }
                }
            }
            c = c + 1;
        }
    }
    return 0;
}

fn main() -> u64 {
    if argc() < 2 {
        exit(1);
    }
    let port = ls_num(1);
    let workers = 2;
    if argc() > 2 {
        workers = ls_num(2);
    }
    if port == 0 || port > 65535 || workers == 0 || workers > 256 {
        exit(1);
    }
    // a nonblocking listener (SOCK_STREAM | SOCK_NONBLOCK), SO_REUSEADDR
    let lfd = syscall6(41, 2, 1 | 2048, 0, 0, 0, 0);
    if ls_bad(lfd) {
        exit(2);
    }
    store64(bufaddr(ls_ts), 1);
    syscall6(54, lfd, 1, 2, bufaddr(ls_ts), 4, 0);
    ls_sa[0] = 2;
    ls_sa[2] = (port >> 8) & 255;
    ls_sa[3] = port & 255;
    ls_sa[4] = 127;
    ls_sa[7] = 1;
    if ls_bad(syscall6(49, lfd, bufaddr(ls_sa), 16, 0, 0, 0)) {
        exit(2);
    }
    if ls_bad(syscall6(50, lfd, 4096, 0, 0, 0, 0)) {
        exit(2);
    }
    let w = 1;
    while w < workers fuel 256 {
        if syscall6(57, 0, 0, 0, 0, 0, 0) == 0 {
            ls_worker(lfd, w);
            exit(0);
        }
        w = w + 1;
    }
    ls_worker(lfd, 0);
    return 0;
}
