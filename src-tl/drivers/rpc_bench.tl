// A closed-loop JSON-RPC load generator for scripts/node-rpc/bench.sh:
// rpc_bench <port> <connections> <requests> [<close>] reads lines
// "<tag> <JSON-RPC body>" from stdin and keeps <connections> HTTP/1.1
// requests in flight against 127.0.0.1:<port> until <requests> have been
// answered, taking the lines in order and wrapping round. A connection is
// kept alive unless the server answers Connection: close (or <close> is 1,
// a new connection per request). Each request's latency runs from its
// first byte written to its whole response read; at the end it prints per
// tag "L <tag> <n> <errors> <p50 us> <p90 us> <p99 us> <max us>" (an error:
// a non-200 status, a dropped connection or a body without a top-level
// "result"), sorted by first appearance, then "T <requests> <ms> <req/s>".
// With <dump> 1 (a fifth argument) it prints each response's body on a
// line as it completes instead (in request order with one connection):
// tests/node/rpc checks the read workers' answers this way.
// rpc_bench ws <port> <seconds> measures newHeads delivery instead: it
// upgrades a connection to 127.0.0.1:<port> to a WebSocket (RFC 6455: GET /
// with a fixed Sec-WebSocket-Key), sends eth_subscribe newHeads in a masked
// text frame and reads frames for <seconds> seconds (7-, 16- and 64-bit
// payload lengths; a ping gets a masked pong; a close ends it; other frames
// are skipped). Each eth_subscription notification prints
// "N <block number> <recv unix ms> <block time ms>": recv from the realtime
// clock when the read that completed the frame returned, block time the
// header's timestampMillis, else its timestamp * 1000 (scripts/node-rpc/
// bench.sh subtracts them). Exits 2 when it cannot connect or upgrade.
// Build: rt.tl lib/mem.tl node/hex.tl sys.tl drivers/rpc_bench.tl. Names
// rb_.
//
// Request lines and tags are offsets into src (rt.tl's stdin buffer); each
// connection's response buffer is RB_CAP bytes of one shared mapping (pool)
// and the latency samples one mapping (smp), both held by rb_run and passed
// down as spans; the request and WebSocket buffers are globals.

const RB_MAXL = 65536;       // request lines
const RB_MAXT = 128;         // tags
const RB_MAXC = 512;         // connections
const RB_CAP = 33554432;     // response bytes per connection
const RB_SMAX = 1099511627776;   // requests at most (2^40: 8 TiB of samples)
const RB_HALT = 70;          // exit code where an overflow or fuel trap was
const RB_U64 = 18446744073709551615;
var rb_sa: [u8; 16];
var rb_ts: [u8; 16];
@range(16777216) var rb_ls: [u64; 65536];   // per line: body start, body end (offsets in src), tag
@range(16777216) var rb_le: [u64; 65536];
@range(127) var rb_lt: [u64; 65536];
@capacity(RB_MAXL, fatal) var rb_nl: u64;
@range(16777216) var rb_ts0: [u64; 128];    // tag name start, end (offsets in src)
@range(16777216) var rb_te0: [u64; 128];
@capacity(RB_MAXT, fatal) var rb_nt: u64;
var rb_fd: [u64; 512];       // per connection: fd + 1 (0: none), start ns, line, bytes read
var rb_t0: [u64; 512];
@range(65535) var rb_ln: [u64; 512];
@range(33554432) var rb_n: [u64; 512];
var rb_busy: [u64; 512];
var rb_pfd: [u8; 4096];      // pollfds, one per connection
var rb_req: [u8; 33554432];  // request bytes
@range(1099511627776) var rb_ns: u64;   // samples (tag << 40 | ns) taken
var rb_err: [u64; 128];
var rb_close: u64;
var rb_dump: u64;
var rb_port: u64;
var rb_next: u64;
var rb_hd1: [u8; 192] = "POST / HTTP/1.1|Host: 127.0.0.1|Content-Type: application/json|Content-Length: ";
var rb_cl: [u8; 24] = "content-length:";
var rb_cc: [u8; 24] = "connection: close";
var rb_res: [u8; 16] = "\"result\"";

fn rb_bad(r: u64) -> u64 {
    return r >= 0xfffffffffffff000;
}

// Byte p of src (0 past it).
fn rb_at(p: u64) -> u64 {
    if p < MAX_SRC {
        return src[p];
    }
    return 0;
}

// Byte p of a response buffer b (0 past it).
@span(b, RB_CAP) fn rb_bat(b: u64, p: u64) -> u64 {
    if p < RB_CAP {
        return load8(b + p);
    }
    return 0;
}

// Word i of the samples a (an bytes); halts outside them.
@span(a, an) fn rb_ldw(a: u64, an: u64, i: u64) -> u64 {
    if i < RB_SMAX {
        let w = mem_sl(a, an, i * 8, 8);
        return load64(w);
    }
    rt_fatal(RB_HALT);
    return 0;
}

@span(a, an) fn rb_stw(a: u64, an: u64, i: u64, v: u64) -> u64 {
    if i < RB_SMAX {
        let w = mem_sl(a, an, i * 8, 8);
        store64(w, v);
        return 0;
    }
    rt_fatal(RB_HALT);
    return 0;
}

fn rb_now() -> u64 {
    let ts = bufaddr(rb_ts);
    syscall6(228, 1, ts, 0, 0, 0, 0);
    let s = load64(ts);
    let ns = load64(ts + 8);
    if s <= 18446744072 && ns < 1000000000 {
        return s * 1000000000 + ns;
    }
    rt_fatal(RB_HALT);
    return 0;
}

// Decimal argument i: its leading digits (at most 24); halts past 2^64.
fn rb_num(i: u64) -> u64 {
    let n = sys_argv_raw(i);
    let v = 0;
    let k = 0;
    while k < 24 && k < n fuel 24 {
        let c = sys_arg[k];
        if c < '0' || c > '9' {
            break;
        }
        // the old v * 10 + c - '0' trapped past 2^64 - 1
        let lim = (RB_U64 - c) / 10;
        if v > lim {
            rt_fatal(RB_HALT);
            return 0;
        }
        v = wadd(wmul(v, 10), c - '0');
        k = k + 1;
    }
    return v;
}

// The tag of the name src[s..e), added when new.
fn rb_tag(s: u64, e: u64) -> u64 {
    if s > e || e > MAX_SRC {
        rt_fatal(RB_HALT);
        return 0;
    }
    let ln = e - s;
    let t = 0;
    while t < rb_nt fuel RB_MAXT {
        let ts = rb_ts0[t];
        if wsub(rb_te0[t], ts) == ln {
            let i = 0;
            while i < ln && i < 256 && rb_at(ts + i) == rb_at(s + i) fuel 256 {
                i = i + 1;
            }
            if i == ln {
                return t;
            }
        }
        t = t + 1;
    }
    let k = rb_nt;
    if k < RB_MAXT {
        rb_ts0[k] = s;
        rb_te0[k] = e;
        rb_nt = k + 1;
        return k;
    }
    exit(4);
    return 0;
}

const RB_LINES_FUEL = 16777217;     // MAX_SRC + 1: i runs to len itself
fn rb_lines() -> u64 {
    read_all();
    let n = len;
    let s = 0;
    let i = 0;
    while i <= n fuel RB_LINES_FUEL {
        if i == n || rb_at(i) == 10 {
            let sp = s;
            let q = 0;
            while q < 256 && sp < i && rb_at(sp) != ' ' fuel 256 {
                sp = sp + 1;
                q = q + 1;
            }
            if q == 256 && sp < i && rb_at(sp) != ' ' {
                // the old loop's fuel ran out
                rt_fatal(RB_HALT);
            }
            if sp > s && sp < i && i - sp > 1 {
                let k = rb_nl;
                if k < RB_MAXL {
                    let tg = rb_tag(s, sp);
                    if tg < RB_MAXT {
                        rb_lt[k] = tg;
                    }
                    rb_ls[k] = sp + 1;
                    rb_le[k] = i;
                    rb_nl = k + 1;
                } else {
                    exit(4);
                }
            }
            s = i + 1;
        }
        i = i + 1;
    }
    return rb_nl;
}

fn rb_connect() -> u64 {
    let fd = syscall6(41, 2, 1, 0, 0, 0, 0);
    if rb_bad(fd) {
        exit(2);
    }
    // TCP_NODELAY
    store64(bufaddr(rb_ts), 1);
    syscall6(54, fd, 6, 1, bufaddr(rb_ts), 4, 0);
    if rb_bad(syscall6(42, fd, bufaddr(rb_sa), 16, 0, 0, 0)) {
        exit(2);
    }
    return fd;
}

// The literal at s ('|' as CRLF) into rb_req from offset o; the offset after.
@span(s, 192) fn rb_put_lit(o: u64, s: u64) -> u64 {
    let i = 0;
    while i < 192 && load8(s + i) != 0 fuel 256 {
        if o >= 1024 {
            rt_fatal(RB_HALT);
            return o;
        }
        if load8(s + i) == '|' {
            rb_req[o] = 13;
            rb_req[o + 1] = 10;
            o = o + 2;
        } else {
            rb_req[o] = load8(s + i);
            o = o + 1;
        }
        i = i + 1;
    }
    return o;
}

// Starts the next line's request on connection c.
@pre(c < RB_MAXC) fn rb_start(c: u64) -> u64 {
    let nl = rb_nl;
    if nl == 0 {
        rt_fatal(RB_HALT);
        return 0;
    }
    let l = rb_next % nl;
    rb_next = wadd(rb_next, 1);
    if rb_fd[c] == 0 {
        rb_fd[c] = wadd(rb_connect(), 1);
    }
    let s = rb_ls[l];
    let e = rb_le[l];
    if s > e {
        rt_fatal(RB_HALT);
        return 0;
    }
    let bn = e - s;
    let o = rb_put_lit(0, bufaddr(rb_hd1));
    if o > 512 {
        rt_fatal(RB_HALT);
        return 0;
    }
    // the length in decimal
    let b10 = bn / 10;
    let d = 1;
    let nd = 1;
    while d <= b10 && nd < 20 fuel 20 {
        d = d * 10;
        nd = nd + 1;
    }
    let j = 0;
    while d > 0 && j < nd fuel 20 {
        rb_req[o + j] = '0' + (bn / d) % 10;
        d = d / 10;
        j = j + 1;
    }
    let o2 = o + nd;
    rb_req[o2] = 13;
    rb_req[o2 + 1] = 10;
    rb_req[o2 + 2] = 13;
    rb_req[o2 + 3] = 10;
    let o3 = o2 + 4;
    let rq = bufaddr(rb_req);
    let dst = mem_sl(rq, RB_CAP, o3, bn);
    let from = mem_sl(bufaddr(src), MAX_SRC, s, bn);
    hd_copy(dst, from, bn);
    let ol = o3 + bn;
    rb_ln[c] = l;
    rb_n[c] = 0;
    rb_busy[c] = 1;
    rb_t0[c] = rb_now();
    let k = 0;
    let it = 0;
    while k < ol && it < 1048576 fuel 1048576 {
        it = it + 1;
        let rem = ol - k;
        let r = syscall6(1, wsub(rb_fd[c], 1), rq + k, ol - k, 0, 0, 0);
        if r >= 0xfffffffffffff000 || r == 0 {
            // a kept connection the server closed: once more on a new one
            syscall6(3, wsub(rb_fd[c], 1), 0, 0, 0, 0, 0);
            rb_fd[c] = wadd(rb_connect(), 1);
            k = 0;
            rb_t0[c] = rb_now();
        } else if r <= rem {
            k = k + r;
        } else {
            rt_fatal(RB_HALT);
            return 0;
        }
    }
    if k < ol {
        // the old loop's fuel ran out
        rt_fatal(RB_HALT);
    }
    return 0;
}

// Whether the bytes at p of b match the literal s, ignoring case.
@span(b, RB_CAP, s, 24) fn rb_ieq(b: u64, p: u64, s: u64) -> u64 {
    let i = 0;
    while i < 24 && load8(s + i) != 0 fuel 24 {
        let c = rb_bat(b, wadd(p, i));
        if c >= 'A' && c <= 'Z' {
            c = c + 32;
        }
        if c != load8(s + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@span(smp, sb) @pre(c < RB_MAXC) fn rb_record(smp: u64, sb: u64, c: u64, ok: u64) -> u64 {
    let t = rb_lt[rb_ln[c]];
    let ns = wsub(rb_now(), rb_t0[c]);
    if ns >= (1 << 40) {
        ns = (1 << 40) - 1;
    }
    let k = rb_ns;
    if k < RB_SMAX {
        rb_stw(smp, sb, k, (t << 40) | ns);
        rb_ns = k + 1;
    } else {
        rt_fatal(RB_HALT);
    }
    if ok == 0 {
        rb_err[t] = wadd(rb_err[t], 1);
    }
    return 0;
}

// Whether connection c's response (in b) is whole: 0 no, 1 ok, 2 an error.
// eof: the server closed it.
@span(b, RB_CAP) @pre(c < RB_MAXC && eof <= 1) fn rb_done(b: u64, c: u64, eof: u64) -> u64 {
    let n = rb_n[c];
    let he = 0;
    let i = 3;
    while i < n fuel RB_CAP {
        if load8(b + i) == 10 && load8(b + i - 1) == 13 && load8(b + i - 2) == 10 && load8(b + i - 3) == 13 {
            he = i + 1;
            break;
        }
        i = i + 1;
    }
    if he == 0 {
        return 2 * eof;
    }
    if he > 65536 {
        // the old header loop's fuel ran out
        rt_fatal(RB_HALT);
        return 2;
    }
    let cl = RB_U64;
    let cc = 0;
    i = 0;
    while i < he && i < 65536 fuel 65536 {
        if load8(b + i) == 10 {
            if rb_ieq(b, i + 1, bufaddr(rb_cl)) == 1 {
                let j = i + 16;
                let q = 0;
                while q < 16 && rb_bat(b, j) == ' ' fuel 16 {
                    j = j + 1;
                    q = q + 1;
                }
                if rb_bat(b, j) == ' ' {
                    rt_fatal(RB_HALT);
                    return 2;
                }
                cl = 0;
                q = 0;
                while q < 20 fuel 20 {
                    let ch = rb_bat(b, j);
                    if ch < '0' || ch > '9' {
                        break;
                    }
                    // the old cl * 10 + ch - '0' trapped past 2^64 - 1
                    let lim = (RB_U64 - ch) / 10;
                    if cl > lim {
                        rt_fatal(RB_HALT);
                        return 2;
                    }
                    cl = wadd(wmul(cl, 10), ch - '0');
                    j = j + 1;
                    q = q + 1;
                }
                let ch2 = rb_bat(b, j);
                if q == 20 && ch2 >= '0' && ch2 <= '9' {
                    rt_fatal(RB_HALT);
                    return 2;
                }
            }
            if rb_ieq(b, i + 1, bufaddr(rb_cc)) == 1 {
                cc = 1;
            }
        }
        i = i + 1;
    }
    if cl == RB_U64 {
        if eof == 0 {
            return 0;
        }
        cl = wsub(n, he);
    }
    if cl > RB_U64 - he {
        // the old he + cl trapped
        rt_fatal(RB_HALT);
        return 2;
    }
    let lim = wadd(he, cl);
    if lim <= n {
        if cc == 1 || rb_close == 1 {
            syscall6(3, wsub(rb_fd[c], 1), 0, 0, 0, 0, 0);
            rb_fd[c] = 0;
        }
        if rb_dump == 1 {
            i = he;
            while i < lim fuel RB_CAP {
                put(load8(b + i));
                i = i + 1;
            }
            put(10);
        }
        // status 200 and "result" before any other key of the body's object
        if load8(b + 9) != '2' || load8(b + 10) != '0' || load8(b + 11) != '0' {
            return 2;
        }
        let l2 = he + 64;
        if l2 > n {
            l2 = n;
        }
        let q = 0;
        while q < 64 fuel 64 {
            let p = he + q;
            if p + 8 > l2 {
                break;
            }
            let k = 0;
            while k < 8 && rb_bat(b, p + k) == rb_res[k] fuel 8 {
                k = k + 1;
            }
            if k == 8 {
                return 1;
            }
            q = q + 1;
        }
        return 2;
    }
    return 2 * eof;
}

@span(a, an) @pre(n <= 1073741825) fn rb_sift(a: u64, an: u64, i: u64, n: u64) -> u64 {
    let d = 0;
    while d < 64 && i < n fuel 64 {
        d = d + 1;
        let c = 2 * i + 1;
        if c >= n {
            return 0;
        }
        let vc = rb_ldw(a, an, c);
        if c + 1 < n {
            let v1 = rb_ldw(a, an, c + 1);
            if v1 > vc {
                c = c + 1;
                vc = v1;
            }
        }
        let t = rb_ldw(a, an, i);
        if t >= vc {
            return 0;
        }
        rb_stw(a, an, i, vc);
        rb_stw(a, an, c, t);
        i = c;
    }
    return 0;
}

@span(a, an) @pre(n <= 1073741825) fn rb_sort(a: u64, an: u64, n: u64) -> u64 {
    let h = n / 2;
    let k = 0;
    while k < h fuel 1073741824 {
        let i = h - k;
        k = k + 1;
        rb_sift(a, an, wsub(i, 1), n);
    }
    k = 1;
    while k < n fuel 1073741824 {
        let e = n - k;
        let t = rb_ldw(a, an, 0);
        rb_stw(a, an, 0, rb_ldw(a, an, e));
        rb_stw(a, an, e, t);
        rb_sift(a, an, 0, e);
        k = k + 1;
    }
    return 0;
}

fn rb_us(v: u64) -> u64 {
    // microseconds with one decimal
    let x = (v & ((1 << 40) - 1)) / 100;
    put_num(x / 10);
    put('.');
    put_num(x % 10);
    return 0;
}

// ---- ws mode -----------------------------------------------------------------

var rb_wsup: [u8; 192] = "GET / HTTP/1.1|Host: 127.0.0.1|Upgrade: websocket|Connection: Upgrade|Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==|Sec-WebSocket-Version: 13||";
var rb_wssub: [u8; 96] = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_subscribe\",\"params\":[\"newHeads\"]}";
var rb_kno: [u8; 32] = "\"eth_subscription\"";
var rb_knum: [u8; 32] = "\"number\":\"0x";
var rb_kms: [u8; 32] = "\"timestampMillis\":\"0x";
var rb_kts: [u8; 32] = "\"timestamp\":\"0x";
var rb_win: [u8; 33554432];  // socket bytes not yet parsed: rb_win[0..rb_wn]
@range(33554432) var rb_wn: u64;
var rb_mk: [u8; 8];          // a frame's mask

// Byte p of rb_win (0 past it).
fn rb_wat(p: u64) -> u64 {
    if p < RB_CAP {
        return rb_win[p];
    }
    return 0;
}

fn rb_wall() -> u64 {
    // unix ms, CLOCK_REALTIME
    let ts = bufaddr(rb_ts);
    syscall6(228, 0, ts, 0, 0, 0, 0);
    let s = load64(ts);
    if s < 9007199254740992 {
        return s * 1000 + load64(ts + 8) / 1000000;
    }
    rt_fatal(RB_HALT);
    return 0;
}

// The first n bytes of rb_req to fd.
fn rb_wr(fd: u64, n: u64) -> u64 {
    if n > RB_CAP {
        rt_fatal(RB_HALT);
        return 0;
    }
    let rq = bufaddr(rb_req);
    let k = 0;
    let it = 0;
    while k < n && it < 1048576 fuel 1048576 {
        it = it + 1;
        let r = syscall6(1, fd, rq + k, n - k, 0, 0, 0);
        if r >= 0xfffffffffffff000 || r == 0 {
            exit(2);
        }
        if r <= n - k {
            k = k + r;
        } else {
            rt_fatal(RB_HALT);
            return 0;
        }
    }
    if k < n {
        // the old loop's fuel ran out
        rt_fatal(RB_HALT);
    }
    return 0;
}

// A masked frame of opcode op with the n bytes at p (rb_req holds it).
@span(p, n) @pre(op <= 15) fn rb_wsend(fd: u64, op: u64, p: u64, n: u64) -> u64 {
    rb_req[0] = 128 + op;
    let o = 2;
    if n < 126 {
        rb_req[1] = 128 + n;
    } else {
        rb_req[1] = 254;
        rb_req[2] = (n >> 8) & 255;
        rb_req[3] = n & 255;
        o = 4;
    }
    let i = 0;
    while i < 4 fuel 4 {
        rb_req[o + i] = 0x37 + i * 16;
        i = i + 1;
    }
    i = 0;
    while i < n && i < 65535 fuel 65536 {
        rb_req[o + 4 + i] = (load8(p + i) ^ (0x37 + (i % 4) * 16)) & 255;
        i = i + 1;
    }
    return rb_wr(fd, o + 4 + i);
}

// The offset just after literal s in rb_win[p..e), or 0.
@span(s, 32) fn rb_find(p: u64, e: u64, s: u64) -> u64 {
    let n = 0;
    while n < 32 && load8(s + n) != 0 fuel 64 {
        n = n + 1;
    }
    if n >= 1 && e >= n && e <= RB_CAP {
        let lim = e - n;
        while p <= lim fuel RB_CAP {
            let k = 0;
            while k < n && rb_wat(p + k) == load8(s + k) fuel 64 {
                k = k + 1;
            }
            if k == n {
                return p + n;
            }
            p = p + 1;
        }
    }
    return 0;
}

// The hex digits at offset p of rb_win.
fn rb_hex(p: u64) -> u64 {
    let v = 0;
    let q = 0;
    while q < 17 fuel 17 {
        let c = rb_wat(wadd(p, q));
        let dv = 16;
        if c >= '0' && c <= '9' {
            dv = c - '0';
        } else if c >= 'a' && c <= 'f' {
            dv = c - 'a' + 10;
        } else if c >= 'A' && c <= 'F' {
            dv = c - 'A' + 10;
        }
        if dv == 16 {
            return v;
        }
        // the old v * 16 + c - ... trapped past 2^64 - 1
        let lim = (RB_U64 - c) / 16;
        if v > lim {
            rt_fatal(RB_HALT);
            return 0;
        }
        v = wadd(wmul(v, 16), dv);
        q = q + 1;
    }
    // the old loop's fuel ran out
    rt_fatal(RB_HALT);
    return v;
}

// One text message rb_win[p..e) received at unix ms t.
fn rb_wnote(p: u64, e: u64, t: u64) -> u64 {
    if rb_find(p, e, bufaddr(rb_kno)) == 0 {
        return 0;
    }
    let a = rb_find(p, e, bufaddr(rb_knum));
    if a == 0 {
        return 0;
    }
    let bt = 0;
    let m = rb_find(p, e, bufaddr(rb_kms));
    if m != 0 {
        bt = rb_hex(m);
    } else {
        let s = rb_find(p, e, bufaddr(rb_kts));
        if s != 0 {
            let x = rb_hex(s);
            if x <= 18446744073709551 {
                bt = x * 1000;
            } else {
                rt_fatal(RB_HALT);
            }
        }
    }
    put('N');
    put(' ');
    put_num(rb_hex(a));
    put(' ');
    put_num(t);
    put(' ');
    put_num(bt);
    put(10);
    flush();
    return 0;
}

// Drops the first o bytes of rb_win.
fn rb_wshift(o: u64) -> u64 {
    let wn = rb_wn;
    if o > wn {
        rt_fatal(RB_HALT);
        return 0;
    }
    let rest = wn - o;
    let w = bufaddr(rb_win);
    let dst = mem_sl(w, RB_CAP, 0, rest);
    let from = mem_sl(w, RB_CAP, o, rest);
    let i = 0;
    while i < rest fuel RB_CAP {
        store8(dst + i, load8(from + i));
        i = i + 1;
    }
    rb_wn = rest;
    return 0;
}

// Parses the whole frames in rb_win (received at unix ms t), keeping a
// partial one; 1 after a close frame.
fn rb_wframes(fd: u64, t: u64) -> u64 {
    let wn = rb_wn;
    let o = 0;
    let it = 0;
    while it < 1073741824 && o <= wn && wn - o >= 2 fuel 1073741824 {
        it = it + 1;
        let op = rb_wat(o) & 15;
        let b1 = rb_wat(o + 1);
        let n = b1 & 127;
        let h = 2;
        let part = 0;
        if n == 126 {
            if o + 4 > wn {
                part = 1;
            } else {
                n = (rb_wat(o + 2) << 8) | rb_wat(o + 3);
                h = 4;
            }
        } else if n == 127 {
            if o + 10 > wn {
                part = 1;
            } else {
                n = 0;
                let i = 0;
                while i < 8 fuel 8 {
                    n = (n << 8) | rb_wat(o + 2 + i);
                    i = i + 1;
                }
                h = 10;
            }
        }
        if part == 1 {
            break;
        }
        let hm = 0;
        let mk = o + h;
        if (b1 & 128) != 0 {
            hm = 1;
            h = h + 4;
        }
        if n > RB_CAP - 16 {
            exit(3);
            return 0;
        }
        let ln = n;
        let fe = o + h + ln;
        if fe > wn {
            break;
        }
        let pl = mem_sl(bufaddr(rb_win), RB_CAP, o + h, ln);
        if hm == 1 {
            let j = 0;
            while j < 4 fuel 4 {
                rb_mk[j] = rb_wat(mk + j);
                j = j + 1;
            }
            let i = 0;
            while i < ln fuel RB_CAP {
                store8(pl + i, (load8(pl + i) ^ rb_mk[i % 4]) & 255);
                i = i + 1;
            }
        }
        if op == 1 {
            rb_wnote(o + h, fe, t);
        } else if op == 9 {
            rb_wsend(fd, 10, pl, ln);
        } else if op == 8 {
            return 1;
        }
        o = fe;
    }
    rb_wshift(o);
    return 0;
}

// Reads what fd has into rb_win; 1 when it is closed or failed.
fn rb_wread(fd: u64) -> u64 {
    let w = bufaddr(rb_win);
    let wn = rb_wn;
    let k = syscall6(0, fd, w + wn, RB_CAP - wn, 0, 0, 0);
    if k >= 0xfffffffffffff000 || k == 0 {
        return 1;
    }
    if k > RB_CAP {
        rt_fatal(RB_HALT);
        return 1;
    }
    let n2 = wn + k;
    if n2 <= RB_CAP {
        rb_wn = n2;
    } else {
        rt_fatal(RB_HALT);
    }
    return 0;
}

fn rb_ws() -> u64 {
    let secs = rb_num(3);
    let fd = rb_connect();
    let o = rb_put_lit(0, bufaddr(rb_wsup));
    rb_wr(fd, o);
    let now0 = rb_now();
    let end = 0;
    if secs <= 18446744073 {
        let x = secs * 1000000000;
        if x <= RB_U64 - now0 {
            end = wadd(now0, x);
        } else {
            rt_fatal(RB_HALT);
        }
    } else {
        rt_fatal(RB_HALT);
    }
    let ts = bufaddr(rb_ts);
    // the 101 head
    let he = 0;
    let it = 0;
    while he == 0 && it < 1048576 fuel 1048576 {
        it = it + 1;
        store64(ts, fd | (1 << 32));
        let r = syscall6(7, ts, 1, 20000, 0, 0, 0);
        if rb_bad(r) || r == 0 {
            exit(2);
        }
        if rb_wread(fd) == 1 {
            exit(2);
        }
        let wn = rb_wn;
        let i = 3;
        while i < wn fuel RB_CAP {
            if rb_win[i] == 10 && rb_win[i - 1] == 13 && rb_win[i - 2] == 10 && rb_win[i - 3] == 13 {
                he = i + 1;
                break;
            }
            i = i + 1;
        }
    }
    if he == 0 {
        // the old loop's fuel ran out
        rt_fatal(RB_HALT);
        return 0;
    }
    if rb_wn < 12 || rb_win[9] != '1' || rb_win[10] != '0' || rb_win[11] != '1' {
        exit(2);
    }
    rb_wshift(he);
    let n = 0;
    while n < 96 && rb_wssub[n] != 0 fuel 96 {
        n = n + 1;
    }
    let sn = n;
    let sub = mem_sl(bufaddr(rb_wssub), 96, 0, sn);
    rb_wsend(fd, 1, sub, sn);
    if rb_wframes(fd, rb_wall()) == 1 {
        return 0;
    }
    let done = 0;
    it = 0;
    while done == 0 && it < 1073741824 fuel 1073741824 {
        it = it + 1;
        let now = rb_now();
        if now < end {
            let ms = (end - now) / 1000000 + 1;
            store64(ts, fd | (1 << 32));
            let r = syscall6(7, ts, 1, ms, 0, 0, 0);
            if rb_bad(r) {
                exit(3);
            }
            if r > 0 {
                if rb_wn == RB_CAP {
                    exit(3);
                }
                let wn = rb_wn;
                let w = bufaddr(rb_win);
                let k = syscall6(0, fd, w + wn, RB_CAP - wn, 0, 0, 0);
                let t = rb_wall();
                if k >= 0xfffffffffffff000 || k == 0 {
                    done = 1;
                } else if k <= RB_CAP {
                    let n2 = wn + k;
                    if n2 <= RB_CAP {
                        rb_wn = n2;
                    } else {
                        rt_fatal(RB_HALT);
                    }
                    if rb_wframes(fd, t) == 1 {
                        done = 1;
                    }
                } else {
                    rt_fatal(RB_HALT);
                }
            }
        } else {
            done = 1;
        }
    }
    if done == 0 {
        // the old loop's fuel ran out
        rt_fatal(RB_HALT);
    }
    syscall6(3, fd, 0, 0, 0, 0, 0);
    flush();
    return 0;
}

// The samples' bytes for total requests.
fn rb_sbytes(total: u64) -> u64 {
    if total <= RB_SMAX {
        return total * 8 + 8;
    }
    rt_fatal(RB_HALT);
    return 8;
}

// The closed loop of conns connections until total requests are answered.
@pre(conns >= 1 && conns <= RB_MAXC) fn rb_run(conns: u64, total: u64) -> u64 {
    let sb = rb_sbytes(total);
    let smp = nd_mmap(sb);
    if rb_lines() == 0 {
        exit(1);
    }
    let pn = conns * RB_CAP;
    let pool = nd_mmap_shared(pn);
    let t0 = rb_now();
    let started = 0;
    let c = 0;
    while c < conns && started < total fuel RB_MAXC {
        rb_start(c);
        started = started + 1;
        c = c + 1;
    }
    let live = c;
    let pfd = bufaddr(rb_pfd);
    let it = 0;
    while rb_ns < total && it < 1073741824 fuel 1073741824 {
        it = it + 1;
        c = 0;
        while c < live && c < RB_MAXC fuel RB_MAXC {
            if rb_busy[c] == 1 {
                store64(pfd + c * 8, wsub(rb_fd[c], 1) | (1 << 32));
            } else {
                store64(pfd + c * 8, 0xffffffff);
            }
            c = c + 1;
        }
        let r = syscall6(7, pfd, live, 30000, 0, 0, 0);
        if rb_bad(r) || r == 0 {
            exit(3);
        }
        c = 0;
        while c < live && c < RB_MAXC fuel RB_MAXC {
            if ((load64(pfd + c * 8) >> 48) & 65535) != 0 && rb_busy[c] == 1 {
                let b = mem_sl(pool, pn, c * RB_CAP, RB_CAP);
                let n0 = rb_n[c];
                let k = syscall6(0, wsub(rb_fd[c], 1), b + n0, RB_CAP - n0, 0, 0, 0);
                let eof = 0;
                if k >= 0xfffffffffffff000 || k == 0 {
                    eof = 1;
                } else if k <= RB_CAP {
                    let n2 = n0 + k;
                    if n2 <= RB_CAP {
                        rb_n[c] = n2;
                    } else {
                        rt_fatal(RB_HALT);
                    }
                } else {
                    rt_fatal(RB_HALT);
                }
                let d = rb_done(b, c, eof);
                if d == 0 && eof == 1 {
                    d = 2;
                }
                if d != 0 {
                    if eof == 1 && rb_fd[c] != 0 {
                        syscall6(3, wsub(rb_fd[c], 1), 0, 0, 0, 0, 0);
                        rb_fd[c] = 0;
                    }
                    rb_record(smp, sb, c, d == 1);
                    rb_busy[c] = 0;
                    if started < total {
                        rb_start(c);
                        started = started + 1;
                    }
                }
            }
            c = c + 1;
        }
    }
    if rb_ns < total {
        // the old loop's fuel ran out
        rt_fatal(RB_HALT);
    }
    if rb_dump == 1 {
        flush();
        return 0;
    }
    let ms = wsub(rb_now(), t0) / 1000000;
    let ns = rb_ns;
    if ns > 1073741825 {
        // the old sort's fuel ran out
        rt_fatal(RB_HALT);
        return 0;
    }
    rb_report(smp, sb, ns, ms);
    return 0;
}

// The L lines and the T line.
@span(smp, sb) @pre(ns <= 1073741825) fn rb_report(smp: u64, sb: u64, ns: u64, ms: u64) -> u64 {
    rb_sort(smp, sb, ns);
    let t = 0;
    let s = 0;
    while t < rb_nt fuel RB_MAXT {
        let e = s;
        let q = 0;
        while q < 1073741824 && e < ns && (rb_ldw(smp, sb, e) >> 40) == t fuel 1073741824 {
            e = e + 1;
            q = q + 1;
        }
        if q == 1073741824 && e < ns && (rb_ldw(smp, sb, e) >> 40) == t {
            // the old loop's fuel ran out
            rt_fatal(RB_HALT);
        }
        if e >= s && e <= ns && s <= ns {
            let n = e - s;
            if n > 0 {
                put('L');
                put(' ');
                let p = rb_ts0[t];
                let te = rb_te0[t];
                let k = 0;
                while k < 256 && p < te fuel 256 {
                    put(rb_at(p));
                    p = p + 1;
                    k = k + 1;
                }
                put(' ');
                put_num(n);
                put(' ');
                put_num(rb_err[t]);
                put(' ');
                rb_us(rb_ldw(smp, sb, s + (n - 1) / 2));
                put(' ');
                rb_us(rb_ldw(smp, sb, s + (n - 1) * 90 / 100));
                put(' ');
                rb_us(rb_ldw(smp, sb, s + (n - 1) * 99 / 100));
                put(' ');
                rb_us(rb_ldw(smp, sb, s + (n - 1)));
                put(10);
            }
        }
        s = e;
        t = t + 1;
    }
    put('T');
    put(' ');
    put_num(ns);
    put(' ');
    put_num(ms);
    put(' ');
    put_num(ns * 1000 / (ms + 1));
    put(10);
    flush();
    return 0;
}

fn rb_setport() -> u64 {
    let port = rb_port;
    rb_sa[0] = 2;
    rb_sa[2] = (port >> 8) & 255;
    rb_sa[3] = port & 255;
    rb_sa[4] = 127;
    rb_sa[7] = 1;
    return 0;
}

fn main() -> u64 {
    let an = sys_argv_raw(1);
    if an == 2 && sys_arg[0] == 'w' && sys_arg[1] == 's' {
        rb_port = rb_num(2);
        if rb_port == 0 {
            exit(1);
        }
        rb_setport();
        return rb_ws();
    }
    rb_port = rb_num(1);
    let conns = rb_num(2);
    let total = rb_num(3);
    if argc() > 4 {
        rb_close = rb_num(4);
    }
    if argc() > 5 {
        rb_dump = rb_num(5);
    }
    if conns == 0 || conns > RB_MAXC || total == 0 || rb_port == 0 {
        exit(1);
        return 0;
    }
    rb_setport();
    return rb_run(conns, total);
}
