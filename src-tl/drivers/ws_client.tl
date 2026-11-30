// A WebSocket JSON-RPC test client (tests/node/rpc_ws): connects to
// 127.0.0.1:<port> (argv 1), upgrades (checking Sec-WebSocket-Accept), and
// runs commands from its stdin, one per line, while it prints every text
// frame it receives as "M <payload>" (flushed at once):
//   S <text>       send <text> as one masked text frame
//   F <k> <text>   send <text> as k fragments (a text frame without FIN,
//                  continuation frames, the last with FIN), a ping "tl"
//                  after the first
//   X <hex>        send the bytes <hex> as they are (a hand-made frame)
//   W <n> <ms>     wait until n frames in all have arrived, or ms pass
//   Q              send a close frame and exit
// A pong prints as "P <payload>", a close frame as "C <status>" (then exit
// 3). Exits 2 when it cannot connect or upgrade within 20 s, 3 when the
// connection drops, 4 on an F command with no text after <k>. Build:
// rt.tl crypto/sha1.tl lib/mem.tl node/rlp.tl node/hex.tl node/ws.tl
// drivers/ws_client.tl. Names wc_.

const WC_CAP = 16777216;
const WC_FRN = 16777232;         // WC_CAP + 16: the outgoing frame buffer
const WC_BADCMD = 4;
var wc_arg: [u8; 16];
var wc_sa: [u8; 16];
var wc_pfd: [u8; 16];
var wc_ts: [u8; 16];
var wc_halt: [u8; 16];
var wc_fd: u64;
var wc_in: u64;          // socket bytes (WC_CAP)
@range(WC_CAP) var wc_inn: u64;
var wc_cmd: u64;         // stdin bytes (WC_CAP)
@range(WC_CAP) var wc_cmdn: u64;
var wc_eof: u64;
var wc_got: u64;         // text frames received
var wc_fr: u64;          // outgoing frame (WC_FRN)
var wc_key: [u8; 32] = "dGhlIHNhbXBsZSBub25jZQ==";
var wc_acc: [u8; 32];
var wc_mk: [u8; 4];
var wc_req1: [u8; 64] = "GET / HTTP/1.1|Host: 127.0.0.1|Upgrade: websocket|";
var wc_req2: [u8; 96] = "Connection: Upgrade|Sec-WebSocket-Version: 13|Sec-WebSocket-Key: ";
var wc_hacc: [u8; 24] = "sec-websocket-accept:";

// argv 1 (the port) into wc_arg.
@trusted("argv: copies command-line argument 1 into the 16-byte wc_arg, at most 16 bytes") fn wc_argv1() -> u64 {
    return argv(1, wc_arg, 0, 16);
}

@total fn wc_bad(r: u64) -> u64 {
    return r >= 0xfffffffffffff000;
}

// The buffers main maps, as spans; each halts when its mapping is missing
// (the mapping after rt_fatal is never reached).
@span(return, WC_CAP) fn wc_inb() -> u64 {
    if wc_in != 0 {
        return mem_sl(wc_in, WC_CAP, 0, WC_CAP);
    }
    rt_fatal(99);
    return mem_sl(bufaddr(wc_halt), 16, 0, WC_CAP);
}

@span(return, WC_CAP) fn wc_cmdb() -> u64 {
    if wc_cmd != 0 {
        return mem_sl(wc_cmd, WC_CAP, 0, WC_CAP);
    }
    rt_fatal(99);
    return mem_sl(bufaddr(wc_halt), 16, 0, WC_CAP);
}

@span(return, WC_FRN) fn wc_frb() -> u64 {
    if wc_fr != 0 {
        return mem_sl(wc_fr, WC_FRN, 0, WC_FRN);
    }
    rt_fatal(99);
    return mem_sl(bufaddr(wc_halt), 16, 0, WC_FRN);
}

fn wc_now_ms() -> u64 {
    syscall6(228, 1, bufaddr(wc_ts), 0, 0, 0, 0);
    let s = load64(bufaddr(wc_ts));
    let ns = load64(bufaddr(wc_ts) + 8);
    return wadd(wmul(s, 1000), ns / 1000000);
}

@span(p, n) fn wc_write(p: u64, n: u64) -> u64 {
    let k = 0;
    let tries = 0;
    while k < n && tries < 1073741824 fuel 1073741824 {
        tries = tries + 1;
        let r = syscall6(1, wc_fd, p + k, n - k, 0, 0, 0);
        if wc_bad(r) || r == 0 || r > n - k {
            exit(3);
        }
        k = k + r;
    }
    if k < n {
        exit(3);                        // out of tries
    }
    return 0;
}

// The literal s (sn bytes, NUL-terminated) with '|' as CRLF into the frame
// buffer at o; returns the new end (at most 65536, else it halts).
@span(s, sn) fn wc_lit(o: u64, s: u64, sn: u64) -> u64 {
    let fr = wc_frb();
    let i = 0;
    while i < sn && i < 4096 fuel 4096 {
        let c = load8(s + i);
        if c == 0 {
            break;
        }
        if o > 65534 {
            exit(2);
        }
        if c == '|' {
            store8(fr + o, 13);
            store8(fr + o + 1, 10);
            o = o + 2;
        } else {
            store8(fr + o, c);
            o = o + 1;
        }
        i = i + 1;
    }
    return o;
}

fn wc_connect(port: u64) -> u64 {
    let t0 = wc_now_ms();
    let tries = 0;
    while tries < 100000 fuel 100000 {
        tries = tries + 1;
        let fd = syscall6(41, 2, 1, 0, 0, 0, 0);
        if wc_bad(fd) {
            exit(2);
        }
        let i = 0;
        while i < 16 fuel 16 {
            wc_sa[i] = 0;
            i = i + 1;
        }
        wc_sa[0] = 2;
        wc_sa[2] = (port >> 8) & 255;
        wc_sa[3] = port & 255;
        wc_sa[4] = 127;
        wc_sa[7] = 1;
        if wc_bad(syscall6(42, fd, bufaddr(wc_sa), 16, 0, 0, 0)) == 0 {
            wc_fd = fd;
            return 0;
        }
        syscall6(3, fd, 0, 0, 0, 0, 0);
        if wsub(wc_now_ms(), t0) > 20000 {
            exit(2);
        }
        // 50 ms
        store64(bufaddr(wc_ts), 0);
        store64(bufaddr(wc_ts) + 8, 50000000);
        syscall6(35, bufaddr(wc_ts), 0, 0, 0, 0, 0);
    }
    exit(2);
    return 0;
}

// 1 when b[at..] starts with the lower-case literal s (NUL-terminated in its
// sn bytes), ignoring the case of b; 0 when it differs or b ends first.
@span(b, bn, s, sn) @pre(bn <= WC_CAP && at <= WC_CAP) fn wc_ieq(b: u64, bn: u64, at: u64, s: u64, sn: u64) -> u64 {
    let i = 0;
    while i < sn && i < 64 fuel 64 {
        let sc = load8(s + i);
        if sc == 0 {
            return 1;
        }
        let j = at + i;
        if j >= bn {
            return 0;
        }
        let c = load8(b + j);
        if c >= 'A' && c <= 'Z' {
            c = c + 32;
        }
        if c != sc {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// Moves b[from..n] to the front of b.
@span(b, bn) @pre(from <= n && n <= bn && bn <= WC_CAP) fn wc_shift(b: u64, bn: u64, from: u64, n: u64) -> u64 {
    let m = n - from;
    let k = 0;
    while k < m && k < bn fuel WC_CAP {
        let s = from + k;
        if s >= bn {
            break;                      // never: from + k < n <= bn
        }
        store8(b + k, load8(b + s));
        k = k + 1;
    }
    return 0;
}

// Sends the upgrade request and reads the 101 head; frames after it stay
// in wc_in.
fn wc_upgrade() -> u64 {
    let fr = wc_frb();
    let o = wc_lit(0, bufaddr(wc_req1), 64);
    o = wc_lit(o, bufaddr(wc_req2), 96);
    if o > 65536 {
        exit(2);                        // never: wc_lit stays within 65536
    }
    let i = 0;
    while i < 24 fuel 24 {
        store8(fr + o + i, wc_key[i]);
        i = i + 1;
    }
    o = o + 24;
    store8(fr + o, 13);
    store8(fr + o + 1, 10);
    store8(fr + o + 2, 13);
    store8(fr + o + 3, 10);
    wc_write(fr, o + 4);
    let inb = wc_inb();
    let end = 0;
    let reads = 0;
    while end == 0 && reads < 65536 fuel 65536 {
        reads = reads + 1;
        let n0 = wc_inn;
        let room = WC_CAP - n0;
        let r = syscall6(0, wc_fd, inb + n0, WC_CAP - n0, 0, 0, 0);
        if wc_bad(r) || r == 0 || r > room {
            exit(2);
        }
        let nn = n0 + r;
        if nn > WC_CAP {
            exit(2);                    // never: r <= room
        }
        wc_inn = nn;
        // the first CRLF CRLF at j..j+3 ends the head
        let j = 0;
        while j < nn && nn - j > 3 fuel WC_CAP {
            if load8(inb + j) == 13 && load8(inb + j + 1) == 10 && load8(inb + j + 2) == 13 && load8(inb + j + 3) == 10 {
                end = j + 4;
                break;
            }
            j = j + 1;
        }
    }
    let have = wc_inn;
    if end == 0 || end > have {
        exit(2);                        // never: the head ends inside wc_in
    }
    // "HTTP/1.1 101" and the accept value
    if load8(inb + 9) != '1' || load8(inb + 10) != '0' || load8(inb + 11) != '1' {
        exit(2);
    }
    let an = rws_accept(bufaddr(wc_key), 24, bufaddr(wc_acc));
    if an > 28 {
        exit(2);                        // never: an accept value is 28 bytes
    }
    let ok = 0;
    let p = 0;
    while p < end && end - p > 21 && p < 65536 fuel 65536 {
        if load8(inb + p) == 10 && wc_ieq(inb, WC_CAP, p + 1, bufaddr(wc_hacc), 24) == 1 {
            let q = p + 22;
            let sp = 0;
            while q < WC_CAP && sp < 64 && load8(inb + q) == ' ' fuel 64 {
                q = q + 1;
                sp = sp + 1;
            }
            if sp == 64 {
                exit(2);                // more than 64 spaces
            }
            if q <= WC_CAP - an {
                if mem_eq(mem_sl(inb, WC_CAP, q, an), bufaddr(wc_acc), an) == 1 {
                    ok = 1;
                }
            }
        }
        p = p + 1;
    }
    if p < end && end - p > 21 {
        exit(2);                        // a head over 65536 bytes
    }
    if ok == 0 {
        exit(2);
    }
    wc_shift(inb, WC_CAP, end, have);
    wc_inn = have - end;
    return 0;
}

// Prints the whole frames in wc_in.
fn wc_frames() -> u64 {
    let inb = wc_inb();
    let nf = 0;
    while nf < 1048576 fuel 1048576 {
        nf = nf + 1;
        let n = wc_inn;
        let t = wsf_parse(inb, n);
        if t == 0 {
            return 0;
        }
        if t > n {
            rt_fatal(99);               // never: wsf_parse keeps the frame within n
            return 0;
        }
        wsf_unmask(inb, n);
        let off = wsf_off;
        let ln = wsf_len;
        if off > t || ln > t - off {
            rt_fatal(99);               // never: the payload is inside the frame
            return 0;
        }
        let op = wsf_op;
        if op == 1 || op == 2 {
            put('M'); put(' ');
            let i = 0;
            while i < ln fuel 268435456 {
                let j = off + i;
                if j >= n {
                    break;              // never
                }
                put(load8(inb + j));
                i = i + 1;
            }
            put(10);
            flush();
            wc_got = wadd(wc_got, 1);
        } else if op == 10 {
            put('P'); put(' ');
            if ln > 125 {
                rt_fatal(99);           // a control frame's payload is at most 125 bytes
            }
            let i2 = 0;
            while i2 < ln && i2 < 125 fuel 125 {
                let j2 = off + i2;
                if j2 >= n {
                    break;              // never
                }
                put(load8(inb + j2));
                i2 = i2 + 1;
            }
            put(10);
            flush();
        } else if op == 8 {
            put('C'); put(' ');
            if ln >= 2 && off < n && n - off >= 2 {
                put_num((load8(inb + off) << 8) | load8(inb + off + 1));
            }
            put(10);
            flush();
            exit(3);
        }
        wc_shift(inb, WC_CAP, t, n);
        wc_inn = n - t;
    }
    rt_fatal(99);                       // more than 1048576 frames at once
    return 0;
}

fn wc_recv() -> u64 {
    let inb = wc_inb();
    let n0 = wc_inn;
    let room = WC_CAP - n0;
    let r = syscall6(0, wc_fd, inb + n0, WC_CAP - n0, 0, 0, 0);
    if wc_bad(r) || r == 0 || r > room {
        exit(3);
    }
    let nn = n0 + r;
    if nn > WC_CAP {
        exit(3);                        // never: r <= room
    }
    wc_inn = nn;
    return wc_frames();
}

// Poll the socket (and stdin when withcmd) for up to ms; returns the
// revents of stdin.
fn wc_poll(withcmd: u64, ms: u64) -> u64 {
    store64(bufaddr(wc_pfd), wc_fd | (1 << 32));
    let n = 1;
    if withcmd == 1 && wc_eof == 0 {
        store64(bufaddr(wc_pfd) + 8, 0 | (1 << 32));
        n = 2;
    }
    let r = syscall6(7, bufaddr(wc_pfd), n, ms, 0, 0, 0);
    if wc_bad(r) || r == 0 {
        return 0;
    }
    if ((load64(bufaddr(wc_pfd)) >> 48) & 65535) != 0 {
        wc_recv();
    }
    if n == 2 {
        return (load64(bufaddr(wc_pfd) + 8) >> 48) & 65535;
    }
    return 0;
}

// A frame of opcode op (fin 0 or 1) with the n bytes at p, masked.
@span(p, n) fn wc_send_frame(op: u64, fin: u64, p: u64, n: u64) -> u64 {
    let fr = wc_frb();
    let h = wsf_head(fr, op, n, (wc_mk[0] << 24) | (wc_mk[1] << 16) | (wc_mk[2] << 8) | wc_mk[3]);
    if h > 14 || n > WC_CAP {
        exit(3);                        // never: a header is at most 14 bytes, a command line at most WC_CAP
    }
    if fin == 0 {
        store8(fr, op);
    }
    let i = 0;
    while i < n fuel WC_CAP {
        store8(fr + h + i, load8(p + i) ^ wc_mk[i & 3]);
        i = i + 1;
    }
    return wc_write(fr, h + n);
}

@span(p, n) fn wc_send_text(p: u64, n: u64) -> u64 {
    return wc_send_frame(1, 1, p, n);
}

var wc_ping: [u8; 4] = "tl";

// <text> in k fragments with a ping after the first.
@span(p, n) @pre(n <= WC_CAP) fn wc_send_frags(k: u64, p: u64, n: u64) -> u64 {
    if k < 1 {
        k = 1;
    }
    if k > n {
        k = n + 1;                      // the same fragment size, without overflow
    }
    let sz = (n + k - 1) / k;
    let o = 0;
    let first = 1;
    let f = 0;
    while (o < n || first == 1) && f < 1048576 fuel 1048576 {
        f = f + 1;
        if o > n {
            break;                      // never
        }
        let m = n - o;
        if m > sz {
            m = sz;
        }
        let op = 0;
        if first == 1 {
            op = 1;
        }
        let fin = 0;
        if m >= n - o {
            fin = 1;
        }
        let fm = m;
        let fp = mem_sl(p, n, o, fm);
        wc_send_frame(op, fin, fp, fm);
        if first == 1 {
            wc_send_frame(9, 1, bufaddr(wc_ping), 2);
        }
        o = o + m;
        first = 0;
    }
    if o < n {
        rt_fatal(99);                   // more than 1048576 fragments
    }
    return 0;
}

fn wc_hexv(c: u64) -> u64 {
    if c >= 'a' {
        return c - 'a' + 10;
    }
    if c >= 'A' {
        return c - 'A' + 10;
    }
    return wsub(c, '0');
}

// The decimal number at b[i..e]; wc_dp is where it ends.
@span(b, bn) fn wc_dec(b: u64, bn: u64, i: u64, e: u64) -> u64 {
    let v = 0;
    let nd = 0;
    while i < e && i < bn && nd < 20 fuel 20 {
        let c = load8(b + i);
        if c < '0' || c > '9' {
            break;
        }
        v = wadd(wmul(v, 10), c - '0');
        i = i + 1;
        nd = nd + 1;
    }
    if nd == 20 && i < e && i < bn {
        let c2 = load8(b + i);
        if c2 >= '0' && c2 <= '9' {
            exit(WC_BADCMD);            // more than 20 digits
        }
    }
    wc_dp = i;
    return v;
}
var wc_dp: u64;

// Runs the command line b[s..e].
@span(b, bn) @pre(s <= e && e <= bn && bn <= WC_CAP) fn wc_run(b: u64, bn: u64, s: u64, e: u64) -> u64 {
    if s >= e || s >= bn {
        return 0;
    }
    let c = load8(b + s);
    let len = e - s;
    if c == 'S' && len >= 2 {
        let sn = len - 2;
        let sp = mem_sl(b, bn, s + 2, sn);
        return wc_send_text(sp, sn);
    }
    if c == 'F' {
        let k = wc_dec(b, bn, s + 2, e);
        let d = wc_dp;
        if d >= e {
            exit(WC_BADCMD);            // no text after <k>
        }
        let d1 = d + 1;
        if d1 > e {
            exit(WC_BADCMD);            // never: d < e
        }
        let fn2 = e - d1;
        if fn2 > WC_CAP {
            exit(WC_BADCMD);            // never: e <= bn <= WC_CAP
        }
        let fq = mem_sl(b, bn, d1, fn2);
        return wc_send_frags(k, fq, fn2);
    }
    if c == 'X' {
        let fx = wc_frb();
        let q = s + 2;
        let o = 0;
        while q < e && e - q > 1 && o < WC_CAP fuel WC_CAP {
            let q1 = q + 1;
            if q >= bn || q1 >= bn {
                break;                  // never: q + 1 < e <= bn
            }
            let hi = wc_hexv(load8(b + q));
            let lo = wc_hexv(load8(b + q1));
            store8(fx + o, ((hi << 4) | lo) & 255);
            o = o + 1;
            q = q + 2;
        }
        return wc_write(fx, o);
    }
    if c == 'W' {
        let n = wc_dec(b, bn, s + 2, e);
        let d = wc_dp;
        let ms = 0;
        if d < e {
            ms = wc_dec(b, bn, d + 1, e);
        }
        let t0 = wc_now_ms();
        let polls = 0;
        while wc_got < n && polls < 1000000000 fuel 1000000000 {
            polls = polls + 1;
            let el = wsub(wc_now_ms(), t0);
            if el >= ms {
                break;
            }
            wc_poll(0, ms - el);
        }
        return 0;
    }
    if c == 'Q' {
        let fz = wc_frb();
        let hz = wsf_head(fz, 8, 0, (wc_mk[0] << 24) | (wc_mk[1] << 16) | (wc_mk[2] << 8) | wc_mk[3]);
        if hz > 14 {
            exit(3);                    // never: a header is at most 14 bytes
        }
        syscall6(1, wc_fd, fz, hz, 0, 0, 0);
        flush();
        exit(0);
    }
    return 0;
}

fn main() -> ! {
    wc_argv1();
    let port = 0;
    let i = 0;
    while i < 16 fuel 16 {
        let c = wc_arg[i];
        if c < '0' || c > '9' {
            break;
        }
        port = wadd(wmul(port, 10), c - '0');
        i = i + 1;
    }
    wc_in = nd_mmap(WC_CAP);
    wc_cmd = nd_mmap(WC_CAP);
    wc_fr = nd_mmap(WC_FRN);
    wc_mk[0] = 0x37;
    wc_mk[1] = 0xfa;
    wc_mk[2] = 0x21;
    wc_mk[3] = 0x3d;
    wc_connect(port);
    wc_upgrade();
    wc_frames();
    let cmd = wc_cmdb();
    let rounds = 0;
    while rounds < 1000000000 fuel 1000000000 {
        rounds = rounds + 1;
        // run every whole command line buffered
        let n = wc_cmdn;
        let s = 0;
        let j = 0;
        while j < n fuel WC_CAP {
            if load8(cmd + j) == 10 {
                if s <= j {
                    wc_run(cmd, WC_CAP, s, j);
                }
                s = j + 1;
            }
            j = j + 1;
        }
        if s > n {
            rt_fatal(99);               // never: s is one past a byte below n
        }
        wc_shift(cmd, WC_CAP, s, n);
        let left = n - s;
        wc_cmdn = left;
        if wc_eof == 1 {
            wc_run(cmd, WC_CAP, 0, left);
            flush();
            exit(0);
        }
        let ev = wc_poll(1, 4294967295);
        if ev != 0 {
            let room = WC_CAP - left;
            let r = syscall6(0, 0, cmd + left, WC_CAP - left, 0, 0, 0);
            if wc_bad(r) || r == 0 {
                wc_eof = 1;
            } else {
                if r > room {
                    exit(3);            // never: read returns at most room
                }
                let nn = left + r;
                if nn > WC_CAP {
                    exit(3);            // never
                }
                wc_cmdn = nn;
            }
        }
    }
    rt_fatal(99);                       // out of rounds
    return 0;
}
