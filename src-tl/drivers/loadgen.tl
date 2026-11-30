// A pre-signed transaction blaster (scripts/mixnet/blast.sh): it signs
// nothing. loadgen <a.b.c.d:port>[,<a.b.c.d:port>..] <file> <connections>
// <batch> <rate> [<seconds>] [<depth>] reads <file> (up to 256 GiB: read whole
// into a MAP_NORESERVE mapping, not stdin), one signed transaction per line (the last word of the line, from
// 0x, so drivers/node_load.tl's "X <sender> <kind> 0x.." lines serve as
// they are). It indexes batch counts before sending and renders one request
// at a time (HTTP/1.1 POST / with a JSON batch of <batch>
// eth_sendRawTransaction calls) into a reusable buffer. The input is read
// once, before the first request. Connection c goes to address
// c mod the number of addresses; each keeps up to <depth> requests in flight (HTTP/1.1
// pipelining, default 1, at most 64: answers come back in order), and a
// new one starts while the transactions sent stay under <rate> per second
// since the first
// (0: as fast as the connections answer). It stops when the file is sent
// or after <seconds> (0: no limit). Each second it prints "B <unix>
// sent=<tx> ok=<tx> err=<tx> wait_ms=<ms>" (the second's transactions
// written and answered with a result or an error, and its answers' mean
// wait). B labels are the starting Unix second plus elapsed monotonic seconds,
// not repeated wall-clock reads. Events are observed at their counter commit;
// closed empty intervals mean no counted complete event was observed there.
// The final B alone appends "partial=1" (even at an exact boundary); it is
// excluded from full-second throughput comparisons, but included in B/T sums.
// At the end "T sent=<n> ok=<n>
// err=<n> batches=<n> ms=<first write to last answer> offered=<tx/s
// written, over the first to the last write> acked=<tx/s answered>
// wait_ms=<mean ms from a request's write to its answer> wait_max=<ms>
// short=<tx the rate asked by the last write but not written: every
// connection's <depth> requests were waiting on answers>". The
// first error answer's first 300 bytes (from its first "error" key) go to
// stderr. A response is read whole (by its Content-Length) and its
// "result" and "error" keys counted; a non-200 status counts every
// transaction of its batch as an error, and a closed connection every
// transaction of the batches in flight on it (the connection is opened
// again for the next request). Build: rt.tl lib/mem.tl node/hex.tl sys.tl drivers/loadgen.tl.
// Names lg_.

const LG_MAXC = 512;
const LG_MAXT = 64;          // addresses
const LG_QD = 64;            // requests in flight per connection at most
const LG_RCAP = 8388608;     // response bytes per connection
const LG_BUFN = 8388616;     // a connection's buffer: LG_RCAP and a word of slack
const LG_FCAP = 274877906944; // input bytes at most (256 GiB, a NORESERVE mapping)
const LG_U64 = 18446744073709551615;
var lg_sa: [u8; 1024];       // per address: a sockaddr_in (16 bytes)
@capacity(LG_MAXT, drop) var lg_nt: u64;   // addresses parsed (more are left out)
var lg_ts: [u8; 16];
var lg_fd: [u64; 512];       // per connection: fd + 1 (0: closed)
@range(64) var lg_q: [u64; 512];   // requests in flight
@range(63) var lg_qh: [u64; 512];  // the oldest's slot in lg_fifo
var lg_fifo: [u64; 32768];   // [c * LG_QD + slot]: the batch of each request in flight
var lg_ft: [u64; 32768];     // [c * LG_QD + slot]: its write's time (ns)
var lg_wsum: u64;            // answer waits: first write to answer, summed (ns)
var lg_wn: u64;              // requests answered
var lg_wmax: u64;            // the longest wait (ns)
var lg_swsum: u64;           // this second's
var lg_swn: u64;
@range(8388608) var lg_n: [u64; 512];    // response bytes buffered
@range(8388608) var lg_off: [u64; 512];  // the next response's offset in them
var lg_pfd: [u8; 4096];      // pollfds, one per connection
var lg_cursor: u64;          // the next input line
var lg_id: u64;              // the next JSON-RPC id across batches
var lg_cnt: u64;             // transactions in the input
var lg_bat: u64;             // transactions per batch (the last one may hold fewer)
var lg_long: u64;            // the longest transaction word
var lg_nb: u64;
var lg_ok: u64;
var lg_err: u64;
var lg_cer: u64;             // lg_count's "error" keys
var lg_sok: u64;             // this second's
var lg_serr: u64;
var lg_ssent: u64;
var lg_shown: u64;
// Event-bin state belongs to the one synchronous client thread. No oracle data.
var lg_bt0: u64;             // monotonic measurement origin
var lg_bu0: u64;             // starting Unix label, sampled once
var lg_bsec: u64;            // current open interval's monotonic index
var lg_bkey: [u8; 16] = "partial\0";
var lg_hd: [u8; 96] = "POST / HTTP/1.1|Host: loadgen|Content-Type: application/json|Content-Length: ";
var lg_pre: [u8; 64] = "{\"jsonrpc\":\"2.0\",\"id\":";
var lg_mid: [u8; 64] = ",\"method\":\"eth_sendRawTransaction\",\"params\":[\"";
var lg_cl: [u8; 24] = "content-length:";
var lg_k: [u8; 96] = "sent\0ok\0err\0batches\0ms\0offered\0acked\0wait_ms\0wait_max\0short\0";

// write-accounting: begin
// Final T additions only: positive socket write(2) returns, NOT physical
// wire packets/bytes, delivered requests, unique hashes or server admissions.
// wr_bytes includes HTTP headers/body and repeated prefixes; wr_calls counts
// positive syscall returns, not requests. wr_reqs/wr_txs count a request/calls
// only after its complete write. An error/zero return resets the current
// attempt: wr_retry0 when k==0, wr_retryp/wr_pbytes for its incomplete prefix.
// wr_rreqs/wr_rtxs are completed requests/calls with ANY retry;
// wr_preqs/wr_ptxs are the subset fully resent after a partial-prefix retry.
// A zero-byte failed attempt adds no bytes, completed request or resend.
// New sums saturate at u64 max; wr_sat=1 makes their exactness unusable.
const LG_WCN = 11;
var lg_wc: [u64; 11];
var lg_wsat: u64;
// Scratch flags: lg_write is synchronous/non-reentrant in this single thread.
var lg_wretry: u64;
var lg_wpartial: u64;
var lg_wkeys: [u8; 128] = "wr_bytes\0wr_calls\0wr_reqs\0wr_txs\0wr_retry0\0wr_retryp\0wr_pbytes\0wr_rreqs\0wr_rtxs\0wr_preqs\0wr_ptxs\0wr_sat\0";

@total fn lg_wadd(i: u64, n: u64) -> u64 {
    if i >= LG_WCN {
        lg_wsat = 1;
        return 0;
    }
    let v = lg_wc[i];
    if n > 0xffffffffffffffff - v {
        lg_wc[i] = 0xffffffffffffffff;
        lg_wsat = 1;
    } else {
        lg_wc[i] = v + n;
    }
    return 0;
}

// write-accounting: end
@total fn lg_bad(r: u64) -> u64 {
    return r >= 0xfffffffffffff000;
}

fn lg_now() -> u64 {
    syscall6(228, 1, bufaddr(lg_ts), 0, 0, 0, 0);
    return wadd(wmul(load64(bufaddr(lg_ts)), 1000000000), load64(bufaddr(lg_ts) + 8));
}

fn lg_unix() -> u64 {
    syscall6(228, 0, bufaddr(lg_ts), 0, 0, 0, 0);
    return load64(bufaddr(lg_ts));
}

// Byte k of command-line argument i as the old 1024-byte zeroed copy held
// it (at most 1023 bytes, then NULs): n is the argument's length.
fn lg_argc(k: u64, n: u64) -> u64 {
    if k < n && k < 1023 && k < 4096 {
        return sys_arg[k];
    }
    return 0;
}

// Decimal argument i: its leading digits (at most 24); halts past 2^64.
fn lg_num(i: u64) -> u64 {
    let n = sys_argv_raw(i);
    let v = 0;
    let k = 0;
    while k < 24 fuel 24 {
        let c = lg_argc(k, n);
        if c < '0' || c > '9' {
            break;
        }
        if v > 1844674407370955160 {
            // the old v * 10 + c - '0' trapped
            rt_fatal(1);
            return 0;
        }
        v = v * 10 + (c - '0');
        k = k + 1;
    }
    return v;
}

// "a.b.c.d:port[,a.b.c.d:port..]" into lg_sa, their count into lg_nt.
fn lg_addr() -> u64 {
    let n = sys_argv_raw(1);
    let k = 0;
    let part = 0;
    let v = 0;
    lg_nt = 0;
    while k < 1024 && lg_nt < LG_MAXT fuel 1024 {
        let c = lg_argc(k, n);
        let a = lg_nt * 16;
        if c >= '0' && c <= '9' {
            if v > 1844674407370955160 {
                rt_fatal(1);
                return 0;
            }
            v = v * 10 + (c - '0');
        } else {
            if part < 4 {
                lg_sa[a + 4 + part] = v & 255;
            } else {
                lg_sa[a + 2] = (v >> 8) & 255;
                lg_sa[a + 3] = v & 255;
            }
            part = wadd(part, 1);
            v = 0;
            if c == ',' || c == 0 {
                if part != 5 {
                    exit(1);
                }
                lg_sa[a] = 2;
                lg_nt = lg_nt + 1;
                part = 0;
            }
            if c == 0 {
                break;
            }
        }
        k = k + 1;
    }
    if lg_nt == 0 {
        exit(1);
    }
    return 0;
}

fn lg_connect(c: u64) -> u64 {
    let fd = syscall6(41, 2, 1, 0, 0, 0, 0);
    if lg_bad(fd) {
        exit(2);
    }
    store64(bufaddr(lg_ts), 1);
    syscall6(54, fd, 6, 1, bufaddr(lg_ts), 4, 0);
    let nt = lg_nt;
    if nt == 0 || nt > LG_MAXT {
        exit(1);
        return 0;
    }
    if lg_bad(syscall6(42, fd, bufaddr(lg_sa) + (c % nt) * 16, 16, 0, 0, 0)) {
        exit(2);
    }
    return fd;
}

// Transactions in batch b: lg_bat, the last batch the rest.
fn lg_bn(b: u64) -> u64 {
    let st = wmul(b, lg_bat);
    if st >= lg_cnt {
        return 0;
    }
    let left = lg_cnt - st;
    if left < lg_bat {
        return left;
    }
    return lg_bat;
}

// Byte p of the request buffer d (dn bytes) set to v; p + 1. Halts past
// the buffer, which lg_run sized for the largest batch.
@span(d, dn) fn lg_put(d: u64, dn: u64, p: u64, v: u64) -> u64 {
    if p < dn {
        store8(d + p, v & 255);
        return p + 1;
    }
    rt_fatal(4);
    return p;
}

// The literal s (sn bytes, to its NUL) at o, "|" as CRLF.
@span(d, dn, s, sn) @pre(sn <= 256) fn lg_lit(d: u64, dn: u64, o: u64, s: u64, sn: u64) -> u64 {
    let i = 0;
    while i < sn && load8(s + i) != 0 fuel 256 {
        if load8(s + i) == '|' {
            o = lg_put(d, dn, o, 13);
            o = lg_put(d, dn, o, 10);
        } else {
            o = lg_put(d, dn, o, load8(s + i));
        }
        i = i + 1;
    }
    return o;
}

// The n bytes at so of s (a span of sn) copied to o of d; o + n.
@span(d, dn, s, sn) fn lg_cpy(d: u64, dn: u64, o: u64, s: u64, sn: u64, so: u64, n: u64) -> u64 {
    if n > 16777216 {
        rt_fatal(4);
        return o;
    }
    hd_copy(mem_sl(d, dn, o, n), mem_sl(s, sn, so, n), n);
    return wadd(o, n);
}

// v in decimal at o.
var lg_dg: [u8; 24];
@span(d, dn) fn lg_dec(d: u64, dn: u64, o: u64, v: u64) -> u64 {
    let x = v;
    let k = 0;
    while k < 20 fuel 20 {
        lg_dg[23 - k] = '0' + x % 10;
        x = x / 10;
        k = k + 1;
        if x == 0 {
            break;
        }
    }
    if k > 20 {
        rt_fatal(4);
        return o;
    }
    return lg_cpy(d, dn, o, bufaddr(lg_dg), 24, 24 - k, k);
}

// The length of a literal (to its NUL) of at most sn bytes.
@span(s, sn) @pre(sn <= 256) fn lg_len(s: u64, sn: u64) -> u64 {
    let i = 0;
    while i < sn && load8(s + i) != 0 fuel 256 {
        i = i + 1;
    }
    return i;
}

@span(d, dn) fn lg_close(d: u64, dn: u64, o: u64, body: u64, slot: u64) -> u64 {
    o = lg_put(d, dn, o, ']');
    let bn = wsub(o, body);
    let k = 0;
    while k < 10 fuel 10 {
        lg_put(d, dn, wadd(slot, 9 - k), '0' + bn % 10);
        bn = bn / 10;
        k = k + 1;
    }
    return o;
}

// The input line from i: its end e (a newline or size), and the start s
// and end w of its last word (trailing CR and spaces left out), in lg_le,
// lg_ls and lg_lw. Halts on a line of 1 MiB or more (the old loops' fuel).
var lg_le: u64;
var lg_ls: u64;
var lg_lw: u64;
@span(f, size) fn lg_scan(f: u64, size: u64, i: u64) -> u64 {
    // one pass: w just past the last byte that is neither CR nor a space,
    // s just past the last space before it (i when none)
    let e = i;
    let w = i;
    let s = i;
    let sp = i;
    let q = 0;
    while q < 1048576 && e < size fuel 1048576 {
        let c = load8(f + e);
        if c == 10 {
            break;
        }
        if c == ' ' {
            sp = e + 1;
        } else if c != 13 {
            w = e + 1;
            s = sp;
        }
        e = e + 1;
        q = q + 1;
    }
    if q == 1048576 {
        rt_fatal(6);
        return 0;
    }
    lg_le = e;
    lg_ls = s;
    lg_lw = w;
    return 0;
}

// Whether the word s..w is a transaction (0x and at least one more byte).
@span(f, size) fn lg_isx(f: u64, size: u64, s: u64, w: u64) -> u64 {
    if w <= size && s < w && w - s > 2 {
        let s1 = s + 1;
        if s < size && s1 < size && load8(f + s) == '0' && load8(f + s1) == 'x' {
            return 1;
        }
    }
    return 0;
}

// Index counts, not HTTP bytes: the transactions (lg_cnt) and the longest
// word (lg_long); the batches go to lg_nb.
@span(f, size) fn lg_render(f: u64, size: u64, batch: u64) -> u64 {
    lg_cursor = 0;
    lg_id = 0;
    let count = 0;
    let longest = 0;
    let i = 0;
    let it = 0;
    while it < 1073741824 && i < size fuel 1073741824 {
        it = it + 1;
        lg_scan(f, size, i);
        let s = lg_ls;
        let w = lg_lw;
        if lg_isx(f, size, s, w) == 1 {
            count = wadd(count, 1);
            if wsub(w, s) > longest {
                longest = wsub(w, s);
            }
        }
        i = wadd(lg_le, 1);
    }
    if i < size {
        // the old loop's fuel ran out
        rt_fatal(6);
        return 0;
    }
    if count == 0 || batch == 0 {
        return 0;
    }
    lg_cnt = count;
    lg_bat = batch;
    lg_long = longest;
    lg_nb = (count - 1) / batch + 1;
    return lg_nb;
}

// Called once per new batch, never on retry: renders the next batch of
// txs transactions into d; its length. Blocking sendto copies the whole
// request before another batch can reuse its bytes; the FIFO keeps only
// batch numbers, not pointers into this scratch buffer.
@span(f, size, d, dn) fn lg_next(f: u64, size: u64, d: u64, dn: u64, txs: u64) -> u64 {
    let o = 0;
    let i = lg_cursor;
    let inb = 0;
    let body = 0;
    let slot = 0;
    let id = lg_id;
    let prel = lg_len(bufaddr(lg_pre), 64);
    let midl = lg_len(bufaddr(lg_mid), 64);
    let it = 0;
    while it < 1073741824 && i < size && inb < txs fuel 1073741824 {
        it = it + 1;
        lg_scan(f, size, i);
        let s = lg_ls;
        let w = lg_lw;
        if lg_isx(f, size, s, w) == 1 {
            if inb == 0 {
                o = lg_lit(d, dn, o, bufaddr(lg_hd), 96);
                slot = o;
                o = wadd(o, 10);
                o = lg_put(d, dn, o, 13);
                o = lg_put(d, dn, o, 10);
                o = lg_put(d, dn, o, 13);
                o = lg_put(d, dn, o, 10);
                body = o;
                o = lg_put(d, dn, o, '[');
            } else {
                o = lg_put(d, dn, o, ',');
            }
            o = lg_cpy(d, dn, o, bufaddr(lg_pre), 64, 0, prel);
            o = lg_dec(d, dn, o, id);
            id = wadd(id, 1);
            o = lg_cpy(d, dn, o, bufaddr(lg_mid), 64, 0, midl);
            let wl = wsub(w, s);
            if wl > 16777216 {
                rt_fatal(6);
                return 0;
            }
            hd_copy(mem_sl(d, dn, o, wl), mem_sl(f, size, s, wl), wl);
            o = wadd(o, wl);
            o = lg_put(d, dn, o, '"');
            o = lg_put(d, dn, o, ']');
            o = lg_put(d, dn, o, '}');
            inb = inb + 1;
        }
        i = wadd(lg_le, 1);
    }
    if inb != txs {
        exit(1);
    }
    o = lg_close(d, dn, o, body, slot);
    lg_cursor = i;
    lg_id = id;
    return o;
}

// The first n bytes (at most 300) from offset from of a connection's
// buffer b on stderr, once per run.
@span(b, LG_BUFN) fn lg_show(b: u64, from: u64, n: u64) -> u64 {
    if lg_shown == 0 {
        lg_shown = 1;
        let m = lg_cap300(n);
        lg_show_s(mem_sl(b, LG_BUFN, from, m), m);
    }
    return 0;
}

fn lg_cap300(n: u64) -> u64 {
    if n > 300 {
        return 300;
    }
    return n;
}

@span(s, m) fn lg_show_s(s: u64, m: u64) -> u64 {
    syscall6(1, 2, s, m, 0, 0, 0);
    lg_ts[0] = 10;
    syscall6(1, 2, bufaddr(lg_ts), 1, 0, 0, 0);
    return 0;
}

// Close only intervals strictly before this observation. Capture the event
// time ONCE: lg_line/flush may block, but cannot move an already observed event
// to a later bin. No other counted event can occur during synchronous output.
// The next event/idle tick accounts for that output gap, without padding counts.
fn lg_tick() -> u64 {
    let now = lg_now();
    let sec = wsub(now, lg_bt0) / 1000000000;
    let bs = lg_bsec;
    let it = 0;
    while it < 1073741824 && bs < sec fuel 1073741824 {
        it = it + 1;
        lg_line(wadd(lg_bu0, bs), 0);
        bs = bs + 1;
        lg_bsec = bs;
    }
    // Do not silently merge events if the finite catch-up bound is exhausted.
    if lg_bsec != sec {
        exit(3);
    }
    return now;
}

// One fully framed/parsed answer is one indivisible accounting event. Preserve
// the legacy wait sample (taken on discovering the whole response), all result/
// error rules, and request-weighted wait means. No output between mutations.
fn lg_answer(ok: u64, er: u64, w: u64) -> u64 {
    lg_tick();
    lg_wsum = wadd(lg_wsum, w);
    lg_wn = wadd(lg_wn, 1);
    lg_swsum = wadd(lg_swsum, w);
    lg_swn = wadd(lg_swn, 1);
    if w > lg_wmax {
        lg_wmax = w;
    }
    lg_sok = wadd(lg_sok, ok);
    lg_ok = wadd(lg_ok, ok);
    lg_serr = wadd(lg_serr, er);
    lg_err = wadd(lg_err, er);
    return 0;
}

@span(b, LG_BUFN) fn lg_fail(b: u64, from: u64, n: u64, txs: u64) -> u64 {
    lg_tick();
    lg_serr = wadd(lg_serr, txs);
    lg_err = wadd(lg_err, txs);
    lg_show(b, from, n);
    return 1;
}

@pre(c < LG_MAXC) fn lg_pop(c: u64) -> u64 {
    let qh = lg_qh[c];
    let b = lg_fifo[c * LG_QD + qh];
    lg_qh[c] = (qh + 1) % LG_QD;
    let q = lg_q[c];
    if q > 0 {
        lg_q[c] = q - 1;
    } else {
        // the old lg_q[c] - 1 trapped
        rt_fatal(5);
    }
    return b;
}

// Connection c (its buffer b) is lost: every request in flight on it
// failed; closed, its buffer emptied. Returns the requests it had in flight.
@span(b, LG_BUFN) @pre(c < LG_MAXC) fn lg_lose(b: u64, c: u64) -> u64 {
    let m = lg_q[c];
    let it = 0;
    while it < LG_QD && lg_q[c] > 0 fuel LG_QD {
        it = it + 1;
        let off = lg_off[c];
        lg_fail(b, off, wsub(lg_n[c], off), lg_bn(lg_pop(c)));
    }
    if lg_fd[c] != 0 {
        syscall6(3, wsub(lg_fd[c], 1), 0, 0, 0, 0, 0);
    }
    lg_fd[c] = 0;
    lg_n[c] = 0;
    lg_off[c] = 0;
    lg_qh[c] = 0;
    return m;
}

// Writes batch bt's request on connection c (opened if closed). A write
// that fails loses the connection (and what was in flight on it) and goes
// once more on a new one. Returns the requests lost.
@span(f, size, d, dn, b, LG_BUFN) @pre(c < LG_MAXC) fn lg_write(c: u64, bt: u64, f: u64, size: u64, d: u64, dn: u64, b: u64) -> u64 {
    let lost = 0;
    // write-accounting: begin
    lg_wretry = 0;
    lg_wpartial = 0;
    // write-accounting: end
    if lg_fd[c] == 0 {
        lg_fd[c] = wadd(lg_connect(c), 1);
    }
    let txs = lg_bn(bt);
    let n = lg_next(f, size, d, dn, txs);
    let p = mem_sl(d, dn, 0, n);
    let k = 0;
    let it = 0;
    while k < n && it < 1073741824 fuel 1073741824 {
        it = it + 1;
        // sendto(MSG_NOSIGNAL): a closed peer must reach lg_lose, not SIGPIPE.
        let r = syscall6(44, wsub(lg_fd[c], 1), p + k, n - k, 16384, 0, 0);
        if lg_bad(r) || r == 0 {
            // write-accounting: begin
            lg_wretry = 1;
            if k == 0 {
                lg_wadd(4, 1);
            } else {
                lg_wadd(5, 1);
                lg_wadd(6, k);
                lg_wpartial = 1;
            }
            // write-accounting: end
            lost = wadd(lost, lg_lose(b, c));
            lg_fd[c] = wadd(lg_connect(c), 1);
            k = 0;
        } else {
            if r > wsub(n, k) {
                r = wsub(n, k);
            }
            // write-accounting: begin
            // Linux socket send returned r>0; only this branch accepts bytes.
            lg_wadd(0, r);
            lg_wadd(1, 1);
            // write-accounting: end
            k = wadd(k, r);
        }
    }
    // write-accounting: begin
    // Do not assume loop exit proves completion (including its fuel bound).
    if n > 0 && k == n {
        lg_wadd(2, 1);
        lg_wadd(3, txs);
        if lg_wretry != 0 {
            lg_wadd(7, 1);
            lg_wadd(8, txs);
        }
        if lg_wpartial != 0 {
            lg_wadd(9, 1);
            lg_wadd(10, txs);
        }
    }
    // write-accounting: end
    let q = lg_q[c];
    if q >= LG_QD {
        // the caller keeps at most depth <= LG_QD in flight
        rt_fatal(5);
        return lost;
    }
    let slot = (lg_qh[c] + q) % LG_QD;
    lg_fifo[c * LG_QD + slot] = bt;
    lg_ft[c * LG_QD + slot] = lg_now();
    lg_q[c] = q + 1;
    lg_tick();
    lg_ssent = wadd(lg_ssent, txs);
    return lost;
}

// Whether the bytes at p of b are "content-length:", ignoring case.
@span(b, LG_BUFN) fn lg_at(b: u64, p: u64) -> u64 {
    if p < LG_BUFN {
        return load8(b + p);
    }
    return 0;
}

@span(b, LG_BUFN) fn lg_ieq(b: u64, p: u64) -> u64 {
    let i = 0;
    while i < 24 && lg_cl[i] != 0 fuel 24 {
        let c = lg_at(b, wadd(p, i));
        if c >= 'A' && c <= 'Z' {
            c = c + 32;
        }
        if c != lg_cl[i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// 1 for "result": at p, 2 for "error":, else 0 (p .. e readable).
@span(b, LG_BUFN) @pre(e <= LG_RCAP) fn lg_key(b: u64, p: u64, e: u64) -> u64 {
    if e >= 9 && p <= e - 9 && load8(b + p + 1) == 'r' && load8(b + p + 2) == 'e' && load8(b + p + 3) == 's' && load8(b + p + 7) == '"' && load8(b + p + 8) == ':' {
        return 1;
    }
    if e >= 8 && p <= e - 8 && load8(b + p + 1) == 'e' && load8(b + p + 2) == 'r' && load8(b + p + 3) == 'r' && load8(b + p + 6) == '"' && load8(b + p + 7) == ':' {
        return 2;
    }
    return 0;
}

// The "result": keys in b[from..to); the "error": keys into lg_cer. Eight
// bytes a step: only words holding a '"' are looked at byte by byte.
@span(b, LG_BUFN) @pre(from <= to && to <= LG_RCAP) fn lg_count(b: u64, from: u64, to: u64) -> u64 {
    let ok = 0;
    let er = 0;
    let i = from;
    if to >= 8 {
        let lim = to - 8;
        while i <= lim fuel 1073741824 {
            let v = load64(b + i) ^ 0x2222222222222222;
            if (wsub(v, 0x0101010101010101) & (v ^ 0xffffffffffffffff) & 0x8080808080808080) != 0 {
                let j = 0;
                while j < 8 fuel 8 {
                    if load8(b + i + j) == '"' {
                        let x = lg_key(b, i + j, to);
                        if x == 1 {
                            ok = wadd(ok, 1);
                        } else if x == 2 {
                            er = wadd(er, 1);
                        }
                    }
                    j = j + 1;
                }
            }
            i = i + 8;
        }
    }
    let r = 0;
    while i < to && r < 8 fuel 8 {
        if load8(b + i) == '"' {
            let x = lg_key(b, i, to);
            if x == 1 {
                ok = wadd(ok, 1);
            } else if x == 2 {
                er = wadd(er, 1);
            }
        }
        i = i + 1;
        r = r + 1;
    }
    lg_cer = er;
    return ok;
}

// The next response on connection c (its buffer b), when it is whole:
// counted against the oldest request in flight, which it ends; returns 1.
// 0: not whole yet.
@span(b, LG_BUFN) @pre(c < LG_MAXC) fn lg_take(b: u64, c: u64) -> u64 {
    let off = lg_off[c];
    let n = lg_n[c];
    let he = 0;
    let i = off + 3;
    while i < n fuel LG_RCAP {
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
        rt_fatal(6);
        return 0;
    }
    let cl = LG_U64;
    i = 0;
    while i < hn fuel 65536 {
        let p = off + i;
        if lg_at(b, p) == 10 && lg_ieq(b, p + 1) == 1 {
            let j = p + 16;
            let q = 0;
            while q < 16 && lg_at(b, j) == ' ' fuel 16 {
                j = j + 1;
                q = q + 1;
            }
            cl = 0;
            q = 0;
            while q < 20 fuel 20 {
                let ch = lg_at(b, j);
                if ch < '0' || ch > '9' {
                    break;
                }
                if cl > 1844674407370955160 {
                    // the old cl * 10 + .. trapped
                    rt_fatal(6);
                    return 0;
                }
                cl = cl * 10 + (ch - '0');
                j = j + 1;
                q = q + 1;
            }
        }
        i = i + 1;
    }
    if cl == LG_U64 || cl > LG_RCAP {
        return 0;
    }
    let end = he + cl;
    if end <= n && he <= end {
        let qh = lg_qh[c];
        let w = wsub(lg_now(), lg_ft[c * LG_QD + qh]);
        let txs = lg_bn(lg_pop(c));
        lg_off[c] = end;
        if lg_at(b, off + 9) != '2' || lg_at(b, off + 10) != '0' || lg_at(b, off + 11) != '0' {
            lg_answer(0, txs, w);
            lg_show(b, off, wsub(end, off));
            return 1;
        }
        let ok = lg_count(b, he, end);
        let er = lg_cer;
        if wadd(ok, er) < txs {
            er = wsub(txs, ok);
        }
        lg_answer(ok, er, w);
        if er > 0 {
            // from the first error's object
            let x = he;
            if end >= 8 {
                let lim = end - 8;
                while x <= lim && lg_key(b, x, end) != 2 fuel LG_RCAP {
                    x = x + 1;
                }
            }
            lg_show(b, x, wsub(end, x));
        }
        return 1;
    }
    return 0;
}

// Reads what connection c (its buffer b) has; returns the requests it
// ended (answered or lost).
@span(b, LG_BUFN) @pre(c < LG_MAXC) fn lg_read(b: u64, c: u64) -> u64 {
    let off = lg_off[c];
    let n0 = lg_n[c];
    if off > 0 && n0 + 1048576 > LG_RCAP {
        if off > n0 {
            rt_fatal(6);
            return 0;
        }
        let m = n0 - off;
        hd_copy(mem_sl(b, LG_BUFN, 0, m), mem_sl(b, LG_BUFN, off, m), m);
        lg_n[c] = m;
        lg_off[c] = 0;
    }
    let nn = lg_n[c];
    let b2 = mem_sl(b, LG_BUFN, 0, LG_RCAP);
    let k = syscall6(0, wsub(lg_fd[c], 1), b2 + nn, LG_RCAP - nn, 0, 0, 0);
    if lg_bad(k) || k == 0 || nn == LG_RCAP || k > LG_RCAP {
        return lg_lose(b, c);
    }
    let n2 = nn + k;
    if n2 > LG_RCAP {
        return lg_lose(b, c);
    }
    lg_n[c] = n2;
    let ended = 0;
    while ended < LG_QD && lg_q[c] > 0 && lg_take(b, c) == 1 fuel LG_QD {
        ended = ended + 1;
    }
    if lg_off[c] == lg_n[c] {
        lg_off[c] = 0;
        lg_n[c] = 0;
    }
    return ended;
}

// " <name>=<v>", the name at k (a NUL-terminated key of at most 15 bytes).
@span(k, 16) fn lg_kv(k: u64, v: u64) -> u64 {
    put(' ');
    let i = 0;
    while i < 16 && load8(k + i) != 0 fuel 16 {
        put(load8(k + i));
        i = i + 1;
    }
    put('=');
    put_num(v);
    return 0;
}

// write-accounting: begin
fn lg_wreport() -> u64 {
    let k = bufaddr(lg_wkeys);
    lg_kv(k + 0, lg_wc[0]);
    lg_kv(k + 9, lg_wc[1]);
    lg_kv(k + 18, lg_wc[2]);
    lg_kv(k + 26, lg_wc[3]);
    lg_kv(k + 33, lg_wc[4]);
    lg_kv(k + 43, lg_wc[5]);
    lg_kv(k + 53, lg_wc[6]);
    lg_kv(k + 63, lg_wc[7]);
    lg_kv(k + 72, lg_wc[8]);
    lg_kv(k + 80, lg_wc[9]);
    lg_kv(k + 89, lg_wc[10]);
    lg_kv(k + 97, lg_wsat);
    return 0;
}

// write-accounting: end
fn lg_line(t: u64, partial: u64) -> u64 {
    let kk = bufaddr(lg_k);
    put('B');
    put(' ');
    put_num(t);
    lg_kv(kk, lg_ssent);
    lg_kv(kk + 5, lg_sok);
    lg_kv(kk + 8, lg_serr);
    let swn = lg_swn;
    if swn > 0 {
        lg_kv(kk + 37, lg_swsum / swn / 1000000);
    } else {
        lg_kv(kk + 37, 0);
    }
    if partial != 0 {
        lg_kv(bufaddr(lg_bkey), 1);
    }
    put(10);
    flush();
    lg_swsum = 0;
    lg_swn = 0;
    lg_ssent = 0;
    lg_sok = 0;
    lg_serr = 0;
    return 0;
}

// The input file named by argv 2, read whole into f (LG_FCAP bytes
// mapped); its size.
@span(f, LG_FCAP) fn lg_load(f: u64) -> u64 {
    let n = sys_argv_raw(2);
    let z = n;
    if z > 1023 {
        z = 1023;
    }
    sys_arg[z] = 0;
    let size = sys_read_file(bufaddr(sys_arg), f, LG_FCAP);
    if size == LG_U64 || size == 0 {
        exit(1);
    }
    return size;
}

// Blasts the input's batches (argument checks done by main).
@pre(conns >= 1 && conns <= LG_MAXC && batch >= 1 && depth >= 1 && depth <= LG_QD) fn lg_run(conns: u64, batch: u64, rate: u64, secs: u64, depth: u64) -> u64 {
    let fm = nd_mmap_shared(LG_FCAP);
    let size = lg_load(fm);
    if size > LG_FCAP {
        rt_fatal(3);
        return 0;
    }
    let f = mem_sl(fm, LG_FCAP, 0, size);
    let nb = lg_render(f, size, batch);
    if nb == 0 {
        exit(1);
    }
    let per = batch;
    if lg_cnt < per {
        per = lg_cnt;
    }
    // Each call adds <128 bytes besides its word (including a 20-digit
    // u64 ID and comma); header/brackets fit in 128. Check the arithmetic
    // before allocating the single reusable buffer.
    let longest = lg_long;
    if longest > 0xffffffffffffffff - 128 || per > (0xffffffffffffffff - 128) / (longest + 128) {
        exit(1);
    }
    let dn = wadd(128, wmul(per, wadd(longest, 128)));
    let d = nd_mmap(dn);
    let pooln = conns * LG_BUFN;
    let pool = nd_mmap(pooln);
    let pfd = bufaddr(lg_pfd);
    let c = 0;
    while c < conns fuel LG_MAXC {
        lg_fd[c] = wadd(lg_connect(c), 1);
        c = c + 1;
    }
    let t0 = lg_now();
    let u0 = lg_unix();
    let tw = t0;          // the last write's
    let next = 0;         // the next batch
    let sent = 0;         // transactions written
    let live = 0;         // requests in flight
    lg_bt0 = t0;
    lg_bu0 = u0;
    lg_bsec = 0;
    let stop = 0;
    let turns = 0;
    while turns < 1073741824 && ((next < nb && stop == 0) || live > 0) fuel 1073741824 {
        turns = turns + 1;
        let now = lg_now();
        if secs > 0 && wsub(now, t0) >= wmul(secs, 1000000000) {
            stop = 1;
        }
        // start what the rate allows on connections with room
        let wait = 0;
        let wrote = next;
        c = 0;
        while c < conns && next < nb && stop == 0 && wait == 0 fuel LG_MAXC {
            // lg_write can empty the queue on loss: bound attempts, not occupancy.
            let issued = 0;
            let cb = mem_sl(pool, pooln, c * LG_BUFN, LG_BUFN);
            while issued < LG_QD && lg_q[c] < depth && next < nb fuel LG_QD {
                issued = issued + 1;
                let bn = lg_bn(next);
                if rate > 0 && wmul(wadd(sent, bn), 1000) > wmul(rate, wsub(now, t0) / 1000000 + 1) {
                    wait = 1;
                    break;
                }
                sent = wadd(sent, bn);
                live = wsub(wadd(live, 1), lg_write(c, next, f, size, d, dn, cb));
                next = next + 1;
            }
            c = c + 1;
        }
        if next > wrote {
            tw = lg_now();
        }
        c = 0;
        while c < conns fuel LG_MAXC {
            if lg_q[c] > 0 {
                store64(pfd + c * 8, wsub(lg_fd[c], 1) | (1 << 32));
            } else {
                store64(pfd + c * 8, 0xffffffff);
            }
            c = c + 1;
        }
        let to = 1000;
        if wait == 1 {
            to = 1;
        }
        let r = syscall6(7, pfd, conns, to, 0, 0, 0);
        if lg_bad(r) {
            r = 0;
        }
        c = 0;
        while c < conns && r > 0 fuel LG_MAXC {
            if ((load64(pfd + c * 8) >> 48) & 65535) != 0 && lg_q[c] > 0 {
                live = wsub(live, lg_read(mem_sl(pool, pooln, c * LG_BUFN, LG_BUFN), c));
            }
            c = c + 1;
        }
        lg_tick();
    }
    lg_tick();
    lg_line(wadd(lg_bu0, lg_bsec), 1);
    let ms = wsub(lg_now(), t0) / 1000000;
    let wms = wsub(tw, t0) / 1000000;
    if ms == 0 {
        ms = 1;
    }
    if wms == 0 {
        wms = 1;
    }
    let kk = bufaddr(lg_k);
    put('T');
    lg_kv(kk, sent);
    lg_kv(kk + 5, lg_ok);
    lg_kv(kk + 8, lg_err);
    lg_kv(kk + 12, next);
    lg_kv(kk + 20, ms);
    lg_kv(kk + 23, wmul(sent, 1000) / wms);
    lg_kv(kk + 31, wmul(wadd(lg_ok, lg_err), 1000) / ms);
    let wn = lg_wn;
    if wn > 0 {
        lg_kv(kk + 37, lg_wsum / wn / 1000000);
    } else {
        lg_kv(kk + 37, 0);
    }
    lg_kv(kk + 45, lg_wmax / 1000000);
    // what the rate asked over the writes and was not written: the
    // connections' requests in flight (depth) were all waiting on answers
    let want = wmul(rate, wms) / 1000;
    if want > wadd(sent, batch) {
        lg_kv(kk + 54, wsub(want, sent));
    } else {
        lg_kv(kk + 54, 0);
    }
    // write-accounting: begin
    lg_wreport();
    // write-accounting: end
    put(10);
    flush();
    return 0;
}

fn main() -> u64 {
    if argc() < 6 {
        exit(1);
    }
    lg_addr();
    let conns = lg_num(3);
    let batch = lg_num(4);
    let rate = lg_num(5);
    let secs = 0;
    if argc() > 6 {
        secs = lg_num(6);
    }
    let depth = 1;
    if argc() > 7 {
        depth = lg_num(7);
    }
    if conns >= 1 && conns <= LG_MAXC && batch >= 1 && depth >= 1 && depth <= LG_QD {
        lg_run(conns, batch, rate, secs, depth);
    } else {
        exit(1);
    }
    return 0;
}
