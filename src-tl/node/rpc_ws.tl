// WebSocket JSON-RPC for the follower (node/rpc_http.tl's listener, RFC
// 6455 through node/ws.tl): an HTTP request with "Upgrade: websocket" and a
// Sec-WebSocket-Key is answered 101 and its connection kept (RW_N at most);
// each text or binary message from it is one JSON-RPC request or batch
// (node/rpc.tl rpc_handle), answered with one text frame. A message may come
// in fragments (a first frame without FIN, continuation frames, the last
// with FIN; RFC 6455 5.4), reassembled in the connection's own buffer, with
// control frames between them answered at once: ping gets pong, close gets
// close. An unmasked frame, reserved bits, a continuation outside a
// message, a new message inside one, a fragmented or over-long control
// frame, a reserved opcode or a message past RW_IN fails the connection
// with close 1000, as jsonrpsee (soketto) closes on a protocol error.
// Subscriptions as reth serves them (crates/rpc/rpc/src/eth/pubsub.rs,
// rpc-eth-api's subscriptions.rs, jsonrpsee): eth_subscribe newHeads (each imported block's header,
// eth_getHeaderByNumber's object), logs with an optional filter (each
// matching log of each imported block, one notification per log),
// newPendingTransactions (each hash the pool announces, or with true each
// transaction pending as it was added, node/rpc_pool.tl), syncing (false,
// sent after the subscription's id: the follower never reports syncing, and
// reth sends again only when that changes) and transactionReceipts,
// accepted but never notified; eth_unsubscribe of the connection's own ids.
// A reorg (node/rpc.tl rpc_after_block given a block at or below the head
// with another hash) first sends each logs subscription the dropped blocks'
// matching logs with removed true, oldest block first, then the new
// blocks' logs and headers as they import, the order of reth's
// CanonStateNotification::Reorg (reverted chain, then committed); newHeads
// gets only the new chain's headers.
// Notifications are
// {"jsonrpc":"2.0","method":"eth_subscription","params":{"subscription":id,"result":...}},
// written into their own buffer (the request being answered keeps rj). Ids
// come from node/rpc_filter.tl's generator. Over HTTP or J lines the two
// methods answer -32603 "Internal error", as jsonrpsee does. Names rw_.

@deterministic;

const RW_N = 64;
const RW_IN = 1048576;
const RW_SUBS = 256;
const RW_JCAP = 16384;
const RW_BUFN = 67108864;        // RW_N * RW_IN
const RW_IDN = 4096;             // RW_SUBS * 16
const RW_JSN = 4194304;          // RW_SUBS * RW_JCAP
const RW_NB = RJ_CAP;            // notification buffer: rw_begin makes it rj, which rj_b bounds by RJ_CAP
// A subscription slot's kind (rw_kind holds it; Free = an unused slot).
enum SubKind {
    Free,
    Heads,       // newHeads
    Logs,        // logs
    Pending,     // newPendingTransactions (hashes)
    PendingFull, // newPendingTransactions, true (full transactions)
    Quiet,       // accepted, never notified (receipts)
    Sync,        // syncing
}

var rw_fd: [u64; RW_N];          // fd + 1, 0 free
var rw_bn: [Len; RW_N];
var rw_buf: u64;                 // RW_N x RW_IN
var rw_asm: u64;                 // RW_N x RW_IN: a fragmented message so far
var rw_an: [u64; RW_N];
var rw_aop: [u64; RW_N];         // its opcode, 0 when none is open
var rw_snew: [u64; 16];          // syncing subscriptions made by the request
var rw_nsnew: u64;               // being answered, notified after its answer
var rw_cur: u64;                 // the connection being answered + 1
var rw_nconn: u64;
var rw_kind: [u64; RW_SUBS];     // 0 free: the WsSub park table
var rw_conn: [u64; RW_SUBS];
var rw_jlen: [u64; RW_SUBS];
var rw_id: u64;                  // RW_SUBS x 16
var rw_json: u64;                // RW_SUBS x RW_JCAP: a logs filter
var rw_nsub: u64;
var rw_nb: u64;                  // notification buffer

// A subscription as a session (docs/TYPESTATE.md, "Parking"): its token is
// its kind (a SubKind other than Free), parked in rw_kind from
// eth_subscribe until eth_unsubscribe or its connection's close takes it
// out and ends it. Only these transitions store into rw_kind (122), so a
// slot cannot be freed without rw_sub_end counting the subscription out,
// nor taken without rw_sub_on. The tokens end with the process (no
// "outlives;"), so an exit with subscriptions parked is not an error and
// the table needs no drain.
session WsSub {
    -> WsSubOn by rw_sub_on;
    WsSubOn -> by rw_sub_park;
    -> WsSubOn by rw_sub_unpark;
    WsSubOn -> by rw_sub_end;
    parks rw_kind;
}

// A new subscription of kind k (0 for Free: none).
fn rw_sub_on(k: u64) -> WsSubOn {
    return k;
}

// Subscription t parked in slot j.
fn rw_sub_park(j: u64, t: WsSubOn) -> u64 {
    if j >= RW_SUBS {
        rt_fatal(99);
        return 0;
    }
    rw_kind[j] = t;
    return 0;
}

// The subscription in slot j taken out (0 when the slot is free).
fn rw_sub_unpark(j: u64) -> WsSubOn {
    if j >= RW_SUBS {
        rt_fatal(99);
        return 0;
    }
    let t = rw_kind[j];
    rw_kind[j] = 0;
    return t;
}

// Subscription t ended: counted out.
fn rw_sub_end(t: WsSubOn) -> u64 {
    if rw_nsub > 0 {
        rw_nsub = rw_nsub - 1;
    }
    return 0;
}
var rw_hd: u64;                  // 512: response head / frame header
var rw_sv_rj: u64;
var rw_sv_n: u64;
var rw_sv_need: u64;
var rw_sv_after: u64;
var rw_sv_full: u64;

var rw_k_upgrade: [u8; 16] = "upgrade:";
var rw_k_key: [u8; 24] = "sec-websocket-key:";
var rw_websocket: [u8; 16] = "websocket";
var rw_101: [u8; 128] = "HTTP/1.1 101 Switching Protocols|Upgrade: websocket|Connection: Upgrade|Sec-WebSocket-Accept: ";
var rn_subscribe: [u8; 16] = "eth_subscribe";
var rn_unsubscribe: [u8; 16] = "eth_unsubscribe";
var rk_subscription: [u8; 16] = "subscription";
var rw_m_sub: [u8; 24] = "eth_subscription";
var rw_m_internal: [u8; 16] = "Internal error";
var rw_v_heads: [u8; 16] = "newHeads";
var rw_v_logs: [u8; 8] = "logs";
var rw_v_pend: [u8; 24] = "newPendingTransactions";
var rw_v_sync: [u8; 8] = "syncing";
var rw_v_rcpt: [u8; 24] = "transactionReceipts";
var rw_m_var1: [u8; 24] = "unknown variant `";
var rw_m_var2: [u8; 128] = "`, expected one of `newHeads`, `logs`, `newPendingTransactions`, `syncing`, `transactionReceipts` at line 1 column ";

@total @once fn rw_init() -> u64 {
    if rw_buf != 0 {
        return 0;
    }
    rw_buf = nd_mmap(RW_BUFN);
    nd_pool_note(rw_buf, RW_BUFN, ND_P_RW_BUF);
    rw_asm = nd_mmap(RW_BUFN);
    nd_pool_note(rw_asm, RW_BUFN, ND_P_RW_ASM);
    rw_id = nd_mmap(RW_IDN);
    rw_json = nd_mmap(RW_JSN);
    rw_nb = nd_mmap(RW_NB);
    rw_hd = nd_alloc(512);
    return 0;
}

// The buffers rw_init maps, by connection or subscription: each halts when
// its mapping is missing or the index is out of range (callers check the
// index first; the mapping after rt_fatal is never reached).
var rw_halt: [u8; 16];
@span(return, RW_IN) fn rw_inb(i: u64) -> u64 {        // connection i's frames
    if rw_buf != 0 && i < RW_N {
        return mem_sl(rw_buf, RW_BUFN, i * RW_IN, RW_IN);
    }
    rt_fatal(99);
    return mem_sl(bufaddr(rw_halt), 16, 0, RW_IN);
}

@span(return, RW_IN) fn rw_asmb(i: u64) -> u64 {       // its fragmented message
    if rw_asm != 0 && i < RW_N {
        return mem_sl(rw_asm, RW_BUFN, i * RW_IN, RW_IN);
    }
    rt_fatal(99);
    return mem_sl(bufaddr(rw_halt), 16, 0, RW_IN);
}

@span(return, 16) fn rw_idb(j: u64) -> u64 {           // subscription j's id
    if rw_id != 0 && j < RW_SUBS {
        return mem_sl(rw_id, RW_IDN, j * 16, 16);
    }
    rt_fatal(99);
    return mem_sl(bufaddr(rw_halt), 16, 0, 16);
}

@span(return, RW_JCAP) fn rw_jsb(j: u64) -> u64 {      // its logs filter
    if rw_json != 0 && j < RW_SUBS {
        return mem_sl(rw_json, RW_JSN, j * RW_JCAP, RW_JCAP);
    }
    rt_fatal(99);
    return mem_sl(bufaddr(rw_halt), 16, 0, RW_JCAP);
}

@span(return, 512) fn rw_hdb() -> u64 {                // response head / frame header
    if rw_hd != 0 {
        return mem_sl(rw_hd, 512, 0, 512);
    }
    rt_fatal(99);
    return mem_sl(bufaddr(rw_halt), 16, 0, 512);
}

@span(return, RW_NB) fn rw_nbb() -> u64 {              // notification buffer
    if rw_nb != 0 {
        return mem_sl(rw_nb, RW_NB, 0, RW_NB);
    }
    rt_fatal(99);
    return mem_sl(bufaddr(rw_halt), 16, 0, RW_NB);
}

// ---- connections -------------------------------------------------------------

// The value after header name k (lower case, with its colon; a kn-byte
// literal) in the head h..h+n: its offset from h in rw_vo and length in
// rw_vn; 1 when present. Runs of more than 256 spaces or values over 4096
// bytes end the scan there (they trapped on fuel before).
var rw_vo: u64;
var rw_vn: u64;
@span(h, n, k, kn) fn rw_header(h: u64, n: u64, k: u64, kn: u64) -> u64 {
    let kl = rh_lit_len(k, kn);
    if kl > kn {
        return 0;                       // never: rh_lit_len stays within kn
    }
    let p = 0;
    while p < n && n - p > kl && p < 65536 fuel 65536 {
        let at = 1;
        if p > 0 {
            let pm = p - 1;
            if pm < n {
                if span_ld8(h, n, pm) != 10 {
                    at = 0;
                }
            }
        }
        let r = n - p;
        if at == 1 && rh_ieq(mem_sl(h, n, p, r), r, k, kn) == 1 {
            let q = p + kl;
            let c = 0;
            while q < n && c < 256 fuel 256 {
                if span_ld8(h, n, q) != ' ' {
                    break;
                }
                q = q + 1;
                c = c + 1;
            }
            let e = q;
            c = 0;
            while e < n && c < 4096 fuel 4096 {
                let ch = span_ld8(h, n, e);
                if ch == 13 || ch == 10 {
                    break;
                }
                e = e + 1;
                c = c + 1;
            }
            c = 0;
            while e > q && c < 256 fuel 256 {
                let em = e - 1;
                if em >= n {
                    break;                  // never: e <= n here
                }
                if span_ld8(h, n, em) != ' ' {
                    break;
                }
                e = e - 1;
                c = c + 1;
            }
            if e < q {
                return 0;               // never: e starts at q and stays above it
            }
            rw_vo = q;
            rw_vn = e - q;
            return 1;
        }
        p = p + 1;
    }
    return 0;
}

// node/rpc_http.tl rh_serve: the request head at h (n bytes) on fd; when it
// asks for a WebSocket, answers 101, keeps the connection (with the en extra
// bytes at extra already read after the head) and returns 1; else 0.
@span(h, n, extra, en) fn rws_try_upgrade(fd: u64, h: u64, n: u64, extra: u64, en: u64) -> u64 {
    rw_init();
    if rw_header(h, n, bufaddr(rw_k_upgrade), 16) == 0 || rw_vn != 9 {
        return 0;
    }
    if rh_ieq(mem_sl(h, n, rw_vo, 9), 9, bufaddr(rw_websocket), 16) == 0 {
        return 0;
    }
    if rw_header(h, n, bufaddr(rw_k_key), 24) == 0 || rw_vn == 0 || rw_vn > 64 {
        return 0;
    }
    let kn = rw_vn;
    let key = mem_sl(h, n, rw_vo, kn);
    let i = 0;
    while i < RW_N && rw_fd[i] != 0 fuel RW_N {
        i = i + 1;
    }
    if i >= RW_N || en > RW_IN || fd >= 4294967295 {
        return 0;
    }
    let hd = rw_hdb();
    let o = rh_crlf(hd, 512, bufaddr(rw_101), 128);
    if o > 480 {
        return 0;                       // never: the 101 head is 97 bytes
    }
    let w = rws_accept(key, kn, mem_sl(hd, 512, o, 28));
    if w > 28 {
        return 0;                       // never: the accept value is 28 bytes
    }
    o = o + w;
    store8(hd + o, 13);
    store8(hd + o + 1, 10);
    store8(hd + o + 2, 13);
    store8(hd + o + 3, 10);
    let tot = o + 4;
    if rh_write(fd, mem_sl(hd, 512, 0, tot), tot) != 0 {
        return 0;
    }
    rw_fd[i] = fd + 1;
    mem_copy(rw_inb(i), extra, en);
    rw_bn[i] = en;
    rw_an[i] = 0;
    rw_aop[i] = 0;
    let nc = rw_nconn;
    if nc < RW_N {
        rw_nconn = nc + 1;
    }
    rw_frames(i);
    return 1;
}

@nondeterministic("closes a WebSocket client's socket and ends its subscriptions: depends on clients") fn rw_close(i: u64) -> u64 {
    if i >= RW_N {
        return 0;
    }
    let f = rw_fd[i];
    if f == 0 {
        return 0;
    }
    syscall6(3, f - 1, 0, 0, 0, 0, 0);
    rw_fd[i] = 0;
    rw_bn[i] = 0;
    rw_an[i] = 0;
    rw_aop[i] = 0;
    if rw_nconn > 0 {
        rw_nconn = rw_nconn - 1;
    }
    let j = 0;
    while j < RW_SUBS fuel RW_SUBS {
        if SubKind(rw_kind[j]) != SubKind.Free && rw_conn[j] == i {
            let t = rw_sub_unpark(j);
            if t != 0 {
                rw_sub_end(t);
            }
        }
        j = j + 1;
    }
    return 0;
}

// One frame of opcode op with the n bytes at p to connection i; 1 when the
// connection failed (and was closed).
@span(p, n) fn rw_send(i: u64, op: u64, p: u64, n: u64) -> u64 {
    if i >= RW_N {
        return 1;
    }
    let f = rw_fd[i];
    if f == 0 {
        return 1;
    }
    let hd = rw_hdb();
    let h = wsf_head(hd, op, n, WSF_NOMASK);
    if h > 14 {
        return 1;                       // never: a header is at most 14 bytes
    }
    if rh_write(f - 1, mem_sl(hd, 512, 0, h), h) != 0 || rh_write(f - 1, p, n) != 0 {
        rw_close(i);
        return 1;
    }
    return 0;
}

// Fails connection i: close frame with status st, then the socket.
var rw_cst: [u8; 2];
fn rw_fail(i: u64, st: u64) -> u64 {
    rw_cst[0] = (st >> 8) & 255;
    rw_cst[1] = st & 255;
    rw_send(i, 8, bufaddr(rw_cst), 2);
    return rw_close(i);
}

// One whole message (n bytes at p) from connection i: its answer, then the
// first notification of each syncing subscription it made; 1 when the
// connection failed.
@span(p, n) fn rw_message(i: u64, p: u64, n: u64) -> u64 {
    if i >= RW_N {
        return 1;
    }
    rw_cur = i + 1;
    rw_nsnew = 0;
    rpc_handle(p, n);
    rw_cur = 0;
    let rn = rj_n;
    if rn > RJ_CAP {
        return 1;                       // never: rj_b keeps rj_n below RJ_CAP
    }
    if rw_send(i, 1, mem_sl(rj_mem(), RJ_CAP, 0, rn), rn) != 0 {
        return 1;
    }
    let k = 0;
    while k < rw_nsnew && k < 16 fuel 16 {
        let j = rw_snew[k];
        if j < RW_SUBS && SubKind(rw_kind[j]) == SubKind.Sync {
            rw_begin(j);
            rj_bool(0);
            rw_end(j);
        }
        k = k + 1;
    }
    rw_nsnew = 0;
    return rw_fd[i] == 0;
}

// The whole frames buffered for connection i. Each pass takes one frame of
// at least two bytes off the buffer, so RW_IN passes empty it.
fn rw_frames(i: u64) -> u64 {
    if i >= RW_N {
        return 0;
    }
    let b = rw_inb(i);
    let a = rw_asmb(i);
    let it = 0;
    while rw_fd[i] != 0 && it < RW_IN fuel RW_IN {
        it = it + 1;
        let bn = rw_bn[i];
        if bn > RW_IN {
            return rw_fail(i, 1000);    // never: reads stop at RW_IN
        }
        let t = wsf_parse(b, bn);
        if t == 0 {
            if bn == RW_IN {
                rw_fail(i, 1000);
            }
            return 0;
        }
        let off = wsf_off;
        let ln = wsf_len;
        if t > bn || off > t || ln > t - off {
            return rw_fail(i, 1000);    // never: wsf_parse returns a whole frame
        }
        wsf_unmask(mem_sl(b, RW_IN, 0, bn), bn);
        if (load8(b) & 112) != 0 || wsf_mask == 0 {
            // RSV1-3 without an extension that defines them, or a client
            // frame without its mask (RFC 6455 5.1)
            return rw_fail(i, 1000);
        }
        let pay = mem_sl(b, RW_IN, off, ln);
        let op = wsf_op;
        if op == 1 || op == 2 {
            if rw_aop[i] != 0 {
                return rw_fail(i, 1000);
            }
            if wsf_fin == 1 {
                if rw_message(i, pay, ln) != 0 {
                    return 0;
                }
            } else {
                mem_copy(a, pay, ln);
                rw_an[i] = ln;
                rw_aop[i] = op;
            }
        } else if op == 0 {
            if rw_aop[i] == 0 {
                return rw_fail(i, 1000);
            }
            let an = rw_an[i];
            if an > RW_IN || ln > RW_IN - an {
                return rw_fail(i, 1000);
            }
            mem_copy(mem_sl(a, RW_IN, an, ln), pay, ln);
            rw_an[i] = an + ln;
            if wsf_fin == 1 {
                let mn = an + ln;
                rw_an[i] = 0;
                rw_aop[i] = 0;
                if rw_message(i, mem_sl(a, RW_IN, 0, mn), mn) != 0 {
                    return 0;
                }
            }
        } else if op == 8 || op == 9 || op == 10 {
            if wsf_fin == 0 || ln > 125 {
                return rw_fail(i, 1000);
            }
            if op == 9 {
                rw_send(i, 10, pay, ln);
            } else if op == 8 {
                rw_send(i, 8, bufaddr(rw_cst), 0);
                rw_close(i);
                return 0;
            }
        } else {
            return rw_fail(i, 1000);
        }
        // drop the frame (a failed pong closed the connection and emptied
        // its buffer)
        let bn2 = rw_bn[i];
        if t > bn2 || bn2 > RW_IN {
            return 0;
        }
        let rest = bn2 - t;
        mem_copy(b, mem_sl(b, RW_IN, t, rest), rest);
        rw_bn[i] = rest;
    }
    return 0;
}

// Connection i is readable (node/rpc_http.tl rh_wait).
@nondeterministic("reads WebSocket bytes from a client socket and parses its frames: input from clients") fn rws_readable(i: u64) -> u64 {
    if i >= RW_N {
        return 0;
    }
    let f = rw_fd[i];
    let bn = rw_bn[i];
    if f == 0 || bn > RW_IN {
        return rw_close(i);
    }
    let room = RW_IN - bn;
    let r = syscall6(0, f - 1, mem_sl(rw_inb(i), RW_IN, bn, room), room, 0, 0, 0);
    if sk_bad(r) || r == 0 || r > room {
        return rw_close(i);
    }
    rw_bn[i] = bn + r;
    return rw_frames(i);
}

// ---- notifications --------------------------------------------------------------

fn rw_begin(j: u64) -> u64 {
    rw_sv_rj = rj;
    rw_sv_n = rj_n;
    rw_sv_need = rj_need;
    rw_sv_after = rj_afterkey;
    rw_sv_full = rj_full;
    rj = rw_nb;
    rj_n = 0;
    rj_need = 0;
    rj_afterkey = 0;
    rj_full = 0;
    rj_obj();
    rj_key(rk_jsonrpc); rj_strz(rk_v20);
    rj_key(rk_method); rj_strz(rw_m_sub);
    rj_key(rk_params);
    rj_obj();
    rj_key(rk_subscription); rj_qty_be(rw_idb(j), 16);
    rj_key(rk_result);
    return 0;
}

fn rw_end(j: u64) -> u64 {
    rj_end_obj();
    rj_end_obj();
    let rn = rj_n;
    if rj_full == 0 && j < RW_SUBS && rn <= RJ_CAP {
        rw_send(rw_conn[j], 1, mem_sl(rj_mem(), RJ_CAP, 0, rn), rn);
    }
    rj = rw_sv_rj;
    rj_n = rw_sv_n;
    rj_need = rw_sv_need;
    rj_afterkey = rw_sv_after;
    rj_full = rw_sv_full;
    return 0;
}

// The logs of the opened block (rpc_open) that pass subscription j's filter
// (removed as node/rpc.tl's rpc_log_removed says).
fn rw_logs(j: u64) -> u64 {
    if j >= RW_SUBS {
        return 0;
    }
    let jn = rw_jlen[j];
    if jn > RW_JCAP {
        return 0;                       // never: m_subscribe keeps it within
    }
    rpc_filter(mem_sl(rw_jsb(j), RW_JCAP, 0, jn), jn);
    let ntx = load64(rpc_hdr() + 8);
    let li = 0;
    let k = 0;
    while k < ntx && k < IMP_MAX_TX fuel IMP_MAX_TX {
        let nl = rpc_logs_of(k);
        if nl > 1048576 || li > 1099511627776 {
            return 0;                   // never: rpc_logs_of counts < 2^20 a tx
        }
        let q = rpc_lg;
        let qe = rpc_lg_end;
        let i = 0;
        while i < nl fuel 1048576 {
            rlp_list(q, qe);
            let next = rd_end;
            if rpc_log_match(q, qe) == 1 {
                rw_begin(j);
                rpc_log_json(q, qe, k, li + i);
                rw_end(j);
                // rw_end restored rj; the filter globals are unchanged
            }
            q = next;
            i = i + 1;
        }
        li = li + nl;
        k = k + 1;
    }
    return 0;
}

// newHeads' object: eth_getHeaderByNumber's with the block's size before
// timestampMillis (reth's Header<TempoHeader> with its size).
var rw_k_tsm: [u8; 24] = "\"timestampMillis\"";
fn rw_head_json() -> u64 {
    let at = rj_n;
    rpc_head_json(3);
    let m = rj_mem();
    let n0 = rj_n;
    if n0 > RJ_CAP - 16 || at > n0 {
        return 0;                       // never: rj_b keeps rj_n below RJ_CAP - 16
    }
    let p = n0;
    let c = 0;
    while p > at && c < RJ_CAP fuel RJ_CAP {
        p = p - 1;
        c = c + 1;
        if load8(m + p) == '"' && mem_eq(mem_sl(m, RJ_CAP, p, 17), bufaddr(rw_k_tsm), 17) == 1 {
            break;
        }
    }
    if p == at || p > n0 {
        return 0;
    }
    let tn = n0 - p;
    if tn > RW_NB {
        return 0;                       // never: tn <= rj_n < RJ_CAP = RW_NB
    }
    let tail = mem_sl(rw_nbb(), RW_NB, RW_NB - tn, tn);
    mem_copy(tail, mem_sl(m, RJ_CAP, p, tn), tn);
    rj_n = p;
    rj_need = 0;
    rj_afterkey = 0;
    rj_key(rk_size);
    rj_qty(load64(rpc_hdr() + 16));
    rj_b(',');
    rj_raw(tail, tn);
    rj_need = 1;
    return 0;
}

// After an imported block in slot s (node/rpc.tl rpc_after_block).
fn rws_on_block(s: u64) -> u64 {
    if rw_nsub == 0 {
        return 0;
    }
    rs_pool_mark();
    if rpc_open(s) == 0 {
        rs_pool_release();
        return 0;
    }
    let rcpt = (load64(rpc_hdr() + 24) & RS_F_RCPT) != 0;
    let j = 0;
    while j < RW_SUBS fuel RW_SUBS {
        if SubKind(rw_kind[j]) == SubKind.Heads {
            rw_begin(j);
            rw_head_json();
            rw_end(j);
        } else if SubKind(rw_kind[j]) == SubKind.Logs && rcpt {
            rw_logs(j);
        }
        j = j + 1;
    }
    rs_pool_release();
    return 0;
}

// A reorg drops stored blocks from..to (node/rpc.tl rpc_after_block, before
// it forgets them): each logs subscription gets their matching logs with
// removed true, oldest block first (reth's reverted chain, in order). At
// most RS_SLOTS blocks are stored, so at most that many are walked.
fn rws_on_reorg(from: u64, to: u64) -> u64 {
    if rw_nsub == 0 {
        return 0;
    }
    let pn0 = pn;
    let m = from;
    let c = 0;
    while m <= to && c < RS_SLOTS fuel RS_SLOTS {
        let s = rs_slot(m);
        if s != RS_NONE && rpc_open(s) == 1 && (load64(rpc_hdr() + 24) & RS_F_RCPT) != 0 {
            rpc_log_removed = 1;
            let j = 0;
            while j < RW_SUBS fuel RW_SUBS {
                if SubKind(rw_kind[j]) == SubKind.Logs {
                    rw_logs(j);
                }
                j = j + 1;
            }
            rpc_log_removed = 0;
        }
        pn = pn0;
        if m >= to {
            break;
        }
        m = m + 1;
        c = c + 1;
    }
    return 0;
}

// A transaction the pool announced (node/rpc_filter.tl rpc_pending_add):
// its hash, and hd != 0 when it entered pending as it was added.
@total @span(h32, 32) fn rws_on_pending(h32: u64, hd: u64) -> u64 {
    if rw_nsub == 0 {
        return 0;
    }
    let j = 0;
    while j < RW_SUBS fuel RW_SUBS {
        if SubKind(rw_kind[j]) == SubKind.Pending {
            rw_begin(j);
            rj_hex(h32, 32);
            rw_end(j);
        } else if SubKind(rw_kind[j]) == SubKind.PendingFull && hd != 0 {
            rw_begin(j);
            rpc_pending_tx_json(hd, h32);
            rw_end(j);
        }
        j = j + 1;
    }
    return 0;
}

// ---- methods ---------------------------------------------------------------------

fn rw_internal() -> u64 {
    return rpc_fail(1, 32603, rw_m_internal, 16);
}

fn m_subscribe() -> u64 {
    rw_init();
    let cur = rw_cur;
    if cur == 0 {
        return rw_internal();
    }
    if rpc_np < 1 {
        return flt_no_more();
    }
    let n = rpc_pl[0];
    if n > RQ_CAP {
        return rpc_inv();               // never: params fit rq_buf
    }
    let a = rq_param(0, n);
    let kind = SubKind.Free;
    if rq_is_str(a, n, rw_v_heads) == 1 {
        kind = SubKind.Heads;
    } else if rq_is_str(a, n, rw_v_logs) == 1 {
        kind = SubKind.Logs;
    } else if rq_is_str(a, n, rw_v_pend) == 1 {
        kind = SubKind.Pending;
    } else if rq_is_str(a, n, rw_v_sync) == 1 {
        kind = SubKind.Sync;
    } else if rq_is_str(a, n, rw_v_rcpt) == 1 {
        kind = SubKind.Quiet;
    } else if n >= 2 && load8(a) == '"' {
        // serde: unknown variant
        let m = flt_put_lit(0, bufaddr(rw_m_var1), 24);
        let k = 1;
        while k + 1 < n && m < 40 fuel 40 {
            flt_msg[m] = load8(a + k);
            m = m + 1;
            k = k + 1;
        }
        m = flt_put_lit(m, bufaddr(rw_m_var2), 128);
        let col = n;
        let base = rpc_req_base;
        if base != 0 && a <= 18446744073709551615 - n {
            let e = a + n;
            if e > base {
                col = e - base;
            }
        }
        m = flt_put_dec(m, col);
        return flt_serde(m);
    } else {
        return rpc_inv();
    }
    let jo = 0;
    let jn = 0;
    if rpc_np >= 2 {
        let bn = rpc_pl[1];
        if bn > RQ_CAP {
            return rpc_inv();           // never: params fit rq_buf
        }
        let b = rq_param(1, bn);
        let c0 = 0;
        if bn > 0 {
            c0 = load8(b);
        }
        if kind == SubKind.Logs && c0 == '{' {
            if bn > RW_JCAP {
                return rpc_inv();
            }
            if flt_check(b, bn) != 0 {
                return 1;
            }
            jo = b;
            jn = bn;
        } else if kind == SubKind.Pending && bn == 4 && c0 == 't' {
            kind = SubKind.PendingFull;
        } else if bn == 4 && c0 == 'n' {
            // null: no parameters
        } else if kind == SubKind.Pending && bn == 5 && c0 == 'f' {
            // false: hashes
        } else {
            return rpc_inv();
        }
    }
    let j = 0;
    while j < RW_SUBS && SubKind(rw_kind[j]) != SubKind.Free fuel RW_SUBS {
        j = j + 1;
    }
    if j >= RW_SUBS {
        return rw_internal();
    }
    let t = rw_sub_on(kind);
    if t == 0 {
        return rw_internal();          // never: kind is not Free here
    }
    rw_sub_park(j, t);
    rw_conn[j] = cur - 1;
    rw_jlen[j] = jn;
    if jn > 0 {
        mem_copy(rw_jsb(j), jo, jn);
    }
    let hi = flt_rand();
    let lo = flt_rand();
    let p = rw_idb(j);
    let k2 = 0;
    while k2 < 8 fuel 8 {
        store8(p + k2, (hi >> (56 - 8 * k2)) & 255);
        store8(p + 8 + k2, (lo >> (56 - 8 * k2)) & 255);
        k2 = k2 + 1;
    }
    let ns = rw_nsub;
    if ns < RW_SUBS {
        rw_nsub = ns + 1;
    }
    if kind == SubKind.Sync && rw_nsnew < 16 {
        rw_snew[rw_nsnew] = j;
        rw_nsnew = rw_nsnew + 1;
    }
    return rj_qty_be(p, 16);
}

fn m_unsubscribe() -> u64 {
    rw_init();
    let cur = rw_cur;
    if cur == 0 {
        return rw_internal();
    }
    if rpc_np < 1 {
        return flt_no_more();
    }
    let n = rpc_pl[0];
    if n > RQ_CAP {
        return rj_bool(0);              // never: params fit rq_buf
    }
    let a = rq_param(0, n);
    if n < 2 {
        return rj_bool(0);
    }
    if load8(a) != '"' {
        return rj_bool(0);
    }
    let j = 0;
    while j < RW_SUBS fuel RW_SUBS {
        if SubKind(rw_kind[j]) != SubKind.Free && rw_conn[j] == cur - 1 {
            // the id as a quantity, compared with the request's string
            let save = rj_n;
            let sneed = rj_need;
            let saft = rj_afterkey;
            rj_afterkey = 1;
            rj_qty_be(rw_idb(j), 16);
            let n1 = rj_n;
            let same = 0;
            if n1 >= save && n1 - save == n && n1 <= RJ_CAP {
                if mem_eq(mem_sl(rj_mem(), RJ_CAP, save, n), a, n) == 1 {
                    same = 1;
                }
            }
            rj_n = save;
            rj_need = sneed;
            rj_afterkey = saft;
            if same == 1 {
                let t = rw_sub_unpark(j);
                if t != 0 {
                    rw_sub_end(t);
                }
                return rj_bool(1);
            }
        }
        j = j + 1;
    }
    return rj_bool(0);
}

// Called from rpc_dispatch (node/rpc.tl); no method name is longer than
// 65536 bytes.
@roots(report) @span(m, mn) fn rpc_ws_methods(m: u64, mn: u64) -> u64 {
    if mn > 65536 {
        return 0;
    }
    if rq_eq(m, mn, rn_subscribe) == 1 { rpc_extra_ret = m_subscribe(); return 1; }
    if rq_eq(m, mn, rn_unsubscribe) == 1 { rpc_extra_ret = m_unsubscribe(); return 1; }
    return 0;
}
