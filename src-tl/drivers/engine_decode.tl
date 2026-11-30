// RPC intake decode microbenchmark (docs/engine/microbench.md, "RPC intake
// decode"): the CPU each stage of an eth_sendRawTransaction request costs a
// front worker and the admission thread, per transaction, on in-memory
// requests (no sockets, no ring, no state). Built with the follower's sources
// (scripts/node-follow/build.sh with DRIVER=src-tl/drivers/engine_decode.tl)
// by scripts/engine/decode_bench.sh, so every stage runs the node's own
// functions where it has them.
//
// usage: engine_decode [N [RUNS [SYS]]] < lines
// stdin: one signed transaction per line, "0x<EIP-2718 hex>" (or a
// drivers/node_load.tl "X <sender> <kind> 0x<hex>" line); the first N
// (default 20000, at most DBX_MAXN; a tx over DBX_RAW bytes is skipped) are
// used. Each request is built as txgen's bench send sends it (one JSON-RPC
// call per POST, HTTP/1.1 keep-alive, alloy's field order; captured from
// tempo's contrib/bench/txgen bench send):
//   POST / HTTP/1.1\r\ncontent-type: application/json\r\naccept: */*\r\n
//   host: 127.0.0.1:8545\r\ncontent-length: <n>\r\n\r\n
//   {"method":"eth_sendRawTransaction","params":["0x.."],"id":<i>,"jsonrpc":"2.0"}
// and, for the batch100 lines, as 100-call JSON arrays of the same objects.
//
// Each stage runs over all N transactions RUNS times (default 7), after one
// warm-up pass, and prints
//   decode <stage> <best ns/tx> <median ns/tx>
// in process CPU time (clock_gettime(CLOCK_PROCESS_CPUTIME_ID)). Stages:
//   http_head       rh_serve's in-memory part (node/rpc_http.tl), a faithful
//                   copy: rh_serve reads its socket and dispatches, and
//                   rwp_upgrade and rwp_keep read rh_buf, a span global the
//                   checker proves the node's own uses against, which this
//                   driver may not repoint. The CRLF CRLF scan, rwp_upgrade
//                   (a front worker's rhl_req(.., 0, 0)), rws_try_upgrade,
//                   the Content-Length scan and rwp_keep, line for line,
//                   calling the node's checked rh_ieq, rwp_has and
//                   rws_try_upgrade
//   json            rpc_one's parse (node/rpc.tl): rq_ws, rq_get of id,
//                   method and params, rpc_params, rq_eq of the method
//   hex             rq_hex of the raw param into pl_buf
//   keccak          keccak256 of the raw bytes (the tx hash)
//   pl_buf_copy     the raw bytes copied into pl_buf: part of the decode
//                   line, which needs them there (rq_hex writes them there
//                   in the node)
//   decode          rpc_pool.tl pl_decode (rlp_list, copy, codec.tl dec_tx)
//                   between rs_pool_mark and rs_pool_release, after the copy
//   sighash         sighash.tl tx_sighash
//   sig_parse       sig.tl sig_parse of the 0x76 signature
//   recover_scalar  crypto/hooks.tl secp256k1_recover (ecrecover_address)
//   recover_b<k>    the same queued (srq_arm, secp256k1_recover,
//                   srq_disarm) and srq_flush every k (8, 64, 256): the
//                   8-lane IFMA engine through ecrecover_address_batch
//   recover_sender  sighash.tl recover_sender (sighash, parse, scalar
//                   recovery: what pl_admit runs for a 0x76 tx)
//   replay          keccak(payload || sender), handler.tl hd_aa's
//                   expiring-nonce hash, given the signing payload
//   replay_hd       the same as hd_aa computes it: tx_sighash again first
//   answer          the response: rj_* {"jsonrpc","id","result":<hash>}
//                   and rh_serve's head (rh_crlf, Content-Length)
//   pipeline_b256   all of the above per request in order, on hot buffers,
//                   recovery queued and flushed every 256 (replay and answer
//                   after each flush)
//   worker_stage    a front worker's real phase 1, node/rpc_fw.tl
//                   fw_rpc 1 (rpc_handle: JSON, hex, copy, keccak,
//                   decode, the sender as fw_sender stages it) on the body
//   worker_front    fw_rpc 1, then phase 2's fw_rpc 2 (rfr_reply)
//   batch100_*      http_head, worker_stage and worker_front per tx on
//                   100-call requests
// then "decode total_b<k> best median": the sum of http_head, json, hex,
// keccak, decode, sighash, sig_parse, recover_b<k>, replay and answer.
// With SYS 1 also "decode sys_<call> best median" (ns per loop iteration,
// TCP loopback, both ends in this process) for rh_serve's and rwp_one's
// per-request syscalls, and sys_request_est: 2 setsockopt, epoll_wait,
// epoll_ctl, a futex wake and 3/5 of the send/read/send/send/read loop.
// Checks (exit 1, "decode FAIL <code>"): hex gives the input bytes, every
// tx decodes as a 0x76 with a secp256k1 signature and no keychain, the
// batched senders equal the scalar ones, the staged hash equals keccak.
// "decode check" prints tx 0's decoded fields, sender and hash, "decode
// answer0" its answer.
//
// Checked: the buffers are span globals of constant size (one nd_mmap
// each), read per transaction through mem_sl slices. The @trusted
// functions are one-line forwarders: argv, and the syscalls outside the
// checker's typed set (getsockname, epoll_create1, epoll_ctl, epoll_wait, futex).

const DBX_MAXN = 32768;        // transactions at most
const DBX_MAXB = 327;          // batch requests at most (DBX_MAXN / DBX_B)
const DBX_B = 100;             // calls per batch request
const DBX_RAW = 512;           // bytes per raw transaction
const DBX_RAWB = 16777216;     // DBX_RAW * DBX_MAXN
const DBX_RQ = 1536;           // bytes per single-call request
const DBX_RQB = 50331648;      // DBX_RQ * DBX_MAXN
const DBX_TXB = 544;           // a kept decode's buffer (DBX_RAW + 32)
const DBX_TXBB = 17825792;     // DBX_TXB * DBX_MAXN
const DBX_PAY = 512;           // a signing payload
const DBX_PAYB = 16777216;     // DBX_PAY * DBX_MAXN
const DBX_W32 = 1048576;       // 32 * DBX_MAXN
const DBX_W64 = 2097152;       // 64 * DBX_MAXN
const DBX_BRQ = 131072;        // bytes per batch request
const DBX_BRQB = 42860544;     // DBX_BRQ * DBX_MAXB
const DBX_HBN = 16384;         // scratch

// span globals: 0 or one nd_mmap of their constant size
var dbx_raw: u64;              // DBX_RAWB: raw bytes, DBX_RAW per tx
var dbx_req: u64;              // DBX_RQB: requests, DBX_RQ per tx
var dbx_txb: u64;              // DBX_TXBB: kept decodes' bytes
var dbx_pay: u64;              // DBX_PAYB: signing payloads
var dbx_h: u64;                // DBX_W32: tx hashes
var dbx_sh: u64;               // DBX_W32: signing hashes
var dbx_from: u64;             // DBX_W32: senders (scalar)
var dbx_from2: u64;            // DBX_W32: senders (batched)
var dbx_rh: u64;               // DBX_W32: replay hashes
var dbx_rs: u64;               // DBX_W64: r || s
var dbx_breq: u64;             // DBX_BRQB: batch requests
var dbx_tmp: u64;              // DBX_BRQ: a batch body being built
var dbx_hb: u64;               // DBX_HBN: scratch (bodies, replay input, reads)

var dbx_rawn: [u64; DBX_MAXN]; // raw lengths
var dbx_reqn: [u64; DBX_MAXN]; // request lengths
var dbx_bo: [u64; DBX_MAXN];   // body offsets in the request
var dbx_po: [u64; DBX_MAXN];   // raw param offsets in the request
var dbx_pn: [u64; DBX_MAXN];   // its lengths
var dbx_io: [u64; DBX_MAXN];   // id offsets in the request
var dbx_in: [u64; DBX_MAXN];   // id lengths
var dbx_t: [u64; DBX_MAXN];    // kept decodes' pool slots
var dbx_payn: [u64; DBX_MAXN]; // payload lengths
var dbx_par: [u64; DBX_MAXN];  // y parities
var dbx_breqn: [u64; DBX_MAXB];
var dbx_bbo: [u64; DBX_MAXB];

var dbx_ts: [u8; 16];
var dbx_arg: [u8; 24];
var dbx_dg: [u8; 24];
var dbx_hd: [u8; 256];
var dbx_n: u64;
var dbx_nb: u64;
var dbx_runs: u64;
var dbx_fail: u64;
var dbx_k: u64;                // recovery batch size of the current stage
var dbx_tim: [u64; 64];
var dbx_best: [u64; 32];
var dbx_med: [u64; 32];
var dbx_q: [u64; 256];         // the pipeline's queued transactions
var dbx_qn: u64;

var dbx_h1: [u8; 128] = "POST / HTTP/1.1|content-type: application/json|accept: */*|host: 127.0.0.1:8545|content-length: ";
var dbx_b1: [u8; 64] = "{\"method\":\"eth_sendRawTransaction\",\"params\":[\"";
var dbx_b2: [u8; 16] = "\"],\"id\":";
var dbx_b3: [u8; 24] = ",\"jsonrpc\":\"2.0\"}";
var dbx_0x: [u8; 4] = "0x";

var dbx_m_dec: [u8; 8] = "decode ";
var dbx_m_chk: [u8; 16] = "check type=";
var dbx_m_len: [u8; 8] = " len=";
var dbx_m_chain: [u8; 8] = " chain=";
var dbx_m_calls: [u8; 8] = " calls=";
var dbx_m_to: [u8; 8] = " to=";
var dbx_m_sel: [u8; 8] = " sel=";
var dbx_m_inp: [u8; 8] = " input=";
var dbx_m_nk: [u8; 16] = " nonce_key=";
var dbx_m_nonce: [u8; 8] = " nonce=";
var dbx_m_vb: [u8; 8] = " vb=";
var dbx_m_ft: [u8; 16] = " fee_token=";
var dbx_m_sig: [u8; 8] = " sig=";
var dbx_m_from: [u8; 16] = " sender=";
var dbx_m_hash: [u8; 8] = " hash=";
var dbx_m_ans: [u8; 16] = "answer0 ";
var dbx_m_fail: [u8; 8] = "FAIL ";
var dbx_m_n: [u8; 8] = "n=";
var dbx_m_runs: [u8; 8] = " runs=";
var dbx_m_f: [u8; 8] = " fail=";
var dbx_m_vec: [u8; 8] = " vec=";
var dbx_s1: [u8; 16] = "http_head";
var dbx_s2: [u8; 16] = "json";
var dbx_s3: [u8; 16] = "hex";
var dbx_s4: [u8; 16] = "keccak";
var dbx_s5: [u8; 16] = "decode";
var dbx_s6: [u8; 16] = "sighash";
var dbx_s7: [u8; 16] = "sig_parse";
var dbx_s8: [u8; 16] = "recover_scalar";
var dbx_s9: [u8; 16] = "recover_b8";
var dbx_s10: [u8; 16] = "recover_b64";
var dbx_s11: [u8; 16] = "recover_b256";
var dbx_s12: [u8; 16] = "recover_sender";
var dbx_s13: [u8; 16] = "replay";
var dbx_s14: [u8; 16] = "replay_hd";
var dbx_s15: [u8; 16] = "answer";
var dbx_s16: [u8; 16] = "pipeline_b256";
var dbx_s17: [u8; 16] = "worker_stage";
var dbx_s18: [u8; 16] = "worker_front";
var dbx_s19: [u8; 24] = "batch100_http_head";
var dbx_s20: [u8; 24] = "batch100_worker_stage";
var dbx_s21: [u8; 24] = "batch100_worker_front";
var dbx_s22: [u8; 16] = "pl_buf_copy";
var dbx_t8: [u8; 16] = "total_b8";
var dbx_t64: [u8; 16] = "total_b64";
var dbx_t256: [u8; 16] = "total_b256";

// ---- forwarders ----------------------------------------------------------------

// Bytes 16..48 of worker 0's first ring entry: the staged call's hash (node/rpc_fw.tl rfr_ent).
@total @span(return, 32) fn dbx_stg_hash() -> u64 { return mem_sl(rfr_ent(0, 0), RFR_ES, 16, 32); }
@trusted("argv: copies command-line argument i (at most 23 bytes) into the 24-byte dbx_arg") fn dbx_argv(i: u64) -> u64 { return argv(i, dbx_arg, 0, 23); }
@trusted("raw syscall: getsockname(fd) into its own 16-byte dbx_sa, the length in its own 8-byte dbx_sal") fn dbx_getsockname(fd: u64) -> u64 { return syscall6(51, fd, bufaddr(dbx_sa), bufaddr(dbx_sal), 0, 0, 0); }
@total fn dbx_epoll_create() -> u64 { return syscall6(291, 0, 0, 0, 0, 0, 0); }
@total fn dbx_epoll_ctl(ep: u64, op: u64, fd: u64) -> u64 { return syscall6(233, ep, op, fd, bufaddr(dbx_ev), 0, 0); }
@total fn dbx_epoll_wait(ep: u64) -> u64 { return syscall6(232, ep, bufaddr(dbx_ev), 1, 0, 0, 0); }
@trusted("raw syscall: futex FUTEX_WAKE of one waiter on its own 8-byte word dbx_fw") fn dbx_futex_wake() -> u64 { return syscall6(202, bufaddr(dbx_fw), 1, 1, 0, 0, 0); }

// ---- buffers ---------------------------------------------------------------------

@span(return, DBX_RAW) fn dbx_rawp(i: u64) -> u64 {
    if dbx_raw == 0 { rt_fatal(97); }
    return mem_sl(dbx_raw, DBX_RAWB, wmul(DBX_RAW, i), DBX_RAW);
}

@span(return, DBX_RQ) fn dbx_reqp(i: u64) -> u64 {
    if dbx_req == 0 { rt_fatal(97); }
    return mem_sl(dbx_req, DBX_RQB, wmul(DBX_RQ, i), DBX_RQ);
}

@span(return, DBX_TXB) fn dbx_txbp(i: u64) -> u64 {
    if dbx_txb == 0 { rt_fatal(97); }
    return mem_sl(dbx_txb, DBX_TXBB, wmul(DBX_TXB, i), DBX_TXB);
}

@span(return, DBX_PAY) fn dbx_payp(i: u64) -> u64 {
    if dbx_pay == 0 { rt_fatal(97); }
    return mem_sl(dbx_pay, DBX_PAYB, wmul(DBX_PAY, i), DBX_PAY);
}

@span(return, 32) fn dbx_hp(i: u64) -> u64 {
    if dbx_h == 0 { rt_fatal(97); }
    return mem_sl(dbx_h, DBX_W32, wmul(32, i), 32);
}

@span(return, 32) fn dbx_shp(i: u64) -> u64 {
    if dbx_sh == 0 { rt_fatal(97); }
    return mem_sl(dbx_sh, DBX_W32, wmul(32, i), 32);
}

@span(return, 32) fn dbx_fromp(i: u64) -> u64 {
    if dbx_from == 0 { rt_fatal(97); }
    return mem_sl(dbx_from, DBX_W32, wmul(32, i), 32);
}

@span(return, 32) fn dbx_from2p(i: u64) -> u64 {
    if dbx_from2 == 0 { rt_fatal(97); }
    return mem_sl(dbx_from2, DBX_W32, wmul(32, i), 32);
}

@span(return, 32) fn dbx_rhp(i: u64) -> u64 {
    if dbx_rh == 0 { rt_fatal(97); }
    return mem_sl(dbx_rh, DBX_W32, wmul(32, i), 32);
}

@span(return, 64) fn dbx_rsp(i: u64) -> u64 {
    if dbx_rs == 0 { rt_fatal(97); }
    return mem_sl(dbx_rs, DBX_W64, wmul(64, i), 64);
}

@span(return, DBX_BRQ) fn dbx_breqp(b: u64) -> u64 {
    if dbx_breq == 0 { rt_fatal(97); }
    return mem_sl(dbx_breq, DBX_BRQB, wmul(DBX_BRQ, b), DBX_BRQ);
}

@span(return, DBX_BRQ) fn dbx_tmpm() -> u64 {
    if dbx_tmp == 0 { rt_fatal(97); }
    return mem_sl(dbx_tmp, DBX_BRQ, 0, DBX_BRQ);
}

@span(return, DBX_HBN) fn dbx_hbm() -> u64 {
    if dbx_hb == 0 { rt_fatal(97); }
    return mem_sl(dbx_hb, DBX_HBN, 0, DBX_HBN);
}

// rpc_pool.tl's pl_buf (0 or its PL_BUFCAP-byte mapping, made by pl_init).
@span(return, PL_BUFCAP) fn dbx_plbuf() -> u64 {
    if pl_buf == 0 { rt_fatal(97); }
    return mem_sl(pl_buf, PL_BUFCAP, 0, PL_BUFCAP);
}

// ---- output ----------------------------------------------------------------------

fn dbx_now() -> u64 {
    if syscall6(228, 2, bufaddr(dbx_ts), 0, 0, 0, 0) != 0 {
        exit(90);
    }
    let p = bufaddr(dbx_ts);
    return wadd(wmul(load64(p), 1000000000), load64(p + 8));
}

@span(s, sn) fn dbx_puts(s: u64, sn: u64) -> u64 {
    let i = 0;
    while i < sn && load8(s + i) != 0 fuel 4096 {
        put(load8(s + i));
        i = i + 1;
    }
    return 0;
}

@total fn dbx_hexd(v: u64) -> u64 {
    if v < 10 {
        return '0' + v;
    }
    if v < 16 {
        return 'a' + v - 10;
    }
    return '?';
}

@span(p, n) fn dbx_phex(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4096 {
        let c = load8(p + i);
        put(dbx_hexd(c >> 4));
        put(dbx_hexd(c & 15));
        i = i + 1;
    }
    return 0;
}

// The literal s ('|' as CRLF) at d[o..]: the offset after it.
@span(d, dn, s, sn) fn dbx_lit(d: u64, dn: u64, o: u64, s: u64, sn: u64) -> u64 {
    let i = 0;
    let q = o;
    while i < sn && load8(s + i) != 0 fuel 4096 {
        let c = load8(s + i);
        if c == '|' {
            if q >= dn || dn - q < 2 {
                rt_fatal(96);
                return q;
            }
            store8(d + q, 13);
            store8(d + q + 1, 10);
            q = q + 2;
        } else {
            if q >= dn {
                rt_fatal(96);
                return q;
            }
            store8(d + q, c);
            q = q + 1;
        }
        i = i + 1;
    }
    return q;
}

// v in decimal at d[o..]: the offset after it.
@span(d, dn) fn dbx_dec(d: u64, dn: u64, o: u64, v: u64) -> u64 {
    let k = 0;
    let x = v;
    while k < 20 fuel 24 {
        dbx_dg[k] = '0' + x % 10;
        x = x / 10;
        k = k + 1;
        if x == 0 {
            break;
        }
    }
    let q = o;
    while k > 0 && q < dn fuel 24 {
        k = k - 1;
        store8(d + q, dbx_dg[k]);
        q = q + 1;
    }
    if k != 0 {
        rt_fatal(96);
    }
    return q;
}

// CRLF CRLF at d[o..]: the offset after it.
@span(d, dn) fn dbx_crlf2(d: u64, dn: u64, o: u64) -> u64 {
    if o >= dn || dn - o < 4 {
        rt_fatal(96);
        return o;
    }
    store8(d + o, 13);
    store8(d + o + 1, 10);
    store8(d + o + 2, 13);
    store8(d + o + 3, 10);
    return o + 4;
}

fn dbx_bad(code: u64) -> u64 {
    dbx_puts(bufaddr(dbx_m_dec), 8);
    dbx_puts(bufaddr(dbx_m_fail), 8);
    put_num(code);
    put('\n');
    flush();
    dbx_fail = wadd(dbx_fail, 1);
    return 0;
}

// ---- input and requests ------------------------------------------------------------

// The JSON object of transaction i (id id) at d[o..]: the offset after it.
@span(d, dn) @pre(dn <= 16777216) fn dbx_obj(d: u64, dn: u64, o: u64, i: u64, id: u64) -> u64 {
    if i >= DBX_MAXN {
        rt_fatal(96);
        return o;
    }
    let q = dbx_lit(d, dn, o, bufaddr(dbx_b1), 64);
    q = dbx_lit(d, dn, q, bufaddr(dbx_0x), 4);
    let r = dbx_rawp(i);
    let n = dbx_rawn[i];
    let k = 0;
    while k < n && k < DBX_RAW && q < dn && q + 1 < dn fuel DBX_RAW {
        let c = load8(r + k);
        store8(d + q, dbx_hexd(c >> 4));
        store8(d + q + 1, dbx_hexd(c & 15));
        q = q + 2;
        k = k + 1;
    }
    q = dbx_lit(d, dn, q, bufaddr(dbx_b2), 16);
    q = dbx_dec(d, dn, q, id);
    return dbx_lit(d, dn, q, bufaddr(dbx_b3), 24);
}

// The head with Content-Length bl at d[0..]: its length.
@span(d, dn) fn dbx_head(d: u64, dn: u64, bl: u64) -> u64 {
    let q = dbx_lit(d, dn, 0, bufaddr(dbx_h1), 128);
    q = dbx_dec(d, dn, q, bl);
    return dbx_crlf2(d, dn, q);
}

@total fn dbx_hv(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    if c >= 'A' && c <= 'F' {
        return c - 'A' + 10;
    }
    return 16;
}

// Line p..e of stdin: its transaction into slot n; 1 when it had one.
fn dbx_line_tx(p: u64, e: u64, n: u64) -> u64 {
    if e > len || e > MAX_SRC || p >= e || n >= DBX_MAXN {
        return 0;
    }
    if src[p] != 'X' && src[p] != '0' {
        return 0;
    }
    // the last "0x" of the line
    let x = e;
    let q = p;
    while q < MAX_SRC && q + 1 < e fuel MAX_SRC {
        if src[q] == '0' && src[q + 1] == 'x' {
            x = q + 2;
        }
        q = q + 1;
    }
    if x >= e {
        return 0;
    }
    let y = e;
    let t = 0;
    while y > x && t < 16 && dbx_hv(src[y - 1]) > 15 fuel 16 {
        y = y - 1;
        t = t + 1;
    }
    let d = wsub(y, x);
    if d % 2 != 0 || d == 0 || d / 2 > DBX_RAW {
        return 0;
    }
    let r = dbx_rawp(n);
    let k = 0;
    while k < d / 2 && k < DBX_RAW fuel DBX_RAW {
        let z = x + 2 * k;
        if z + 1 >= len {
            return 0;
        }
        store8(r + k, (dbx_hv(src[z]) * 16 + dbx_hv(src[z + 1])) & 255);
        k = k + 1;
    }
    dbx_rawn[n] = d / 2;
    return 1;
}

// stdin: the first max transactions into dbx_raw; how many.
fn dbx_read(max: u64) -> u64 {
    if max > DBX_MAXN {
        return 0;
    }
    let p = 0;
    let n = 0;
    let i = 0;
    while i < len && i < MAX_SRC && n < max fuel MAX_SRC {
        if src[i] == '\n' {
            if i > p && dbx_line_tx(p, i, n) == 1 {
                n = n + 1;
            }
            p = i + 1;
        }
        i = i + 1;
    }
    if n < max && i > p && dbx_line_tx(p, i, n) == 1 {
        n = n + 1;
    }
    return n;
}

// Single-call request i.
fn dbx_build1(i: u64) -> u64 {
    if i >= DBX_MAXN {
        return dbx_bad(30);
    }
    let hb = dbx_hbm();
    let bl = dbx_obj(hb, DBX_HBN, 0, i, wadd(i, 1));
    let r = dbx_reqp(i);
    let hl = dbx_head(r, DBX_RQ, bl);
    if bl > DBX_HBN || hl > DBX_RQ || bl > DBX_RQ - hl {
        return dbx_bad(30);
    }
    hd_copy(mem_sl(r, DBX_RQ, hl, bl), mem_sl(hb, DBX_HBN, 0, bl), bl);
    dbx_reqn[i] = hl + bl;
    dbx_bo[i] = hl;
    return 0;
}

// Batch request b (txs 100 b .. 100 b + 99, ids 1..100).
fn dbx_buildb(b: u64) -> u64 {
    if b >= DBX_MAXB {
        return dbx_bad(30);
    }
    let tmp = dbx_tmpm();
    store8(tmp, '[');
    let o = 1;
    let j = 0;
    while j < DBX_B fuel DBX_B {
        if j > 0 {
            if o >= DBX_BRQ {
                return dbx_bad(30);
            }
            store8(tmp + o, ',');
            o = o + 1;
        }
        o = dbx_obj(tmp, DBX_BRQ, o, wadd(wmul(b, DBX_B), j), j + 1);
        j = j + 1;
    }
    if o >= DBX_BRQ {
        return dbx_bad(30);
    }
    store8(tmp + o, ']');
    let bl = o + 1;
    let r = dbx_breqp(b);
    let hl = dbx_head(r, DBX_BRQ, bl);
    if hl > DBX_BRQ || bl > DBX_BRQ - hl {
        return dbx_bad(30);
    }
    hd_copy(mem_sl(r, DBX_BRQ, hl, bl), mem_sl(tmp, DBX_BRQ, 0, bl), bl);
    dbx_breqn[b] = hl + bl;
    dbx_bbo[b] = hl;
    return 0;
}

// ---- the stages' units -------------------------------------------------------

// rpc_workers.tl rwp_upgrade on the head (hlen bytes) of the request b[0..n):
// an Upgrade header among them.
@span(b, n) @pre(n <= 16777216) fn dbx_upgrade(b: u64, n: u64, hlen: u64) -> u64 {
    let i = 0;
    while i < n && i < 65536 && i + 9 < hlen fuel 65536 {
        if load8(b + i) == 10 {
            let j = i + 1;
            if j < n && rh_ieq(b + j, n - j, bufaddr(rwp_up), 16) == 1 {
                return 1;
            }
        }
        i = i + 1;
    }
    return 0;
}

// rpc_workers.tl rwp_keep on the head (hlen bytes) of the request b[0..n):
// an HTTP/1.1 request line and no Connection: close.
@span(b, n) @pre(n <= 16777216) fn dbx_keep(b: u64, n: u64, hlen: u64) -> u64 {
    let i = 0;
    while i + 10 < hlen && i < 65536 && i < n && load8(b + i) != 13 fuel 65536 {
        i = i + 1;
    }
    if i < 8 || i > n {
        return 0;
    }
    if rwp_has(mem_sl(b, n, i - 8, 8), 8, bufaddr(rwp_h11), 8) == 0 {
        return 0;
    }
    let t = 0;
    while i + 12 < hlen && i < n && t < 65536 fuel 65536 {
        if load8(b + i) == 10 {
            let k = i + 1;
            if k < n && rh_ieq(b + k, n - k, bufaddr(rwp_conn), 24) == 1 {
                let j = i + 12;
                let u = 0;
                while u < 64 && j < n && load8(b + j) == ' ' fuel 64 {
                    j = j + 1;
                    u = u + 1;
                }
                if j < n && rh_ieq(b + j, n - j, bufaddr(rwp_close), 8) == 1 {
                    return 0;
                }
            }
        }
        i = i + 1;
        t = t + 1;
    }
    return 1;
}

// rh_serve (node/rpc_http.tl) on the request b[0..n), as a front worker runs
// it after its read: the body offset (0: incomplete, upgrade or bad).
// (rh_serve compares the four bytes at each place; this keeps the last four
// in a word, one load per byte.)
@span(b, n) @pre(n <= 16777216) fn dbx_http(b: u64, n: u64) -> u64 {
    let body = 0;
    let w = 0;
    let i = 0;
    while i < n fuel 16777216 {
        w = ((w << 8) | load8(b + i)) & 4294967295;
        if i >= 3 && w == 218762506 {
            body = i + 1;
            break;
        }
        i = i + 1;
    }
    if body == 0 || body > n {
        return 0;
    }
    // a read worker hands WebSocket upgrades on (rhl_req(fd, n, body, 0, 0))
    if dbx_upgrade(b, n, body) == 1 {
        return 0;
    }
    if rws_try_upgrade(0, b, body, b + body, n - body) == 1 {
        return 0;
    }
    let clen = 0;
    let p = 0;
    let prev = 10;
    while p < n && p + 15 < body fuel 16777216 {
        if prev == 10 && rh_ieq(b + p, n - p, bufaddr(rh_cl), 24) == 1 {
            let q = p + 15;
            let t = 0;
            while t < 64 && q < n && load8(b + q) == ' ' fuel 64 {
                q = q + 1;
                t = t + 1;
            }
            t = 0;
            while t < 20 && q < n fuel 20 {
                let c = load8(b + q);
                if c < '0' || c > '9' {
                    break;
                }
                clen = wadd(wmul(clen, 10), c - '0');
                q = q + 1;
                t = t + 1;
            }
            break;
        }
        prev = load8(b + p);
        p = p + 1;
    }
    if clen != n - body {
        return 0;
    }
    if dbx_keep(b, n, body) != 1 {
        return 0;
    }
    return body;
}

// rpc_one's parse of the body a[0..n) at offset bo of request i: 1 when it
// is one eth_sendRawTransaction call; its raw param (dbx_po, dbx_pn) and id
// (dbx_io, dbx_in) as offsets in the request.
@span(a, n) fn dbx_json(a: u64, n: u64, i: u64, bo: u64) -> u64 {
    if i >= DBX_MAXN {
        return 0;
    }
    let p = wsub(rq_ws(a, n), a);
    if p >= n || load8(a + p) != '{' {
        return 0;
    }
    if rq_get(a, n, rk_id) != 1 {
        return 0;
    }
    let io = wsub(rq_vo, a);
    let inn = rq_vn;
    if rq_get(a, n, rk_method) != 1 {
        return 0;
    }
    let mo = wsub(rq_vo, a);
    let mn = rq_vn;
    if mo >= n || load8(a + mo) != '"' || mn < 2 || mn > 65536 {
        return 0;
    }
    rpc_np = 0;
    if rq_get(a, n, rk_params) != 1 {
        return 0;
    }
    let po = wsub(rq_vo, a);
    let pn = rq_vn;
    if po >= n || load8(a + po) != '[' {
        return 0;
    }
    if rpc_params(mem_sl(a, n, po, pn), pn) != 1 || rpc_np < 1 {
        return 0;
    }
    let mm = mn - 2;
    if rq_eq(mem_sl(a, n, wadd(mo, 1), mm), mm, rn_sendRaw) != 1 {
        return 0;
    }
    // the raw param's place: rpc_params' copy in rq_buf, at the same offset
    // in the params array as in the body
    dbx_po[i] = wadd(wadd(bo, po), rpc_po[0]);
    dbx_pn[i] = rpc_pl[0];
    dbx_io[i] = wadd(bo, io);
    dbx_in[i] = inn;
    return 1;
}

// rq_hex of request i's raw param into pl_buf: the byte count.
fn dbx_hex(i: u64) -> u64 {
    if i >= DBX_MAXN {
        return dbx_bad(3);
    }
    let pn = dbx_pn[i];
    if pn > DBX_RQ {
        return dbx_bad(3);
    }
    return rq_hex(mem_sl(dbx_reqp(i), DBX_RQ, dbx_po[i], pn), pn, dbx_plbuf(), PL_BUFCAP);
}

// tx i's raw bytes into pl_buf: their count.
fn dbx_copy(i: u64) -> u64 {
    if i >= DBX_MAXN {
        return dbx_bad(4);
    }
    let m = dbx_rawn[i];
    if m > DBX_RAW {
        return dbx_bad(4);
    }
    hd_copy(mem_sl(dbx_plbuf(), PL_BUFCAP, 0, m), mem_sl(dbx_rawp(i), DBX_RAW, 0, m), m);
    return m;
}

// pl_decode (rpc_pool.tl) of tx i into its own decode buffer, kept: its pool
// slot (POOL when it does not decode). pl_txb is the pool's, so this
// decodes into a buffer of the driver's the same way.
fn dbx_keep_dec(i: u64) -> u64 {
    if i >= DBX_MAXN {
        return POOL;
    }
    let raw = dbx_rawp(i);
    let m = dbx_rawn[i];
    let tb = dbx_txbp(i);
    if m < 2 || m > DBX_RAW {
        return POOL;
    }
    if load8(raw) >= 0x80 {
        return POOL;
    }
    if rlp_list(raw + 1, raw + m) != 0 || rd_end != raw + m {
        return POOL;
    }
    hd_copy(mem_sl(tb, DBX_TXB, 16, m), mem_sl(raw, DBX_RAW, 0, m), m);
    // the string head pl_decode writes (m <= DBX_RAW: at most 2 length bytes)
    let s = 15;
    if m <= 55 {
        store8(tb + 15, 0x80 + m);
    } else if m < 256 {
        store8(tb + 14, 0xb8);
        store8(tb + 15, m);
        s = 14;
    } else {
        store8(tb + 13, 0xb9);
        store8(tb + 14, (m >> 8) & 255);
        store8(tb + 15, m & 255);
        s = 13;
    }
    let tot = m + 16 - s;   // s in 13..15
    let t = pool_alloc(1);
    if t >= POOL {
        return POOL;
    }
    codec_err = 0;
    if dec_tx(DEC_DEP, t, mem_sl(tb, DBX_TXB, s, tot), tot) != 0 {
        return POOL;
    }
    return t;
}

// The 0x76 signature of pool tx t, parsed: 0 ok.
fn dbx_sig(t: u64) -> u64 {
    let f = fld(pool_v(t), T_SIG);
    let fl = pool_l(f);
    return sig_parse(DEC_DEP, pool_span(f, fl), fl, SigMode.Tempo);
}

// hd_aa's replay hash of tx i: the payload (at hb, wn bytes) || sender.
fn dbx_replay(i: u64, wn: u64) -> u64 {
    if wn > DBX_PAY {
        return dbx_bad(13);
    }
    let hb = dbx_hbm();
    hd_copy(mem_sl(hb, DBX_HBN, wn, 20), mem_sl(dbx_from2p(i), 32, 0, 20), 20);
    keccak256(hb, wn + 20, dbx_rhp(i));
    return 0;
}

// Tx i's signing payload into the scratch: its length.
fn dbx_pay_in(i: u64) -> u64 {
    if i >= DBX_MAXN {
        return dbx_bad(13);
    }
    let wn = dbx_payn[i];
    if wn > DBX_PAY {
        return dbx_bad(13);
    }
    hd_copy(mem_sl(dbx_hbm(), DBX_HBN, 0, wn), mem_sl(dbx_payp(i), DBX_PAY, 0, wn), wn);
    return wn;
}

// rpc_one's answer and rh_serve's head for tx i (hash h): the head's length.
@span(h, 32) fn dbx_answer(i: u64, h: u64) -> u64 {
    if i >= DBX_MAXN {
        return dbx_bad(15);
    }
    let inn = dbx_in[i];
    if inn > DBX_RQ {
        return dbx_bad(15);
    }
    rj_init();
    rj_obj();
    rj_key(rk_jsonrpc); rj_strz(rk_v20);
    rj_key(rk_id); rj_json(mem_sl(dbx_reqp(i), DBX_RQ, dbx_io[i], inn), inn);
    rj_key(rk_result);
    rj_hex(h, 32);
    rj_end_obj();
    let hd = bufaddr(dbx_hd);
    let o = rh_crlf(hd, 256, bufaddr(rh_ok_ka), 80);
    o = dbx_dec(hd, 256, o, rj_n);
    return dbx_crlf2(hd, 256, o);
}

// Queued recovery of tx i into dbx_from2 (rfr_dispatch's arm, recover,
// disarm): 1 when queued.
fn dbx_queue(i: u64) -> u64 {
    if i >= DBX_MAXN {
        return 0;
    }
    let rs = dbx_rsp(i);
    let pos = srq_arm(dbx_from2p(i));
    secp256k1_recover(dbx_shp(i), dbx_par[i], mem_sl(rs, 64, 0, 32), mem_sl(rs, 64, 32, 32), dbx_from2p(i));
    srq_disarm();
    if srq_n > pos {
        return 1;
    }
    return 0;
}

fn dbx_flush() -> u64 {
    let n = srq_flush();
    let i = 0;
    while i < n && i < 256 fuel 256 {
        if srq_rc[i] != 0 {
            dbx_bad(70);
        }
        i = i + 1;
    }
    return n;
}

// The pipeline's queued transactions: recovered, then replay hash and answer.
fn dbx_drain() -> u64 {
    dbx_flush();
    let j = 0;
    while j < dbx_qn && j < 256 fuel 256 {
        let i = dbx_q[j];
        dbx_replay(i, dbx_pay_in(i));
        dbx_answer(i, dbx_hp(i));
        j = j + 1;
    }
    dbx_qn = 0;
    return 0;
}

// Request i of the pipeline: stages 1-7 (recovery queued).
@grant(decode) fn dbx_pipe1(i: u64) -> u64 {
    if i >= DBX_MAXN {
        return dbx_bad(16);
    }
    let r = dbx_reqp(i);
    let rn = dbx_reqn[i];
    if rn > DBX_RQ {
        return dbx_bad(16);
    }
    let bo = dbx_http(r, rn);
    if bo == 0 || bo > rn || dbx_json(r + bo, rn - bo, i, bo) == 0 {
        return dbx_bad(16);
    }
    let m = dbx_hex(i);
    keccak256(dbx_plbuf(), m, dbx_hp(i));
    rs_pool_mark();
    let t = pl_decode(m);
    if t >= POOL || tx_sighash(t, dbx_shp(i)) != 0 {
        rs_pool_release();
        return dbx_bad(16);
    }
    let wn = wp;
    if wn > DBX_PAY {
        rs_pool_release();
        return dbx_bad(16);
    }
    hd_copy(mem_sl(dbx_payp(i), DBX_PAY, 0, wn), enc_at(0, wn), wn);
    let f = fld(pool_v(t), T_SIG);
    let fl = pool_l(f);
    let sa = pool_span(f, fl);
    if sig_parse(DEC_DEP, sa, fl, SigMode.Tempo) != 0 {
        rs_pool_release();
        return dbx_bad(16);
    }
    let pos = srq_arm(dbx_from2p(i));
    secp256k1_recover(dbx_shp(i), sg_par, sig_fld(sa, fl, sg_r, 32), sig_fld(sa, fl, sg_s, 32), dbx_from2p(i));
    srq_disarm();
    rs_pool_release();
    if srq_n <= pos {
        return dbx_bad(16);
    }
    let qn = dbx_qn;
    if qn >= 256 {
        dbx_drain();
        qn = 0;
    }
    dbx_q[qn] = i;
    dbx_qn = qn + 1;
    if qn + 1 >= 256 {
        dbx_drain();
    }
    return 0;
}

// A front worker's request body p[0..n): phase 1 (node/rpc_fw.tl fw_rpc 1,
// staging its calls into worker 0's ring from position 0) and, with ph2,
// phase 2's answer from the stage (fw_rpc 2, every call staged); staged
// must be its call count.
@span(p, n) fn dbx_front(p: u64, n: u64, staged: u64, ph2: u64) -> u64 {
    fw_map();
    if fw_rpc(1, 0, RFR_MAXB, p, n) != staged || rfr_main != 0 || rfr_again != 0 {
        return dbx_bad(17);
    }
    if ph2 == 1 {
        fw_rpc(2, 0, 1, p, n);
    }
    return 0;
}

// ---- one pass of a stage -------------------------------------------------------

fn dbx_st_http() -> u64 {
    let i = 0;
    while i < dbx_n fuel DBX_MAXN {
        let rn = dbx_reqn[i];
        if rn > DBX_RQ || dbx_http(dbx_reqp(i), rn) == 0 {
            dbx_bad(1);
        }
        i = i + 1;
    }
    return 0;
}

fn dbx_st_json() -> u64 {
    let i = 0;
    while i < dbx_n fuel DBX_MAXN {
        let bo = dbx_bo[i];
        let rn = dbx_reqn[i];
        if rn > DBX_RQ || bo > rn {
            dbx_bad(2);
            return 0;
        }
        let bn = rn - bo;
        if dbx_json(mem_sl(dbx_reqp(i), DBX_RQ, bo, bn), bn, i, bo) == 0 {
            dbx_bad(2);
        }
        i = i + 1;
    }
    return 0;
}

fn dbx_st_hex() -> u64 {
    let i = 0;
    while i < dbx_n fuel DBX_MAXN {
        dbx_hex(i);
        i = i + 1;
    }
    return 0;
}

fn dbx_st_keccak() -> u64 {
    let i = 0;
    while i < dbx_n fuel DBX_MAXN {
        keccak256(dbx_rawp(i), dbx_rawn[i], dbx_hp(i));
        i = i + 1;
    }
    return 0;
}

fn dbx_st_copy() -> u64 {
    let i = 0;
    while i < dbx_n fuel DBX_MAXN {
        dbx_copy(i);
        i = i + 1;
    }
    return 0;
}

fn dbx_st_decode() -> u64 {
    let i = 0;
    while i < dbx_n fuel DBX_MAXN {
        let m = dbx_copy(i);
        rs_pool_mark();
        if pl_decode(m) >= POOL {
            dbx_bad(5);
        }
        rs_pool_release();
        i = i + 1;
    }
    return 0;
}

@grant(decode) fn dbx_st_sighash() -> u64 {
    let i = 0;
    while i < dbx_n fuel DBX_MAXN {
        tx_sighash(dbx_t[i], dbx_shp(i));
        i = i + 1;
    }
    return 0;
}

fn dbx_st_sig() -> u64 {
    let i = 0;
    while i < dbx_n fuel DBX_MAXN {
        if dbx_sig(dbx_t[i]) != 0 {
            dbx_bad(7);
        }
        i = i + 1;
    }
    return 0;
}

fn dbx_st_scalar() -> u64 {
    let i = 0;
    while i < dbx_n fuel DBX_MAXN {
        let rs = dbx_rsp(i);
        if secp256k1_recover(dbx_shp(i), dbx_par[i], mem_sl(rs, 64, 0, 32), mem_sl(rs, 64, 32, 32), dbx_fromp(i)) != 0 {
            dbx_bad(8);
        }
        i = i + 1;
    }
    return 0;
}

fn dbx_st_batch() -> u64 {
    let i = 0;
    while i < dbx_n fuel DBX_MAXN {
        if dbx_queue(i) == 0 {
            dbx_bad(9);
        }
        if srq_n >= dbx_k {
            dbx_flush();
        }
        i = i + 1;
    }
    dbx_flush();
    return 0;
}

fn dbx_st_sender() -> u64 {
    let i = 0;
    while i < dbx_n fuel DBX_MAXN {
        if recover_sender(dbx_t[i], dbx_fromp(i)) != 0 {
            dbx_bad(12);
        }
        i = i + 1;
    }
    return 0;
}

fn dbx_st_replay() -> u64 {
    let i = 0;
    while i < dbx_n fuel DBX_MAXN {
        dbx_replay(i, dbx_pay_in(i));
        i = i + 1;
    }
    return 0;
}

@grant(decode) fn dbx_st_replay_hd() -> u64 {
    let i = 0;
    while i < dbx_n fuel DBX_MAXN {
        tx_sighash(dbx_t[i], dbx_shp(i));
        let wn = wp;
        if wn > DBX_PAY {
            dbx_bad(14);
            return 0;
        }
        hd_copy(mem_sl(dbx_hbm(), DBX_HBN, 0, wn), enc_at(0, wn), wn);
        dbx_replay(i, wn);
        i = i + 1;
    }
    return 0;
}

fn dbx_st_answer() -> u64 {
    let i = 0;
    while i < dbx_n fuel DBX_MAXN {
        dbx_answer(i, dbx_hp(i));
        i = i + 1;
    }
    return 0;
}

fn dbx_st_pipe() -> u64 {
    dbx_qn = 0;
    let i = 0;
    while i < dbx_n fuel DBX_MAXN {
        dbx_pipe1(i);
        i = i + 1;
    }
    dbx_drain();
    return 0;
}

fn dbx_st_front(ph2: u64) -> u64 {
    let i = 0;
    while i < dbx_n fuel DBX_MAXN {
        let bo = dbx_bo[i];
        let rn = dbx_reqn[i];
        if bo > rn || rn > DBX_RQ {
            return dbx_bad(17);
        }
        let bn = rn - bo;
        dbx_front(mem_sl(dbx_reqp(i), DBX_RQ, bo, bn), bn, 1, ph2);
        i = i + 1;
    }
    return 0;
}

fn dbx_st_bhttp() -> u64 {
    let i = 0;
    while i < dbx_nb fuel DBX_MAXB {
        let rn = dbx_breqn[i];
        if rn > DBX_BRQ || dbx_http(dbx_breqp(i), rn) == 0 {
            dbx_bad(19);
        }
        i = i + 1;
    }
    return 0;
}

fn dbx_st_bfront(ph2: u64) -> u64 {
    let i = 0;
    while i < dbx_nb fuel DBX_MAXB {
        let bo = dbx_bbo[i];
        let rn = dbx_breqn[i];
        if bo > rn || rn > DBX_BRQ {
            return dbx_bad(20);
        }
        let bn = rn - bo;
        dbx_front(mem_sl(dbx_breqp(i), DBX_BRQ, bo, bn), bn, DBX_B, ph2);
        i = i + 1;
    }
    return 0;
}

fn dbx_run(s: u64) -> u64 {
    if s == 1 { return dbx_st_http(); }
    if s == 2 { return dbx_st_json(); }
    if s == 3 { return dbx_st_hex(); }
    if s == 4 { return dbx_st_keccak(); }
    if s == 5 { return dbx_st_decode(); }
    if s == 6 { return dbx_st_sighash(); }
    if s == 7 { return dbx_st_sig(); }
    if s == 8 { return dbx_st_scalar(); }
    if s >= 9 && s <= 11 { return dbx_st_batch(); }
    if s == 12 { return dbx_st_sender(); }
    if s == 13 { return dbx_st_replay(); }
    if s == 14 { return dbx_st_replay_hd(); }
    if s == 15 { return dbx_st_answer(); }
    if s == 16 { return dbx_st_pipe(); }
    if s == 17 { return dbx_st_front(0); }
    if s == 18 { return dbx_st_front(1); }
    if s == 19 { return dbx_st_bhttp(); }
    if s == 20 { return dbx_st_bfront(0); }
    if s == 21 { return dbx_st_bfront(1); }
    if s == 22 { return dbx_st_copy(); }
    return 0;
}

// ---- timing ------------------------------------------------------------------

// Best and median (x 10) per item of the k run times in dbx_tim, m items
// a run: into dbx_best/dbx_med[s].
fn dbx_stat(s: u64, k: u64, m: u64) -> u64 {
    if s >= 32 || k == 0 || k > 64 || m == 0 {
        return 0;
    }
    let i = 1;
    while i < k fuel 64 {
        let v = dbx_tim[i];
        let j = i;
        while j > 0 && dbx_tim[j - 1] > v fuel 64 {
            dbx_tim[j] = dbx_tim[j - 1];
            j = j - 1;
        }
        dbx_tim[j] = v;
        i = i + 1;
    }
    dbx_best[s] = wmul(dbx_tim[0], 10) / m;
    dbx_med[s] = wmul(dbx_tim[k / 2], 10) / m;
    return 0;
}

fn dbx_p10(v: u64) -> u64 {
    put_num(v / 10);
    put('.');
    put_num(v % 10);
    return 0;
}

@span(name, nn) fn dbx_line(name: u64, nn: u64, b: u64, m: u64) -> u64 {
    dbx_puts(bufaddr(dbx_m_dec), 8);
    dbx_puts(name, nn);
    put(' ');
    dbx_p10(b);
    put(' ');
    dbx_p10(m);
    put('\n');
    flush();
    return 0;
}

// Stage s: one warm-up pass, then dbx_runs timed passes.
@span(name, nn) fn dbx_bench(s: u64, name: u64, nn: u64) -> u64 {
    if s == 9 { dbx_k = 8; }
    if s == 10 { dbx_k = 64; }
    if s == 11 { dbx_k = 256; }
    dbx_run(s);
    let r = 0;
    while r < dbx_runs && r < 64 fuel 64 {
        let t0 = dbx_now();
        dbx_run(s);
        dbx_tim[r] = wsub(dbx_now(), t0);
        r = r + 1;
    }
    let m = dbx_n;
    if s >= 19 {
        m = dbx_nb * DBX_B;
    }
    dbx_stat(s, dbx_runs, m);
    return dbx_line(name, nn, dbx_best[s], dbx_med[s]);
}

// ---- syscalls (SYS 1) ----------------------------------------------------------

var dbx_sa: [u8; 16];
var dbx_sal: [u8; 8];
var dbx_tv: [u8; 16];
var dbx_ev: [u8; 16];
var dbx_fw: [u8; 8];
var dbx_c: u64;          // client fd
var dbx_v: u64;          // server fd
var dbx_ep: u64;
var dbx_y1: [u8; 16] = "sys_setsockopt2";
var dbx_y2: [u8; 16] = "sys_epoll_wait";
var dbx_y3: [u8; 16] = "sys_epoll_ctl";
var dbx_y4: [u8; 16] = "sys_futex_wake";
var dbx_y5: [u8; 16] = "sys_rw_loop";
var dbx_y6: [u8; 24] = "sys_request_est";

// A TCP loopback connection (dbx_c to dbx_v) and an epoll set holding dbx_v.
fn dbx_sock() -> u64 {
    let l = syscall6(41, 2, 1, 0, 0, 0, 0);
    let sa = bufaddr(dbx_sa);
    let k = 0;
    while k < 16 fuel 16 {
        store8(sa + k, 0);
        k = k + 1;
    }
    store8(sa, 2);
    store8(sa + 4, 127);
    store8(sa + 7, 1);
    if syscall6(49, l, sa, 16, 0, 0, 0) != 0 || syscall6(50, l, 16, 0, 0, 0, 0) != 0 {
        return 0;
    }
    store64(bufaddr(dbx_sal), 16);
    dbx_getsockname(l);
    dbx_c = syscall6(41, 2, 1, 0, 0, 0, 0);
    store64(bufaddr(dbx_tv), 1);
    syscall6(54, dbx_c, 6, 1, bufaddr(dbx_tv), 4, 0);     // TCP_NODELAY
    if syscall6(42, dbx_c, sa, 16, 0, 0, 0) != 0 {
        return 0;
    }
    dbx_v = syscall6(43, l, 0, 0, 0, 0, 0);
    if dbx_v > 65535 {
        return 0;
    }
    dbx_ep = dbx_epoll_create();
    store64(bufaddr(dbx_ev), 1);       // EPOLLIN
    store64(bufaddr(dbx_ev) + 4, dbx_v);
    dbx_epoll_ctl(dbx_ep, 1, dbx_v);
    return 1;
}

// The client sends request 0, the server reads it and answers (head with
// MSG_MORE, then 90 bytes of body), the client reads the answer: 0 ok.
fn dbx_rw() -> u64 {
    let rn = dbx_reqn[0];
    if rn > DBX_RQ {
        return 1;
    }
    let hb = dbx_hbm();
    let buf = mem_sl(hb, DBX_HBN, 0, 4096);
    let buf2 = mem_sl(hb, DBX_HBN, 4096, 4096);
    syscall6(44, dbx_c, mem_sl(dbx_reqp(0), DBX_RQ, 0, rn), rn, 16384, 0, 0);
    let got = 0;
    let tr = 0;
    while got < rn && tr < 1000 fuel 1000 {
        tr = tr + 1;
        let r = syscall6(0, dbx_v, buf, 4096, 0, 0, 0);
        if r > 4096 || r == 0 {
            return 1;
        }
        got = wadd(got, r);
    }
    syscall6(44, dbx_v, bufaddr(dbx_hd), 64, 16384 | 32768, 0, 0);
    syscall6(44, dbx_v, buf, 90, 16384, 0, 0);
    let got2 = 0;
    let tr2 = 0;
    while got2 < 154 && tr2 < 1000 fuel 1000 {
        tr2 = tr2 + 1;
        let r2 = syscall6(0, dbx_c, buf2, 4096, 0, 0, 0);
        if r2 > 4096 || r2 == 0 {
            return 1;
        }
        got2 = wadd(got2, r2);
    }
    return 0;
}

// Syscall loop k over m iterations: its time.
fn dbx_sys(k: u64, m: u64) -> u64 {
    let t0 = dbx_now();
    let i = 0;
    while i < m fuel 100000000 {
        if k == 1 {
            store64(bufaddr(dbx_tv), 5);
            store64(bufaddr(dbx_tv) + 8, 0);
            syscall6(54, dbx_v, 1, 20, bufaddr(dbx_tv), 16, 0);
            syscall6(54, dbx_v, 1, 21, bufaddr(dbx_tv), 16, 0);
        } else if k == 2 {
            dbx_epoll_wait(dbx_ep);
        } else if k == 3 {
            store64(bufaddr(dbx_ev), 1 | 1073741824);     // EPOLLIN | EPOLLONESHOT
            store64(bufaddr(dbx_ev) + 4, dbx_v);
            dbx_epoll_ctl(dbx_ep, 3, dbx_v);
        } else if k == 4 {
            dbx_futex_wake();
        } else if dbx_rw() != 0 {
            dbx_bad(81);
            return 1;
        }
        i = i + 1;
    }
    return wsub(dbx_now(), t0);
}

@span(name, nn) fn dbx_sysb(k: u64, name: u64, nn: u64, m: u64) -> u64 {
    dbx_sys(k, m / 10);
    let r = 0;
    while r < dbx_runs && r < 64 fuel 64 {
        dbx_tim[r] = dbx_sys(k, m);
        r = r + 1;
    }
    dbx_stat(22 + k, dbx_runs, m);
    return dbx_line(name, nn, dbx_best[22 + k], dbx_med[22 + k]);
}

fn dbx_syscalls() -> u64 {
    if dbx_sock() == 0 {
        return dbx_bad(80);
    }
    dbx_sysb(1, bufaddr(dbx_y1), 16, 200000);
    dbx_sysb(4, bufaddr(dbx_y4), 16, 200000);
    dbx_sysb(5, bufaddr(dbx_y5), 16, 50000);
    // a byte the server never reads: epoll_wait finds it ready every time
    syscall6(44, dbx_c, bufaddr(dbx_hd), 1, 16384, 0, 0);
    dbx_sysb(2, bufaddr(dbx_y2), 16, 200000);
    dbx_sysb(3, bufaddr(dbx_y3), 16, 200000);
    let b = wadd(wadd(wadd(dbx_best[23], dbx_best[24]), wadd(dbx_best[25], dbx_best[26])), wmul(dbx_best[27], 3) / 5);
    let m = wadd(wadd(wadd(dbx_med[23], dbx_med[24]), wadd(dbx_med[25], dbx_med[26])), wmul(dbx_med[27], 3) / 5);
    return dbx_line(bufaddr(dbx_y6), 24, b, m);
}

// ---- set-up ------------------------------------------------------------------

fn dbx_arg_num(i: u64, d: u64) -> u64 {
    if argc() <= i {
        return d;
    }
    let n = dbx_argv(i);
    let v = 0;
    let j = 0;
    while j < n && j < 24 fuel 24 {
        let c = dbx_arg[j];
        if c < '0' || c > '9' {
            break;
        }
        v = wadd(wmul(v, 10), c - '0');
        j = j + 1;
    }
    return v;
}

// Tx i's reference results through stages 1-7 (its decode kept), checked.
@grant(decode) fn dbx_ref(i: u64) -> u64 {
    if i >= DBX_MAXN {
        return dbx_bad(31);
    }
    let r = dbx_reqp(i);
    let rn = dbx_reqn[i];
    if rn > DBX_RQ {
        return dbx_bad(31);
    }
    let bo = dbx_http(r, rn);
    if bo == 0 || bo != dbx_bo[i] || bo > rn {
        return dbx_bad(31);
    }
    if dbx_json(r + bo, rn - bo, i, bo) == 0 {
        return dbx_bad(32);
    }
    let m = dbx_hex(i);
    let raw = dbx_rawp(i);
    if m != dbx_rawn[i] || m > DBX_RAW {
        return dbx_bad(33);
    }
    let pb = dbx_plbuf();
    let k = 0;
    while k < m && k < DBX_RAW fuel DBX_RAW {
        if load8(pb + k) != load8(raw + k) {
            return dbx_bad(34);
        }
        k = k + 1;
    }
    keccak256(raw, m, dbx_hp(i));
    let t = dbx_keep_dec(i);
    if t >= POOL || pool_o(t) != 0x76 {
        dbx_bad(35);
        flush();
        exit(1);
    }
    dbx_t[i] = t;
    if tx_sighash(t, dbx_shp(i)) != 0 || wp > DBX_PAY {
        return dbx_bad(36);
    }
    let wn = wp;
    dbx_payn[i] = wn;
    hd_copy(mem_sl(dbx_payp(i), DBX_PAY, 0, wn), enc_at(0, wn), wn);
    let f = fld(pool_v(t), T_SIG);
    let fl = pool_l(f);
    let sa = pool_span(f, fl);
    if sig_parse(DEC_DEP, sa, fl, SigMode.Tempo) != 0 || sg_prim != SigType.Secp || sg_user != 0 {
        return dbx_bad(37);
    }
    let rs = dbx_rsp(i);
    hd_copy(mem_sl(rs, 64, 0, 32), sig_fld(sa, fl, sg_r, 32), 32);
    hd_copy(mem_sl(rs, 64, 32, 32), sig_fld(sa, fl, sg_s, 32), 32);
    dbx_par[i] = sg_par;
    return 0;
}

// tx 0's decoded fields and answer: the "decode check" and "decode answer0"
// lines.
fn dbx_check0() -> u64 {
    let t = dbx_t[0];
    let s = pool_v(t);
    let fs = fld(s, T_SIG);
    let fsl = pool_l(fs);
    dbx_sig(t);
    dbx_puts(bufaddr(dbx_m_dec), 8);
    dbx_puts(bufaddr(dbx_m_chk), 16); put_num(pool_o(t));
    dbx_puts(bufaddr(dbx_m_len), 8); put_num(dbx_rawn[0]);
    dbx_puts(bufaddr(dbx_m_chain), 8); put_num(pool_v(fld(s, 0)));
    let fc = fld(s, 4);
    dbx_puts(bufaddr(dbx_m_calls), 8); put_num(pool_l(fc));
    if pool_l(fc) >= 1 {
        let c0 = pool_v(fc);
        let ft = fld(c0, 0);
        if pool_l(ft) == 20 {
            dbx_puts(bufaddr(dbx_m_to), 8); dbx_phex(pool_span(ft, 20), 20);
        }
        let fi = fld(c0, 2);
        let il = pool_l(fi);
        if il >= 4 {
            dbx_puts(bufaddr(dbx_m_sel), 8); dbx_phex(pool_span(fi, il), 4);
            dbx_puts(bufaddr(dbx_m_inp), 8); put_num(il);
        }
    }
    let fk = fld(s, 6);
    let kl = pool_l(fk);
    dbx_puts(bufaddr(dbx_m_nk), 16);
    if kl > 0 && kl <= 32 {
        dbx_phex(pool_span(fk, kl), kl);
    }
    dbx_puts(bufaddr(dbx_m_nonce), 8); put_num(pool_v(fld(s, 7)));
    dbx_puts(bufaddr(dbx_m_vb), 8); put_num(pool_v(fld(s, 8)));
    let ff = fld(s, T_FEE_TOKEN);
    dbx_puts(bufaddr(dbx_m_ft), 16);
    if pool_l(ff) == 20 {
        dbx_phex(pool_span(ff, 20), 20);
    } else {
        put('-');
    }
    dbx_puts(bufaddr(dbx_m_sig), 8); put_num(fsl); put('/'); put_num(sg_prim); put('/'); put_num(sg_user);
    dbx_puts(bufaddr(dbx_m_from), 16); dbx_phex(dbx_fromp(0), 20);
    dbx_puts(bufaddr(dbx_m_hash), 8); dbx_phex(dbx_hp(0), 32);
    put('\n');
    dbx_puts(bufaddr(dbx_m_dec), 8);
    dbx_puts(bufaddr(dbx_m_ans), 16);
    dbx_answer(0, dbx_hp(0));
    let m = rj_mem();
    let j = 0;
    while j < rj_n && j < 4096 fuel 4096 {
        put(load8(m + j));
        j = j + 1;
    }
    put('\n');
    flush();
    return 0;
}

// Batched and scalar senders agree.
fn dbx_agree() -> u64 {
    let i = 0;
    while i < dbx_n fuel DBX_MAXN {
        let a = dbx_fromp(i);
        let b = dbx_from2p(i);
        let k = 0;
        while k < 20 fuel 20 {
            if load8(a + k) != load8(b + k) {
                return dbx_bad(40);
            }
            k = k + 1;
        }
        i = i + 1;
    }
    return 0;
}

// The staged entry 0 holds the last tx's hash (worker_stage ran last).
fn dbx_staged_ok() -> u64 {
    let a = dbx_stg_hash();
    let b = dbx_hp(wsub(dbx_n, 1));
    let k = 0;
    while k < 32 fuel 32 {
        if load8(a + k) != load8(b + k) {
            return dbx_bad(41);
        }
        k = k + 1;
    }
    return 0;
}

fn dbx_totals() -> u64 {
    let b = 0;
    let m = 0;
    let i = 0;
    while i < 16 fuel 16 {
        if (i >= 1 && i <= 7) || i == 13 || i == 15 {
            b = wadd(b, dbx_best[i]);
            m = wadd(m, dbx_med[i]);
        }
        i = i + 1;
    }
    dbx_line(bufaddr(dbx_t8), 16, wadd(b, dbx_best[9]), wadd(m, dbx_med[9]));
    dbx_line(bufaddr(dbx_t64), 16, wadd(b, dbx_best[10]), wadd(m, dbx_med[10]));
    dbx_line(bufaddr(dbx_t256), 16, wadd(b, dbx_best[11]), wadd(m, dbx_med[11]));
    return 0;
}

fn dbx_setup(want: u64) -> u64 {
    dbx_raw = nd_mmap(DBX_RAWB);
    dbx_req = nd_mmap(DBX_RQB);
    dbx_txb = nd_mmap(DBX_TXBB);
    dbx_pay = nd_mmap(DBX_PAYB);
    dbx_h = nd_mmap(DBX_W32);
    dbx_sh = nd_mmap(DBX_W32);
    dbx_from = nd_mmap(DBX_W32);
    dbx_from2 = nd_mmap(DBX_W32);
    dbx_rh = nd_mmap(DBX_W32);
    dbx_rs = nd_mmap(DBX_W64);
    dbx_breq = nd_mmap(DBX_BRQB);
    dbx_tmp = nd_mmap(DBX_BRQ);
    dbx_hb = nd_mmap(DBX_HBN);
    dbx_n = dbx_read(want);
    let n = dbx_n;
    if n < 2 * DBX_B {
        dbx_bad(3);
        flush();
        exit(1);
    }
    let i = 0;
    while i < n fuel DBX_MAXN {
        dbx_build1(i);
        i = i + 1;
    }
    dbx_nb = n / DBX_B;
    let b = 0;
    while b < dbx_nb fuel DBX_MAXB {
        dbx_buildb(b);
        b = b + 1;
    }
    let j = 0;
    while j < n fuel DBX_MAXN {
        dbx_ref(j);
        j = j + 1;
    }
    return n;
}

fn main() -> u64 {
    hash_use_jit();
    tempo_schemas();
    pc_jit_init();
    sk_init();
    rpc_init();
    pl_init();
    read_all();
    let want = dbx_arg_num(1, 20000);
    dbx_runs = dbx_arg_num(2, 7);
    let sys = dbx_arg_num(3, 0);
    if want == 0 || want > DBX_MAXN || dbx_runs == 0 || dbx_runs > 63 {
        exit(2);
    }
    let n = dbx_setup(want);
    dbx_bench(1, bufaddr(dbx_s1), 16);
    dbx_bench(2, bufaddr(dbx_s2), 16);
    dbx_bench(3, bufaddr(dbx_s3), 16);
    dbx_bench(4, bufaddr(dbx_s4), 16);
    dbx_bench(22, bufaddr(dbx_s22), 16);
    dbx_bench(5, bufaddr(dbx_s5), 16);
    dbx_bench(6, bufaddr(dbx_s6), 16);
    dbx_bench(7, bufaddr(dbx_s7), 16);
    dbx_bench(8, bufaddr(dbx_s8), 16);
    dbx_bench(9, bufaddr(dbx_s9), 16);
    dbx_bench(10, bufaddr(dbx_s10), 16);
    dbx_bench(11, bufaddr(dbx_s11), 16);
    dbx_agree();
    dbx_bench(12, bufaddr(dbx_s12), 16);
    dbx_bench(13, bufaddr(dbx_s13), 16);
    dbx_bench(14, bufaddr(dbx_s14), 16);
    dbx_bench(15, bufaddr(dbx_s15), 16);
    dbx_bench(16, bufaddr(dbx_s16), 16);
    dbx_agree();
    dbx_bench(17, bufaddr(dbx_s17), 16);
    dbx_staged_ok();
    dbx_bench(18, bufaddr(dbx_s18), 16);
    dbx_bench(19, bufaddr(dbx_s19), 24);
    dbx_bench(20, bufaddr(dbx_s20), 24);
    dbx_bench(21, bufaddr(dbx_s21), 24);
    dbx_totals();
    dbx_check0();
    if sys == 1 {
        dbx_syscalls();
    }
    dbx_puts(bufaddr(dbx_m_dec), 8);
    dbx_puts(bufaddr(dbx_m_n), 8); put_num(n);
    dbx_puts(bufaddr(dbx_m_runs), 8); put_num(dbx_runs);
    dbx_puts(bufaddr(dbx_m_f), 8); put_num(dbx_fail);
    dbx_puts(bufaddr(dbx_m_vec), 8); put_num(ecb_nvec);
    put('\n');
    flush();
    if dbx_fail != 0 {
        exit(1);
    }
    return 0;
}
@halts("a test or tool: bad input or a failed check stops it");
