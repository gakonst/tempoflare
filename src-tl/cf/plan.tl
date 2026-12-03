// The Chain DO core's fetch planner (prefix dq_): it turns a window of
// finalized mainnet blocks into tempolang's vector lines and the witness
// they import against, the work scripts/node-follow/fetch-live.sh WITNESS=1
// does with curl, jq and its tl0 helpers (node/fetch.sh's B / T / F / A / S
// / R, node/fetch_witness.sh's W, node/fetch_state.sh's H / X / Y / Z,
// node/fetch_witness_fix.sh's proofs for created accounts, slots no trace
// lists and branch-collapse siblings), as FETCH actions and FETCHED events.
//
// A window is up to DQ_WMAX blocks N .. N + n - 1 at or below the finalized
// head, in three phases, each a set of JSON-RPC batch POSTs to cfg rpc=:
//   1 head   eth_getBlockByNumber("finalized"), the parent header, the
//            epoch's boundary block (its extra data: the K line) when the
//            follower has no identity yet, and per block its header with
//            the transactions, debug_getRawBlock, debug_traceBlockByNumber
//            with the prestate tracer and in diff mode, and
//            consensus_getFinalization
//   2 proof  eth_getProof at N - 1 of every account the prestate lists
//            with its slots, the EIP-2935 history slot, and every account
//            and slot the diff writes that the prestate does not list
//            (fetch_witness_fix.sh's initial pass); every node goes into
//            node/witness.tl's table
//   3 fix    each block's state root computed from the witness and the
//            diff (drivers/node_state.tl's dry run); a branch that collapses
//            onto a sibling the witness lacks gets the sibling from the
//            deleted key's eth_getProof at N (the post-state node it merged
//            into, cut back to the sibling's path and checked by its hash
//            in the parent's branch) and, failing that, from a slot ground
//            to the sibling's path (drivers/node_state_grind.tl) at N - 1
// then every block's lines go through the follower in order, and the next
// block number and the counters commit (pg_put, pg_sync).
//
// FETCH urls are cfg rpc= with a fragment #<boot>.<gen>.<i> (not sent; the
// host returns the url byte for byte): a FETCHED of another boot or phase,
// or one already answered, is dropped, and a TICK re-sends any fetch
// unanswered for DQ_RETRY_NS. At most TF_FETCH_MAX are in flight.

@kinds("JSON and line bytes compared as the characters they are; phases compared as numbers");

const DQ_WMAX = 8;                     // blocks per window
const DQ_SCAP = 2097152;               // the window's store: lines, raw blocks, certificates
const DQ_QMAX = 2048;                  // proof requests per window
const DQ_QSMAX = 8192;                 // their slots
const DQ_FMAX = 256;                   // fetches per phase
const DQ_PPAR = 6;                     // proof fetches a phase spreads over (latency), at least DQ_PMIN calls each (subrequests)
const DQ_PMIN = 8;
const DQ_PB = 50;                      // eth_getProof calls per fetch: upstream meters 4 units a proof against a burst of 240 (and 100 calls a batch)
const DQ_AMAX = 4096;                  // a block's prestate accounts, diff accounts
const DQ_SMAX = 16384;                 // a block's prestate slots, diff slots
const DQ_RETRY_NS = 20000000000;       // a fetch unanswered this long is sent again
const DQ_IDLE_NS = 1000000000;         // the head poll's period once caught up (cfg poll_ms=)
const DQ_BO_MAX = 32000000000;         // the longest backoff after an upstream refusal (429, 5xx)
const DQ_EPOCH = 21600;
const DQ_NODE = 4096;                  // a trie node's bytes (witness.tl WT_ENCN is 1,300)
const DQ_GRIND_MAX = 5;                // nibbles a ground slot matches (16^5 keccaks at most, est.)

// ---- the store ----
var dq_s: [u8; 2097152];               // DQ_SCAP
@range(DQ_SCAP) var dq_sn: u64;
var dq_sover: u64;                     // the window did not fit

@total fn dq_c(c: u64) -> u64 {
    let n = dq_sn;
    if n >= DQ_SCAP {
        dq_sover = 1;
        return 0;
    }
    dq_s[n] = c & 255;
    dq_sn = n + 1;
    return 0;
}

@total @span(p, n) fn dq_mem(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < DQ_SCAP fuel DQ_SCAP {
        dq_c(load8(p + i));
        i = i + 1;
    }
    return 0;
}

// The input buffer's bytes [o, o + n) (a JSON string's content).
@total fn dq_in(o: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < DQ_SCAP fuel DQ_SCAP {
        dq_c(cj_c(wadd(o, i)));
        i = i + 1;
    }
    return 0;
}

// The content of the JSON string at o, or the n bytes at d when o is not a string.
@total @span(d, dn) fn dq_str(o: u64, d: u64, dn: u64) -> u64 {
    if o == TF_NONE || cj_c(o) != 34 {
        return dq_mem(d, dn);
    }
    let e = cj_str_end(o);
    if e < wadd(o, 2) {
        return dq_mem(d, dn);
    }
    return dq_in(wadd(o, 1), wsub(wsub(e, o), 2));
}

// A JSON value's raw text (a number), or the n bytes at d when absent.
@total @span(d, dn) fn dq_raw(o: u64, d: u64, dn: u64) -> u64 {
    if o == TF_NONE || cj_c(o) == 'n' {
        return dq_mem(d, dn);
    }
    let e = cj_skip(o);
    if e <= o {
        return dq_mem(d, dn);
    }
    return dq_in(o, e - o);
}

// fetch_blocks' pad64: a "0x.." string's digits left-padded with '0' to 64
// (the digits as they are past 64), "0x0" when absent.
@total fn dq_pad64(o: u64) -> u64 {
    let s = TF_NONE;
    if o != TF_NONE {
        s = cj_hex(o);
    }
    let n = 1;
    if s != TF_NONE {
        n = cj_hn;
    }
    let i = n;
    while i < 64 fuel 64 {
        dq_c('0');
        i = i + 1;
    }
    if s == TF_NONE {
        return dq_c('0');
    }
    return dq_in(s, n);
}

@total fn dq_dec(v: u64) -> u64 {
    let n = 0;
    let x = v;
    while n < 20 fuel 20 {
        fo_dd[19 - n] = '0' + x % 10;
        n = n + 1;
        x = x / 10;
        if x == 0 {
            break;
        }
    }
    let j = 20 - n;
    while j < 20 fuel 20 {
        dq_c(fo_dd[j]);
        j = j + 1;
    }
    return 0;
}

var dq_hexd: [u8; 16] = "0123456789abcdef";
@total @span(p, n) fn dq_hex(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < DQ_SCAP fuel DQ_SCAP {
        let b = load8(p + i);
        dq_c(dq_hexd[(b >> 4) & 15]);
        dq_c(dq_hexd[b & 15]);
        i = i + 1;
    }
    return 0;
}

// The bytes of the hex string at o into the store: their offset (dq_bn
// their count), TF_NONE when it is not one or does not fit.
var dq_bn: u64;
@total fn dq_bytes(o: u64) -> u64 {
    dq_bn = 0;
    let s = cj_hex(o);
    if s == TF_NONE {
        s = cj_hex_bare(o);
    }
    if s == TF_NONE {
        return TF_NONE;
    }
    let n = cj_hn;
    if n % 2 != 0 {
        return TF_NONE;
    }
    let at = dq_sn;
    let i = 0;
    while i < n && i < TF_IN_CAP fuel TF_IN_CAP {
        let hi = cj_hexv(cj_c(wadd(s, i))) & 15;
        let lo = cj_hexv(cj_c(wadd(s, i + 1))) & 15;
        dq_c(hi * 16 + lo);
        i = i + 2;
    }
    if dq_sover == 1 {
        return TF_NONE;
    }
    dq_bn = n / 2;
    return at;
}

// ---- the window ----
var dq_boot: u64;                      // random per boot: the fetch tags' first part
var dq_gen: u64;                       // the phase's number
var dq_phase: u64;                     // 0 idle, 1 head, 2 proof, 3 fix
var dq_next: u64;                      // the next block to import
var dq_fin: u64;                       // the finalized head last seen (0: none yet)
var dq_wn: u64;                        // blocks in the window
var dq_wcap: u64;                      // the window's size now (halved when a head answer is too big)
var dq_pbatch: u64;                    // eth_getProof calls per fetch now
var dq_round: u64;                     // fix rounds this window
var dq_kneed: u64;                     // the follower has no identity: send a K line first
var dq_kline: [u8; 65536];             // "K <extra data hex>"
@range(65536) var dq_kn: u64;
var dq_ptime: u64;                     // when the last head poll was sent
var dq_idle_ns: u64;                   // the head poll's period (DQ_IDLE_NS, or cfg poll_ms=)
var dq_bo: u64;                        // the backoff now (ns; 0 after an answer)
var dq_hold: u64;                      // no fetch is sent before this (ns)

var dq_num: [u64; 8];                  // DQ_WMAX
var dq_lo: [u64; 8];                   // its B..S lines in the store
var dq_ln: [u64; 8];
var dq_do: [u64; 8];                   // its H / X / Y / Z lines
var dq_dn: [u64; 8];
var dq_ro: [u64; 8];                   // its raw block (bytes)
var dq_rn: [u64; 8];
var dq_co: [u64; 8];                   // its certificate (bytes; dq_cn 0: none)
var dq_cn: [u64; 8];
var dq_ok: [u64; 8];                   // the dry run: 0 not run, 1 root ok, 2 needs, 3 bad, 4 unavailable
var dq_h: [u8; 1024];                  // per block 4 x 32: hash, state root, parent state root, parent hash

@total @span(return, 32) @pre(j < DQ_WMAX && w < 4) fn dq_hp(j: u64, w: u64) -> u64 {
    return bufaddr(dq_h) + 128 * j + 32 * w;
}

// ---- proof requests (eth_getProof) ----
@range(DQ_QMAX) var dq_qn: u64;
var dq_qb: [u64; 2048];                // the block (window index)
var dq_qat: [u64; 2048];               // 0: at its parent, 1: at the block itself (post)
var dq_qa: [u8; 40960];                // the address (20 each)
var dq_qs0: [u64; 2048];               // its slots: dq_qs[s0 .. s0 + sn)
var dq_qsn: [u64; 2048];
var dq_qneed: [u64; 2048];             // a fix: its need's index + 1 (0: none)
@range(DQ_QSMAX) var dq_qsc: u64;
var dq_qs: [u8; 262144];               // 32 each
@range(DQ_QMAX) var dq_qlo: u64;       // the phase's requests: [qlo, qn)

@total @span(return, 20) @pre(i < DQ_QMAX) fn dq_qap(i: u64) -> u64 {
    return bufaddr(dq_qa) + 20 * i;
}

@total @span(return, 32) @pre(i < DQ_QSMAX) fn dq_qsp(i: u64) -> u64 {
    return bufaddr(dq_qs) + 32 * i;
}

// The request of block j for the 20 bytes at a at (at): its index, a new
// one when this phase has none; TF_NONE when the table is full.
@span(a, 20) fn dq_req(j: u64, a: u64, at: u64) -> u64 {
    let i = dq_qlo;
    while i < dq_qn && i < DQ_QMAX fuel DQ_QMAX {
        if dq_qb[i] == j && dq_qat[i] == at && dq_qneed[i] == 0 && mem_eq(dq_qap(i), a, 20) == 1 {
            return i;
        }
        i = i + 1;
    }
    let k = dq_qn;
    if k >= DQ_QMAX {
        return TF_NONE;
    }
    dq_qb[k] = j;
    dq_qat[k] = at;
    mem_copy(dq_qap(k), a, 20);
    dq_qs0[k] = dq_qsc;
    dq_qsn[k] = 0;
    dq_qneed[k] = 0;
    dq_qn = k + 1;
    return k;
}

// Slot s32 on request i (kept in order; its slots must be the last ones added).
@span(s32, 32) fn dq_slot(i: u64, s32: u64) -> u64 {
    if i >= DQ_QMAX || i >= dq_qn {
        return 0;
    }
    let k = dq_qsc;
    if k >= DQ_QSMAX {
        return 0;
    }
    if wadd(dq_qs0[i], dq_qsn[i]) != k {
        // another request took slots since: move this one's to the end
        let s = dq_qs0[i];
        let n = dq_qsn[i];
        if n >= DQ_QSMAX || s >= DQ_QSMAX || k >= DQ_QSMAX || n > DQ_QSMAX - k - 1 {
            return 0;
        }
        let t = 0;
        while t < n && t < DQ_QSMAX fuel DQ_QSMAX {
            let a = k + t;
            let b = wadd(s, t);
            if a >= DQ_QSMAX || b >= DQ_QSMAX {
                return 0;
            }
            mem_copy(dq_qsp(a), dq_qsp(b), 32);
            t = t + 1;
        }
        dq_qs0[i] = k;
        k = k + n;
    }
    if k >= DQ_QSMAX {
        return 0;
    }
    mem_copy(dq_qsp(k), s32, 32);
    dq_qsn[i] = wadd(dq_qsn[i], 1);
    dq_qsc = k + 1;
    return 0;
}

// Whether request i (block j's) already has slot s32.
@span(s32, 32) fn dq_has_slot(i: u64, s32: u64) -> u64 {
    if i >= DQ_QMAX {
        return 0;
    }
    let s = dq_qs0[i];
    let n = dq_qsn[i];
    let t = 0;
    while t < n && t < DQ_QSMAX fuel DQ_QSMAX {
        let q = wadd(s, t);
        if q < DQ_QSMAX && mem_eq(dq_qsp(q), s32, 32) == 1 {
            return 1;
        }
        t = t + 1;
    }
    return 0;
}

// ---- fetches ----
@range(DQ_FMAX) var dq_fn: u64;        // this phase's fetches
var dq_fdone: [u64; 256];
var dq_ft: [u64; 256];                 // sent at (ns; 0: not sent)
var dq_flo: [u64; 256];                // phase 2 and 3: its requests [lo, hi)
var dq_fhi: [u64; 256];
var dq_fbig: u64;                      // an answer was over TF_IN_CAP

var dq_tmp: [u8; 4096];                // DQ_NODE: a node, an address, a word
var dq_tmp2: [u8; 4096];
var dq_w32: [u8; 32];
var dq_w32b: [u8; 32];

// ---- requests ----
var dq_l_rpc0: [u8; 22] = "{\"jsonrpc\":\"2.0\",\"id\":";
var dq_l_meth: [u8; 11] = ",\"method\":\"";
var dq_l_par: [u8; 11] = "\",\"params\":";
var dq_l_gbn: [u8; 20] = "eth_getBlockByNumber";
var dq_l_raw: [u8; 17] = "debug_getRawBlock";
var dq_l_trace: [u8; 24] = "debug_traceBlockByNumber";
var dq_l_fin: [u8; 25] = "consensus_getFinalization";
var dq_l_proof: [u8; 12] = "eth_getProof";
var dq_l_finalized: [u8; 19] = "[\"finalized\",false]";
var dq_l_false: [u8; 8] = "\",false]";
var dq_l_true: [u8; 7] = "\",true]";
var dq_l_end1: [u8; 2] = "\"]";
var dq_l_pre: [u8; 30] = "\",{\"tracer\":\"prestateTracer\"}]";
var dq_l_diff: [u8; 63] = "\",{\"tracer\":\"prestateTracer\",\"tracerConfig\":{\"diffMode\":true}}]";
var dq_l_height: [u8; 11] = "[{\"height\":";
var dq_l_hend: [u8; 2] = "}]";

@total @span(p, n) fn dq_lit(p: u64, n: u64) -> u64 {
    return tf_rec_mem(p, n);
}

// ,{"jsonrpc":"2.0","id":<id>,"method":"<m>","params":
@total @span(m, mn) fn dq_call(first: u64, id: u64, m: u64, mn: u64) -> u64 {
    if first == 0 {
        tf_rec_u8(',');
    }
    dq_lit(bufaddr(dq_l_rpc0), 22);
    tf_rec_dec(id);
    dq_lit(bufaddr(dq_l_meth), 11);
    dq_lit(m, mn);
    return dq_lit(bufaddr(dq_l_par), 11);
}

// ["0x<n>"<tail>
@total @span(t, tn) fn dq_numpar(n: u64, t: u64, tn: u64) -> u64 {
    tf_rec_u8('[');
    tf_rec_u8(34);
    tf_rec_hex(n);
    return dq_lit(t, tn);
}

// The head phase's batch.
fn dq_body_head() -> u64 {
    tf_rec_u8('[');
    dq_call(1, 1, bufaddr(dq_l_gbn), 20);
    dq_lit(bufaddr(dq_l_finalized), 19);
    tf_rec_u8('}');
    if dq_kneed == 1 && dq_kn == 0 {
        let e = dq_next / DQ_EPOCH;
        let b = 0;
        if e != 0 {
            b = e * DQ_EPOCH - 1;
        }
        dq_call(0, 2, bufaddr(dq_l_gbn), 20);
        dq_numpar(b, bufaddr(dq_l_false), 8);
        tf_rec_u8('}');
    }
    if dq_wn > 0 && dq_next > 0 {
        dq_call(0, 3, bufaddr(dq_l_gbn), 20);
        dq_numpar(dq_next - 1, bufaddr(dq_l_false), 8);
        tf_rec_u8('}');
    }
    let j = 0;
    while j < dq_wn && j < DQ_WMAX fuel DQ_WMAX {
        let n = wadd(dq_next, j);
        let id = 16 + 8 * j;
        dq_call(0, id, bufaddr(dq_l_gbn), 20);
        dq_numpar(n, bufaddr(dq_l_true), 7);
        tf_rec_u8('}');
        dq_call(0, id + 1, bufaddr(dq_l_raw), 17);
        dq_numpar(n, bufaddr(dq_l_end1), 2);
        tf_rec_u8('}');
        dq_call(0, id + 2, bufaddr(dq_l_trace), 24);
        dq_numpar(n, bufaddr(dq_l_pre), 30);
        tf_rec_u8('}');
        dq_call(0, id + 3, bufaddr(dq_l_trace), 24);
        dq_numpar(n, bufaddr(dq_l_diff), 63);
        tf_rec_u8('}');
        dq_call(0, id + 4, bufaddr(dq_l_fin), 25);
        dq_lit(bufaddr(dq_l_height), 11);
        tf_rec_dec(n);
        dq_lit(bufaddr(dq_l_hend), 2);
        tf_rec_u8('}');
        j = j + 1;
    }
    return tf_rec_u8(']');
}

@total @span(p, n) fn dq_rec_hex(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 64 fuel 64 {
        let b = load8(p + i);
        tf_rec_u8(dq_hexd[(b >> 4) & 15]);
        tf_rec_u8(dq_hexd[b & 15]);
        i = i + 1;
    }
    return 0;
}

// The proof phase's batch of requests [lo, hi).
fn dq_body_proofs(lo: u64, hi: u64) -> u64 {
    tf_rec_u8('[');
    let i = lo;
    while i < hi && i < dq_qn && i < DQ_QMAX fuel DQ_QMAX {
        dq_call(i == lo, i, bufaddr(dq_l_proof), 12);
        tf_rec_u8('[');
        tf_rec_u8(34);
        tf_rec_u8('0');
        tf_rec_u8('x');
        dq_rec_hex(dq_qap(i), 20);
        tf_rec_u8(34);
        tf_rec_u8(',');
        tf_rec_u8('[');
        let s = dq_qs0[i];
        let t = 0;
        while t < dq_qsn[i] && t < DQ_QSMAX fuel DQ_QSMAX {
            let q = s + t;
            if q >= DQ_QSMAX {
                break;
            }
            if t > 0 {
                tf_rec_u8(',');
            }
            tf_rec_u8(34);
            tf_rec_u8('0');
            tf_rec_u8('x');
            dq_rec_hex(dq_qsp(q), 32);
            tf_rec_u8(34);
            t = t + 1;
        }
        tf_rec_u8(']');
        tf_rec_u8(',');
        tf_rec_u8(34);
        let j = dq_qb[i];
        let n = 0;
        if j < DQ_WMAX {
            n = dq_num[j];
        }
        if dq_qat[i] == 0 && n > 0 {
            n = n - 1;
        }
        tf_rec_hex(n);
        tf_rec_u8(34);
        tf_rec_u8(']');
        tf_rec_u8('}');
        i = i + 1;
    }
    return tf_rec_u8(']');
}

// FETCH i of this phase: cfg rpc= #<boot>.<gen>.<i>, then its batch.
fn dq_send(i: u64, now: u64) -> u64 {
    if i >= DQ_FMAX || fc_rpcn == 0 {
        return 0;
    }
    if tf_rec_open(TF_ACT_FETCH) == 0 {
        return 0;
    }
    tf_rec_mem(bufaddr(fc_rpc), fc_rpcn);
    tf_rec_u8('#');
    tf_rec_dec(dq_boot);
    tf_rec_u8('.');
    tf_rec_dec(dq_gen);
    tf_rec_u8('.');
    tf_rec_dec(i);
    tf_rec_u8(0);
    if dq_phase == 1 {
        dq_body_head();
    } else {
        dq_body_proofs(dq_flo[i], dq_fhi[i]);
    }
    if tf_rec_close() == 1 {
        dq_ft[i] = now;
    }
    return 0;
}

// Sends the phase's fetches not answered and not in flight (or in flight
// past DQ_RETRY_NS), at most TF_FETCH_MAX in flight.
fn dq_pump(now: u64) -> u64 {
    if now < dq_hold {
        tf_emit_alarm(dq_hold);
        return 0;
    }
    let fl = 0;
    let i = 0;
    while i < dq_fn && i < DQ_FMAX fuel DQ_FMAX {
        if dq_fdone[i] == 0 && dq_ft[i] != 0 && now < wadd(dq_ft[i], DQ_RETRY_NS) {
            fl = fl + 1;
        }
        i = i + 1;
    }
    i = 0;
    while i < dq_fn && i < DQ_FMAX && fl < TF_FETCH_MAX fuel DQ_FMAX {
        if dq_fdone[i] == 0 && (dq_ft[i] == 0 || now >= wadd(dq_ft[i], DQ_RETRY_NS)) {
            dq_send(i, now);
            fl = fl + 1;
        }
        i = i + 1;
    }
    return 0;
}

// A new phase of n fetches.
fn dq_begin(phase: u64, n: u64) -> u64 {
    dq_phase = phase;
    dq_gen = wadd(dq_gen, 1);
    dq_fn = 0;
    let k = n;
    if k > DQ_FMAX {
        k = DQ_FMAX;
    }
    let i = 0;
    while i < k && i < DQ_FMAX fuel DQ_FMAX {
        dq_fdone[i] = 0;
        dq_ft[i] = 0;
        dq_flo[i] = 0;
        dq_fhi[i] = 0;
        i = i + 1;
    }
    dq_fn = k;
    return 0;
}

// Fetches for the requests [qlo, qn), dq_pbatch each.
fn dq_begin_proofs(phase: u64, now: u64) -> u64 {
    // upstream answers a POST's proofs one after another (about 90 ms
    // each): the phase's requests over up to DQ_PPAR fetches in parallel,
    // DQ_PMIN to dq_pbatch (DQ_PB) a fetch
    let nq = 0;
    if dq_qn > dq_qlo {
        nq = dq_qn - dq_qlo;
    }
    // catching up, latency rules (DQ_PPAR); at the head, subrequests (2)
    let par = DQ_PPAR;
    if wadd(dq_next, dq_wn) > dq_fin {
        par = 2;
    }
    let b = (nq + par - 1) / par;
    if b < DQ_PMIN {
        b = DQ_PMIN;
    }
    let cap = dq_pbatch;
    if cap == 0 || cap > DQ_PB {
        cap = DQ_PB;
    }
    if b > cap {
        b = cap;
    }
    let n = 0;
    if nq > 0 {
        n = (nq + b - 1) / b;
    }
    dq_begin(phase, n);
    let i = 0;
    let lo = dq_qlo;
    while i < dq_fn && i < DQ_FMAX fuel DQ_FMAX {
        dq_flo[i] = lo;
        let hi = wadd(lo, b);
        if hi > dq_qn {
            hi = dq_qn;
        }
        dq_fhi[i] = hi;
        lo = hi;
        i = i + 1;
    }
    return dq_pump(now);
}

// ---- the head phase's answer ----

// Whether the JSON strings at a and b have the same content (fold: ASCII case).
@total fn dq_seq(a: u64, b: u64, fold: u64) -> u64 {
    if cj_c(a) != 34 || cj_c(b) != 34 {
        return 0;
    }
    let i = 1;
    while i < TF_IN_CAP fuel TF_IN_CAP {
        let x = cj_c(wadd(a, i));
        let y = cj_c(wadd(b, i));
        if fold == 1 {
            if x >= 'A' && x <= 'Z' {
                x = x + 32;
            }
            if y >= 'A' && y <= 'Z' {
                y = y + 32;
            }
        }
        if x != y {
            return 0;
        }
        if x == 34 || x == 0 {
            return x == 34;
        }
        i = i + 1;
    }
    return 0;
}

// The hex string at o as a 32-byte word, right-aligned, into the 32 bytes at d: 1, or 0.
@total @span(d, 32) fn dq_word(o: u64, d: u64) -> u64 {
    let s = cj_hex(o);
    if s == TF_NONE || cj_hn > 64 {
        return 0;
    }
    let n = cj_hn;
    let i = 0;
    while i < 32 fuel 32 {
        store8(d + i, 0);
        i = i + 1;
    }
    // digit k of n (from the right) lands in byte 31 - k / 2
    let k = 0;
    while k < n && k < 64 fuel 64 {
        let c = cj_hexv(cj_c(wadd(s, wsub(wsub(n, 1), k)))) & 15;
        let at = 31 - k / 2;
        if k % 2 == 0 {
            store8(d + at, c);
        } else {
            store8(d + at, load8(d + at) | (c << 4));
        }
        k = k + 1;
    }
    return 1;
}

// The 20-byte address of the hex string at o into the 20 bytes at d: 1, or 0.
@total @span(d, 20) fn dq_addr(o: u64, d: u64) -> u64 {
    if cj_hex(o) == TF_NONE || cj_hn != 40 {
        return 0;
    }
    return cj_bytes(o, d, 20) == 20;
}

var dq_k_number: [u8; 6] = "number";
var dq_k_hash: [u8; 4] = "hash";
var dq_k_txs: [u8; 12] = "transactions";
var dq_k_from: [u8; 4] = "from";
var dq_k_sroot: [u8; 9] = "stateRoot";
var dq_k_phash: [u8; 10] = "parentHash";
var dq_k_extra: [u8; 9] = "extraData";
var dq_k_result: [u8; 6] = "result";
var dq_k_pre: [u8; 3] = "pre";
var dq_k_post: [u8; 4] = "post";
var dq_k_bal: [u8; 7] = "balance";
var dq_k_nonce: [u8; 5] = "nonce";
var dq_k_code: [u8; 4] = "code";
var dq_k_storage: [u8; 7] = "storage";
var dq_k_cert: [u8; 11] = "certificate";
var dq_l_zero: [u8; 1] = "0";
var dq_l_0x: [u8; 2] = "0x";
var dq_l_0x0: [u8; 3] = "0x0";

// The 32-byte word of the hex string at o into slot w of block j: 1, or 0.
@total @pre(j < DQ_WMAX && w < 4) fn dq_hset(j: u64, w: u64, o: u64) -> u64 {
    if cj_hex(o) == TF_NONE || cj_hn != 64 {
        return 0;
    }
    return cj_bytes(o, dq_hp(j, w), 32) == 32;
}

// prestate merge (fetch_blocks fb_merge / fb_created / fb_emit_state) and
// the diff fold (fetch_state.sh's jq), a block at a time
@range(DQ_AMAX) var dq_pan: u64;
var dq_pak: [u64; 4096];               // the account's key (its string's offset)
var dq_pav: [u64; 4096];               // its first value
var dq_pacr: [u64; 4096];              // 1: created in the block (no A line)
@range(DQ_SMAX) var dq_psn: u64;
var dq_pso: [u64; 16384];              // owner
var dq_psk: [u64; 16384];              // key
var dq_psv: [u64; 16384];              // value
@range(DQ_AMAX) var dq_dan: u64;
var dq_dak: [u64; 4096];
var dq_dadead: [u64; 4096];
var dq_dab: [u64; 4096];               // balance, nonce, code: value offsets (TF_NONE: absent)
var dq_dano: [u64; 4096];
var dq_dac: [u64; 4096];
var dq_datx: [u64; 4096];              // the tx (+ 1) that last handled it
@range(DQ_SMAX) var dq_dsn: u64;
var dq_dsa: [u64; 16384];              // owner (TF_NONE: dropped)
var dq_dsk: [u64; 16384];
var dq_dsv: [u64; 16384];              // value offset (TF_NONE: zero)

@total fn dq_pfind(k: u64) -> u64 {
    let i = 0;
    while i < dq_pan && i < DQ_AMAX fuel DQ_AMAX {
        if dq_seq(dq_pak[i], k, 0) == 1 {
            return i;
        }
        i = i + 1;
    }
    return TF_NONE;
}

@total fn dq_dfind(k: u64) -> u64 {
    let i = 0;
    while i < dq_dan && i < DQ_AMAX fuel DQ_AMAX {
        if dq_seq(dq_dak[i], k, 0) == 1 {
            return i;
        }
        i = i + 1;
    }
    return TF_NONE;
}

// The prestate traces (an array of {result: {addr: {..., storage}}}) merged:
// first appearance of each account and of each of its slots.
fn dq_merge(pre: u64) -> u64 {
    dq_pan = 0;
    dq_psn = 0;
    let t = cj_first(pre);
    let it = 0;
    while t != TF_NONE && it < 1048576 fuel 1048576 {
        it = it + 1;
        let r = cj_get(t, bufaddr(dq_k_result), 6);
        let k = cj_okey(r);
        let it2 = 0;
        while k != TF_NONE && it2 < DQ_AMAX fuel DQ_AMAX {
            it2 = it2 + 1;
            let v = cj_oval(k);
            let a = dq_pfind(k);
            if a == TF_NONE {
                if dq_pan >= DQ_AMAX {
                    return 1;
                }
                a = dq_pan;
                dq_pak[a] = k;
                dq_pav[a] = v;
                dq_pacr[a] = 0;
                dq_pan = a + 1;
            }
            let sto = cj_get(v, bufaddr(dq_k_storage), 7);
            let s = cj_okey(sto);
            let it3 = 0;
            while s != TF_NONE && it3 < DQ_SMAX fuel DQ_SMAX {
                it3 = it3 + 1;
                let dup = 0;
                let q = 0;
                while q < dq_psn && q < DQ_SMAX fuel DQ_SMAX {
                    if dq_pso[q] == a && dq_seq(dq_psk[q], s, 0) == 1 {
                        dup = 1;
                        break;
                    }
                    q = q + 1;
                }
                if dup == 0 {
                    if dq_psn >= DQ_SMAX {
                        return 1;
                    }
                    let n = dq_psn;
                    dq_pso[n] = a;
                    dq_psk[n] = s;
                    dq_psv[n] = cj_oval(s);
                    dq_psn = n + 1;
                }
                s = cj_onext(s);
            }
            k = cj_onext(k);
        }
        t = cj_next(t);
    }
    return 0;
}

// Accounts the diff traces create (post keys not in that tx's pre, case
// folded) lose their A lines.
fn dq_created(diff: u64) -> u64 {
    let t = cj_first(diff);
    let it = 0;
    while t != TF_NONE && it < 1048576 fuel 1048576 {
        it = it + 1;
        let r = cj_get(t, bufaddr(dq_k_result), 6);
        let pre = cj_get(r, bufaddr(dq_k_pre), 3);
        let post = cj_get(r, bufaddr(dq_k_post), 4);
        let k = cj_okey(post);
        let it2 = 0;
        while k != TF_NONE && it2 < DQ_AMAX fuel DQ_AMAX {
            it2 = it2 + 1;
            let inpre = 0;
            let p = cj_okey(pre);
            let it3 = 0;
            while p != TF_NONE && it3 < DQ_AMAX fuel DQ_AMAX {
                it3 = it3 + 1;
                if dq_seq(p, k, 0) == 1 {
                    inpre = 1;
                    break;
                }
                p = cj_onext(p);
            }
            if inpre == 0 {
                let a = 0;
                while a < dq_pan && a < DQ_AMAX fuel DQ_AMAX {
                    if dq_seq(dq_pak[a], k, 1) == 1 {
                        dq_pacr[a] = 1;
                    }
                    a = a + 1;
                }
            }
            k = cj_onext(k);
        }
        t = cj_next(t);
    }
    return 0;
}

// One diff slot of account a: key k, value v (TF_NONE: zero).
fn dq_dset(a: u64, k: u64, v: u64) -> u64 {
    let q = 0;
    while q < dq_dsn && q < DQ_SMAX fuel DQ_SMAX {
        if dq_dsa[q] == a && dq_seq(dq_dsk[q], k, 0) == 1 {
            dq_dsv[q] = v;
            return 0;
        }
        q = q + 1;
    }
    let n = dq_dsn;
    if n >= DQ_SMAX {
        return 1;
    }
    dq_dsa[n] = a;
    dq_dsk[n] = k;
    dq_dsv[n] = v;
    dq_dsn = n + 1;
    return 0;
}

@total fn dq_ddrop(a: u64) -> u64 {
    let q = 0;
    while q < dq_dsn && q < DQ_SMAX fuel DQ_SMAX {
        if dq_dsa[q] == a {
            dq_dsa[q] = TF_NONE;
        }
        q = q + 1;
    }
    return 0;
}

// Address key k of tx tn: fetch_state.sh's reduce step.
fn dq_fold1(tn: u64, k: u64, pre: u64, post: u64) -> u64 {
    let a = dq_dfind(k);
    if a == TF_NONE {
        if dq_dan >= DQ_AMAX {
            return 1;
        }
        a = dq_dan;
        dq_dak[a] = k;
        dq_dadead[a] = 1;
        dq_datx[a] = 0;
        dq_dan = a + 1;
    }
    if a >= DQ_AMAX {
        return 1;
    }
    if dq_datx[a] == tn {
        return 0;                       // its tx already folded it (pre then post keys)
    }
    dq_datx[a] = tn;
    let pv = TF_NONE;
    let ov = TF_NONE;
    if pre != TF_NONE {
        pv = dq_getk(pre, k);
    }
    if post != TF_NONE {
        ov = dq_getk(post, k);
    }
    if ov != TF_NONE {
        if dq_dadead[a] == 1 {
            dq_dab[a] = TF_NONE;
            dq_dano[a] = TF_NONE;
            dq_dac[a] = TF_NONE;
            if pv != TF_NONE {
                dq_dab[a] = cj_get(pv, bufaddr(dq_k_bal), 7);
                dq_dano[a] = cj_get(pv, bufaddr(dq_k_nonce), 5);
                dq_dac[a] = cj_get(pv, bufaddr(dq_k_code), 4);
            }
            dq_ddrop(a);
            dq_dadead[a] = 0;
        }
        let b = cj_get(ov, bufaddr(dq_k_bal), 7);
        if b != TF_NONE {
            dq_dab[a] = b;
        }
        let nn = cj_get(ov, bufaddr(dq_k_nonce), 5);
        if nn != TF_NONE {
            dq_dano[a] = nn;
        }
        let c = cj_get(ov, bufaddr(dq_k_code), 4);
        if c != TF_NONE {
            dq_dac[a] = c;
        }
        if pv != TF_NONE {
            let s = cj_okey(cj_get(pv, bufaddr(dq_k_storage), 7));
            let it = 0;
            while s != TF_NONE && it < DQ_SMAX fuel DQ_SMAX {
                it = it + 1;
                if dq_dset(a, s, TF_NONE) != 0 {
                    return 1;
                }
                s = cj_onext(s);
            }
        }
        let s2 = cj_okey(cj_get(ov, bufaddr(dq_k_storage), 7));
        let it2 = 0;
        while s2 != TF_NONE && it2 < DQ_SMAX fuel DQ_SMAX {
            it2 = it2 + 1;
            if dq_dset(a, s2, cj_oval(s2)) != 0 {
                return 1;
            }
            s2 = cj_onext(s2);
        }
    } else {
        dq_dadead[a] = 1;
        dq_ddrop(a);
    }
    return 0;
}

// The value of the member whose key equals the string at k, in object o.
@total fn dq_getk(o: u64, k: u64) -> u64 {
    let m = cj_okey(o);
    let it = 0;
    while m != TF_NONE && it < DQ_AMAX fuel DQ_AMAX {
        it = it + 1;
        if dq_seq(m, k, 0) == 1 {
            return cj_oval(m);
        }
        m = cj_onext(m);
    }
    return TF_NONE;
}

fn dq_fold(diff: u64) -> u64 {
    dq_dan = 0;
    dq_dsn = 0;
    let t = cj_first(diff);
    let tn = 0;
    while t != TF_NONE && tn < 1048576 fuel 1048576 {
        tn = tn + 1;
        let r = cj_get(t, bufaddr(dq_k_result), 6);
        let pre = cj_get(r, bufaddr(dq_k_pre), 3);
        let post = cj_get(r, bufaddr(dq_k_post), 4);
        let k = cj_okey(pre);
        let it = 0;
        while k != TF_NONE && it < DQ_AMAX fuel DQ_AMAX {
            it = it + 1;
            if dq_fold1(tn, k, pre, post) != 0 {
                return 1;
            }
            k = cj_onext(k);
        }
        k = cj_okey(post);
        it = 0;
        while k != TF_NONE && it < DQ_AMAX fuel DQ_AMAX {
            it = it + 1;
            if dq_fold1(tn, k, pre, post) != 0 {
                return 1;
            }
            k = cj_onext(k);
        }
        t = cj_next(t);
    }
    return 0;
}

// ---- a block of the head phase's answer ----

var dq_hist: [u8; 20];                 // 0x0000F90827F1C53a10cb7A02335B175320002935 (EIP-2935)
var dq_histx: [u8; 40] = "0000f90827f1c53a10cb7a02335b175320002935";

@total fn dq_hist_init() -> u64 {
    let i = 0;
    while i < 20 fuel 20 {
        dq_hist[i] = ((cj_hexv(dq_histx[2 * i]) & 15) << 4) | (cj_hexv(dq_histx[2 * i + 1]) & 15);
        i = i + 1;
    }
    return 0;
}

// Whether account key k (a string) has an A line: a prestate account not created.
@total fn dq_observed_a(k: u64) -> u64 {
    let a = dq_pfind(k);
    if a == TF_NONE || a >= DQ_AMAX {
        return TF_NONE;
    }
    if dq_pacr[a] == 1 {
        return TF_NONE;
    }
    return a;
}

// Block j of the head answer at root: its lines and diff lines in the store,
// its raw block and certificate, its proof requests. 0, or 1 when an
// answer is missing or does not parse (the window ends before it).
fn dq_block(j: u64, root: u64, parent: u64) -> u64 {
    if j >= DQ_WMAX {
        return 1;
    }
    let id = 16 + 8 * j;
    let b = cj_result(root, id);
    let raw = cj_result(root, id + 1);
    let pre = cj_result(root, id + 2);
    let diff = cj_result(root, id + 3);
    let fin = cj_result(root, id + 4);
    if b == TF_NONE || raw == TF_NONE || pre == TF_NONE || diff == TF_NONE {
        return 1;
    }
    let num = cj_num(cj_get(b, bufaddr(dq_k_number), 6));
    if num != wadd(dq_next, j) {
        return 1;
    }
    dq_num[j] = num;
    let hs = cj_get(b, bufaddr(dq_k_hash), 4);
    if dq_hset(j, 0, hs) == 0 || dq_hset(j, 1, cj_get(b, bufaddr(dq_k_sroot), 9)) == 0 || dq_hset(j, 3, cj_get(b, bufaddr(dq_k_phash), 10)) == 0 {
        return 1;
    }
    // the parent: the answer's parent header (j 0) or the window's block j - 1
    if j == 0 {
        if parent == TF_NONE || dq_hset(0, 2, cj_get(parent, bufaddr(dq_k_sroot), 9)) == 0 {
            return 1;
        }
        if dq_word(cj_get(parent, bufaddr(dq_k_hash), 4), bufaddr(dq_w32)) == 0 || mem_eq(bufaddr(dq_w32), dq_hp(0, 3), 32) == 0 {
            return 1;
        }
    } else {
        mem_copy(dq_hp(j, 2), dq_hp(j - 1, 1), 32);
        if mem_eq(dq_hp(j - 1, 0), dq_hp(j, 3), 32) == 0 {
            return 1;
        }
    }
    let txs = cj_get(b, bufaddr(dq_k_txs), 12);
    // B / T / F
    dq_lo[j] = dq_sn;
    dq_c('B');
    dq_c(' ');
    dq_dec(num);
    dq_c(' ');
    dq_str(hs, bufaddr(dq_l_0x), 2);
    dq_c(' ');
    dq_dec(cj_len(txs));
    dq_c(10);
    let t = cj_first(txs);
    let it = 0;
    while t != TF_NONE && it < 1048576 fuel 1048576 {
        it = it + 1;
        dq_c('T');
        dq_c(' ');
        if cj_c(t) == '{' {
            dq_str(cj_get(t, bufaddr(dq_k_hash), 4), bufaddr(dq_l_0x), 2);
            dq_c(10);
            dq_c('F');
            dq_c(' ');
            dq_str(cj_get(t, bufaddr(dq_k_from), 4), bufaddr(dq_l_0x), 2);
        } else {
            dq_str(t, bufaddr(dq_l_0x), 2);
        }
        dq_c(10);
        t = cj_next(t);
    }
    // A / S: the merged prestate without the accounts the block creates
    if dq_merge(pre) != 0 {
        return 1;
    }
    dq_created(diff);
    let a = 0;
    while a < dq_pan && a < DQ_AMAX fuel DQ_AMAX {
        if dq_pacr[a] == 0 {
            let k = dq_pak[a];
            let v = dq_pav[a];
            dq_c('A');
            dq_c(' ');
            dq_str(k, bufaddr(dq_l_0x), 2);
            dq_c(' ');
            dq_pad64(cj_get(v, bufaddr(dq_k_bal), 7));
            dq_c(' ');
            dq_raw(cj_get(v, bufaddr(dq_k_nonce), 5), bufaddr(dq_l_zero), 1);
            dq_c(' ');
            dq_str(cj_get(v, bufaddr(dq_k_code), 4), bufaddr(dq_l_0x), 2);
            dq_c(10);
            if dq_addr(k, bufaddr(dq_tmp)) == 0 {
                return 1;
            }
            let q = dq_req(j, bufaddr(dq_tmp), 0);
            let s = 0;
            while s < dq_psn && s < DQ_SMAX fuel DQ_SMAX {
                if dq_pso[s] == a {
                    dq_c('S');
                    dq_c(' ');
                    dq_str(k, bufaddr(dq_l_0x), 2);
                    dq_c(' ');
                    dq_pad64(dq_psk[s]);
                    dq_c(' ');
                    dq_pad64(dq_psv[s]);
                    dq_c(10);
                    if dq_word(dq_psk[s], bufaddr(dq_w32)) == 1 {
                        dq_slot(q, bufaddr(dq_w32));
                    }
                }
                s = s + 1;
            }
        }
        a = a + 1;
    }
    dq_ln[j] = wsub(dq_sn, dq_lo[j]);
    // the EIP-2935 history slot (N - 1) % 8191, which the system call writes
    let hq = dq_req(j, bufaddr(dq_hist), 0);
    let i = 0;
    while i < 32 fuel 32 {
        dq_w32[i] = 0;
        i = i + 1;
    }
    let hk = wsub(num, 1) % 8191;
    dq_w32[30] = (hk >> 8) & 255;
    dq_w32[31] = hk & 255;
    if dq_has_slot(hq, bufaddr(dq_w32)) == 0 {
        dq_slot(hq, bufaddr(dq_w32));
    }
    // H / X / Y / Z, and the accounts and slots the diff writes that the
    // prestate does not list (fetch_witness_fix.sh's initial pass)
    if dq_fold(diff) != 0 {
        return 1;
    }
    dq_do[j] = dq_sn;
    dq_c('H');
    dq_c(' ');
    dq_c('0');
    dq_c('x');
    dq_hex(dq_hp(j, 2), 32);
    dq_c(' ');
    dq_c('0');
    dq_c('x');
    dq_hex(dq_hp(j, 1), 32);
    dq_c(' ');
    dq_c('0');
    dq_c('x');
    dq_hex(dq_hp(j, 3), 32);
    dq_c(10);
    let d = 0;
    while d < dq_dan && d < DQ_AMAX fuel DQ_AMAX {
        let k = dq_dak[d];
        if dq_addr(k, bufaddr(dq_tmp)) == 0 {
            return 1;
        }
        let pa = dq_observed_a(k);
        let q = TF_NONE;
        if pa == TF_NONE {
            q = dq_req(j, bufaddr(dq_tmp), 0);
        }
        if dq_dadead[d] == 1 {
            dq_c('Z');
            dq_c(' ');
            dq_str(k, bufaddr(dq_l_0x), 2);
            dq_c(10);
        } else {
            dq_c('X');
            dq_c(' ');
            dq_str(k, bufaddr(dq_l_0x), 2);
            dq_c(' ');
            dq_pad64(dq_dab[d]);
            dq_c(' ');
            let nv = 0;
            if dq_dano[d] != TF_NONE {
                nv = cj_num(dq_dano[d]);
            }
            dq_dec(nv);
            dq_c(' ');
            dq_str(dq_dac[d], bufaddr(dq_l_0x), 2);
            dq_c(10);
            let s = 0;
            while s < dq_dsn && s < DQ_SMAX fuel DQ_SMAX {
                if dq_dsa[s] == d {
                    dq_c('Y');
                    dq_c(' ');
                    dq_str(k, bufaddr(dq_l_0x), 2);
                    dq_c(' ');
                    dq_pad64(dq_dsk[s]);
                    dq_c(' ');
                    if dq_dsv[s] == TF_NONE {
                        dq_pad64(TF_NONE);
                    } else {
                        dq_pad64(dq_dsv[s]);
                    }
                    dq_c(10);
                    if dq_word(dq_dsk[s], bufaddr(dq_w32)) == 1 && dq_observed_s(pa, bufaddr(dq_w32)) == 0 {
                        if q == TF_NONE {
                            q = dq_req(j, bufaddr(dq_tmp), 0);
                        }
                        if dq_has_slot(q, bufaddr(dq_w32)) == 0 {
                            dq_slot(q, bufaddr(dq_w32));
                        }
                    }
                }
                s = s + 1;
            }
        }
        d = d + 1;
    }
    dq_dn[j] = wsub(dq_sn, dq_do[j]);
    // the raw block and the certificate
    dq_ro[j] = dq_bytes(raw);
    dq_rn[j] = dq_bn;
    if dq_ro[j] == TF_NONE {
        return 1;
    }
    dq_cn[j] = 0;
    if fin != TF_NONE {
        let c = cj_get(fin, bufaddr(dq_k_cert), 11);
        if c != TF_NONE && cj_c(c) == 34 {
            dq_co[j] = dq_bytes(c);
            dq_cn[j] = dq_bn;
            if dq_co[j] == TF_NONE {
                return 1;
            }
        }
    }
    if dq_sover == 1 {
        return 1;
    }
    dq_ok[j] = 0;
    return 0;
}

// Whether prestate account a (TF_NONE: none) lists slot s32.
@span(s32, 32) fn dq_observed_s(a: u64, s32: u64) -> u64 {
    if a == TF_NONE {
        return 0;
    }
    let s = 0;
    while s < dq_psn && s < DQ_SMAX fuel DQ_SMAX {
        if dq_pso[s] == a && dq_word(dq_psk[s], bufaddr(dq_w32b)) == 1 && mem_eq(bufaddr(dq_w32b), s32, 32) == 1 {
            return 1;
        }
        s = s + 1;
    }
    return 0;
}

// ---- the head phase's answer ----

fn dq_on_head(root: u64, now: u64) -> u64 {
    let f = cj_result(root, 1);
    if f == TF_NONE {
        return 1;
    }
    let fh = cj_num(cj_get(f, bufaddr(dq_k_number), 6));
    if fh == TF_NONE {
        return 1;
    }
    if fh > dq_fin {
        dq_fin = fh;
    }
    if dq_kneed == 1 && dq_kn == 0 {
        let kb = cj_result(root, 2);
        let x = cj_get(kb, bufaddr(dq_k_extra), 9);
        let s = cj_hex(x);
        if s == TF_NONE || cj_hn > 65534 {
            return 1;
        }
        dq_kline[0] = 'K';
        dq_kline[1] = ' ';
        let n = cj_hn;
        let i = 0;
        while i < n && i < 65534 fuel 65534 {
            dq_kline[2 + i] = cj_c(wadd(s, i));
            i = i + 1;
        }
        dq_kn = 2 + i;
    }
    // the window's blocks, up to the first that is missing
    let parent = cj_result(root, 3);
    let w = dq_wn;
    let j = 0;
    while j < w && j < DQ_WMAX fuel DQ_WMAX {
        if dq_block(j, root, parent) != 0 {
            break;
        }
        j = j + 1;
    }
    dq_wn = j;
    if j == 0 {
        return dq_idle(now);
    }
    dq_qlo = 0;
    dq_round = 0;
    // a state store (src-tl/cf/nodes.tl) drops the keys it already holds
    pn_proofs(0);
    if dq_qn == 0 {
        return dq_after_proofs(now);
    }
    return dq_begin_proofs(2, now);
}

// No block to fetch: the next head poll at the next TICK past dq_idle_ns.
fn dq_idle(now: u64) -> u64 {
    dq_phase = 0;
    dq_fn = 0;
    tf_emit_alarm(wadd(now, dq_idle_ns));
    return 0;
}

// ---- proof answers ----

var dq_k_aproof: [u8; 12] = "accountProof";
var dq_k_sproof: [u8; 12] = "storageProof";
var dq_k_proof: [u8; 5] = "proof";

// Every node of the proof array at o into the witness table; with c 1 also
// each leaf or extension node cut back by each prefix of its path (dq_cand).
fn dq_nodes(o: u64, c: u64) -> u64 {
    let e = cj_first(o);
    let it = 0;
    while e != TF_NONE && it < 4096 fuel 4096 {
        it = it + 1;
        let n = cj_bytes(e, bufaddr(dq_tmp), DQ_NODE);
        if n != TF_NONE && n > 0 && n <= DQ_NODE {
            ws_init();
            wt_add(bufaddr(dq_tmp), n);
            if c == 1 {
                dq_cand(n);
            }
        }
        e = cj_next(e);
    }
    return 0;
}

// An answer to proof requests: 0, or 1 when one of its results is missing.
fn dq_on_proofs(root: u64) -> u64 {
    let e = cj_first(root);
    let it = 0;
    while e != TF_NONE && it < DQ_QMAX fuel DQ_QMAX {
        it = it + 1;
        let id = cj_num(cj_get(e, bufaddr(cj_k_id), 2));
        let r = cj_get(e, bufaddr(cj_k_result), 6);
        if r == TF_NONE || cj_c(r) != '{' || id >= dq_qn || id >= DQ_QMAX {
            return 1;
        }
        let fix = dq_qneed[id] != 0 && dq_qat[id] == 1;
        dq_nodes(cj_get(r, bufaddr(dq_k_aproof), 12), fix && dq_qsn[id] == 0);
        let s = cj_first(cj_get(r, bufaddr(dq_k_sproof), 12));
        let it2 = 0;
        while s != TF_NONE && it2 < DQ_QSMAX fuel DQ_QSMAX {
            it2 = it2 + 1;
            dq_nodes(cj_get(s, bufaddr(dq_k_proof), 5), fix);
            s = cj_next(s);
        }
        e = cj_next(e);
    }
    return 0;
}

// ---- candidates for a collapse sibling (from a post-state proof) ----

var dq_nib: [u8; 128];

// The node of n bytes at dq_tmp: when it is a leaf or an extension, the same
// node with each proper suffix of its path (a leaf also with the empty one)
// into the witness table. The table keys a node by its hash, so a candidate
// that is not the sibling the parent branch names is never reached.
fn dq_cand(n: u64) -> u64 {
    if n < 3 || n > DQ_NODE {
        return 0;
    }
    let p = bufaddr(dq_tmp);
    let h = load8(p);
    let o = 0;
    let ln = 0;
    if h >= 0xc0 && h <= 0xf7 {
        o = 1;
        ln = h - 0xc0;
    } else if h == 0xf8 {
        o = 2;
        ln = load8(p + 1);
    } else if h == 0xf9 {
        o = 3;
        ln = load8(p + 1) * 256 + load8(p + 2);
    } else {
        return 0;
    }
    if o + ln != n {
        return 0;
    }
    // item 0: the hex-prefix path, a string
    let i0 = o;
    let b0 = load8(p + i0);
    let s0 = 0;
    let l0 = 0;
    if b0 < 0x80 {
        s0 = i0;
        l0 = 1;
    } else if b0 <= 0xb7 {
        s0 = i0 + 1;
        l0 = b0 - 0x80;
    } else {
        return 0;
    }
    let i1 = s0 + l0;
    if l0 == 0 || l0 > 33 || i1 >= n {
        return 0;
    }
    // item 1: kept as its encoding; it must end the list
    let b1 = load8(p + i1);
    let e1 = 0;
    if b1 < 0x80 {
        e1 = i1 + 1;
    } else if b1 <= 0xb7 {
        e1 = i1 + 1 + (b1 - 0x80);
    } else if b1 == 0xb8 {
        if i1 + 1 >= n {
            return 0;
        }
        e1 = i1 + 2 + load8(p + i1 + 1);
    } else if b1 >= 0xc0 && b1 <= 0xf7 {
        e1 = i1 + 1 + (b1 - 0xc0);
    } else {
        return 0;
    }
    if e1 != n {
        return 0;
    }
    let f = load8(p + s0) >> 4;
    if f > 3 {
        return 0;
    }
    let leaf = f >= 2;
    let pl = 0;
    if (f & 1) == 1 {
        dq_nib[0] = load8(p + s0) & 15;
        pl = 1;
    }
    let k = 1;
    while k < l0 && k < 33 fuel 33 {
        let b = load8(p + s0 + k);
        if pl + 1 < 128 {
            dq_nib[pl] = b >> 4;
            dq_nib[pl + 1] = b & 15;
        }
        pl = pl + 2;
        k = k + 1;
    }
    if pl > 64 {
        return 0;
    }
    let last = pl;
    if !leaf {
        if pl == 0 {
            return 0;
        }
        last = pl - 1;
        // an extension's child is a branch: a collapse onto it needs only
        // its hash (node/witness.tl wt_bh)
        if b1 == 0xa0 && i1 + 33 == n {
            wt_bh_add(mem_sl(p, DQ_NODE, i1 + 1, 32));
        }
    }
    let cut = 1;
    while cut <= last && cut <= 64 fuel 64 {
        dq_cand1(cut, pl, leaf, i1, n);
        cut = cut + 1;
    }
    return 0;
}

// The candidate: path dq_nib[cut .. pl), flag leaf, item 1 dq_tmp[i1 .. n).
fn dq_cand1(cut: u64, pl: u64, leaf: u64, i1: u64, n: u64) -> u64 {
    if cut > pl || pl > 64 || i1 > n || n > DQ_NODE {
        return 0;
    }
    let rem = pl - cut;
    let q = bufaddr(dq_tmp2);
    // the hex-prefix bytes into dq_tmp2[40 ..]
    let hb = 40;
    let hn = 0;
    let fl = 0;
    if leaf {
        fl = 2;
    }
    let c = cut;
    if rem % 2 == 1 {
        store8(q + hb, ((fl + 1) << 4) | (dq_nib[c] & 15));
        c = c + 1;
    } else {
        store8(q + hb, fl << 4);
    }
    hn = 1;
    while c + 1 < 128 && c < pl && hn < 33 fuel 64 {
        store8(q + hb + hn, ((dq_nib[c] & 15) << 4) | (dq_nib[c + 1] & 15));
        c = c + 2;
        hn = hn + 1;
    }
    // the payload: the path's string item, then item 1
    let item = 1 + hn;
    if hn == 1 && load8(q + hb) < 0x80 {
        item = 1;
    }
    let t1 = n - i1;
    let pay = item + t1;
    if pay > 1000 {
        return 0;
    }
    let o = 0;
    if pay <= 55 {
        store8(q, 0xc0 + pay);
        o = 1;
    } else if pay <= 255 {
        store8(q, 0xf8);
        store8(q + 1, pay);
        o = 2;
    } else {
        store8(q, 0xf9);
        store8(q + 1, pay >> 8);
        store8(q + 2, pay & 255);
        o = 3;
    }
    if item == 1 {
        store8(q + o, load8(q + hb));
        o = o + 1;
    } else {
        store8(q + o, 0x80 + hn);
        o = o + 1;
        let i = 0;
        while i < hn && i < 33 fuel 33 {
            store8(q + o + i, load8(q + hb + i));
            i = i + 1;
        }
        o = o + hn;
    }
    // item 1 after the path (o <= 38, below the path's copy at 40: move it)
    let i = 0;
    while i < t1 && o + i < DQ_NODE fuel DQ_NODE {
        store8(q + o + i, load8(bufaddr(dq_tmp) + i1 + i));
        i = i + 1;
    }
    ws_init();
    wt_add(q, o + t1);
    return 0;
}

// ---- the dry run (drivers/node_state.tl over the window's lines) ----

const DQ_NMAX = 64;                    // collapse siblings a window looks for
@range(DQ_NMAX) var dq_nn: u64;
var dq_nj: [u64; 64];
var dq_nst: [u64; 64];                 // 1: a storage trie, 0: the account trie
var dq_na: [u8; 1280];                 // the account (20 each)
var dq_np: [u8; 4096];                 // the sibling's nibble path (64 each)
var dq_nl: [u64; 64];
var dq_out: [u8; 32];
var dq_t32: [u8; 32];
var dq_hsk: [u8; 32];                  // the EIP-2935 slot

// Lines [o, o + n) of the store, each into inb with ip at its tag: the
// i-th line's tag via get_tag (0 past the end); dq_lp the next line's offset.
var dq_lp: u64;
@total fn dq_lfirst(o: u64) -> u64 {
    dq_lp = o;
    return 0;
}

fn dq_lnext(end: u64) -> u64 {
    let s = dq_lp;
    if s >= end || end > DQ_SCAP {
        return 0;
    }
    let e = s;
    while e < end && dq_s[e] != 10 fuel DQ_SCAP {
        e = e + 1;
    }
    let n = wsub(e, s);
    if n >= IN_CAP {
        dq_lp = end;
        return 0;
    }
    let i = 0;
    while i < n && i < IN_CAP fuel IN_CAP {
        let q = wadd(s, i);
        if q >= DQ_SCAP {
            break;
        }
        inb[i] = dq_s[q];
        i = i + 1;
    }
    inb[n] = 10;
    in_len = n + 1;
    ip = 0;
    dq_lp = wadd(e, 1);
    return get_tag();
}

// Block j's state root from its witness and diff: dq_ok[j] 1 ok, 3 bad,
// 4 unavailable; 2 with its collapse siblings appended to the need table.
@trusted("drivers/node_state.tl's calls into node/state_store.tl with its operands: pa and pb are 64-byte globals get_hex filled with an address and a word, pc's first cl bytes the code get_hex wrote (at most its 1 MiB)") fn dq_dry(j: u64) -> u64 {
    if j >= DQ_WMAX {
        return 0;
    }
    let num = dq_num[j];
    prestate_reset();
    let end = wadd(dq_lo[j], dq_ln[j]);
    dq_lfirst(dq_lo[j]);
    let it = 0;
    while it < 1048576 fuel 1048576 {
        it = it + 1;
        let t = dq_lnext(end);
        if t == 0 {
            break;
        }
        if t == 'A' {
            get_hex(bufaddr(pa), 64);
            get_hex(bufaddr(pb), 64);
            let nn = get_dec();
            let cl = get_hex(bufaddr(pc), 1048576);
            let ca = mem_sl(bufaddr(pc), 1048576, 0, cl);
            prestate_account(bufaddr(pa), bufaddr(pb), nn, ca, cl);
        } else if t == 'S' {
            get_hex(bufaddr(pa), 64);
            get_hex(bufaddr(pb), 64);
            get_hex(bufaddr(dq_t32), 32);
            prestate_slot(bufaddr(pa), bufaddr(pb), bufaddr(dq_t32));
        }
    }
    end = wadd(dq_do[j], dq_dn[j]);
    dq_lfirst(dq_do[j]);
    let begun = 0;
    it = 0;
    while it < 1048576 fuel 1048576 {
        it = it + 1;
        let t = dq_lnext(end);
        if t == 0 {
            break;
        }
        if t == 'H' {
            state_begin_block(num, dq_hp(j, 2));
            let i = 0;
            while i < 32 fuel 32 {
                dq_hsk[i] = 0;
                i = i + 1;
            }
            let k = wsub(num, 1) % 8191;
            dq_hsk[30] = (k >> 8) & 255;
            dq_hsk[31] = k & 255;
            state_sstore(bufaddr(dq_hist), bufaddr(dq_hsk), dq_hp(j, 3));
            begun = 1;
        } else if t == 'X' && begun == 1 {
            get_hex(bufaddr(pa), 64);
            get_hex(bufaddr(pb), 64);
            let nn = get_dec();
            let cl = get_hex(bufaddr(pc), 1048576);
            if cl > 1048576 {
                cl = 1048576;
            }
            keccak256(bufaddr(pc), cl, bufaddr(dq_t32));
            state_set_account(bufaddr(pa), nn, bufaddr(pb), bufaddr(dq_t32));
        } else if t == 'Y' && begun == 1 {
            get_hex(bufaddr(pa), 64);
            get_hex(bufaddr(pb), 64);
            get_hex(bufaddr(dq_t32), 32);
            state_sstore(bufaddr(pa), bufaddr(pb), bufaddr(dq_t32));
        } else if t == 'Z' && begun == 1 {
            get_hex(bufaddr(pa), 64);
            state_destroy(bufaddr(pa));
        }
    }
    if begun == 0 {
        dq_ok[j] = 4;
        return 0;
    }
    let r = state_root(bufaddr(dq_out));
    if r == IfRes.Ok {
        if mem_eq(bufaddr(dq_out), dq_hp(j, 1), 32) == 1 {
            dq_ok[j] = 1;
        } else {
            dq_ok[j] = 3;
        }
        return 0;
    }
    let nk = wt_need_n;
    if nk > WT_NEEDS {
        nk = WT_NEEDS;
    }
    if nk == 0 {
        dq_ok[j] = 4;
        return 0;
    }
    dq_ok[j] = 2;
    let k = 0;
    while k < nk && k < WT_NEEDS fuel WT_NEEDS {
        let n = dq_nn;
        if n >= DQ_NMAX {
            break;
        }
        let tag = wt_need_t[k];
        dq_nj[n] = j;
        dq_nst[n] = tag % 2;
        mem_copy(bufaddr(dq_na) + 20 * n, sv_ap(tag / 2), 20);
        let l = wt_need_l[k];
        if l > 64 {
            l = 64;
        }
        dq_nl[n] = l;
        mem_copy(bufaddr(dq_np) + 64 * n, mem_sl(wt_needp(), WT_NEEDB, 64 * k, 64), 64);
        dq_nn = n + 1;
        k = k + 1;
    }
    return 0;
}

// Whether keccak(the n bytes at p)'s first l nibbles are need i's path's.
@span(p, n) fn dq_kmatch(p: u64, n: u64, i: u64, l: u64) -> u64 {
    if i >= DQ_NMAX || l > 64 {
        return 0;
    }
    keccak256(p, n, bufaddr(dq_t32));
    let np = bufaddr(dq_np) + 64 * i;
    let k = 0;
    while k < l && k < 64 fuel 64 {
        let b = dq_t32[k / 2];
        let v = b >> 4;
        if k % 2 == 1 {
            v = b & 15;
        }
        if v != load8(np + k) {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// Round 1 for need i: the deleted keys under the sibling's branch, proved
// at the block itself (their post-state path ends in the node the sibling
// merged into). 1 when there was one.
fn dq_fix_post(i: u64) -> u64 {
    if i >= DQ_NMAX {
        return 0;
    }
    let j = dq_nj[i];
    if j >= DQ_WMAX {
        return 0;
    }
    let l = dq_nl[i];
    if l == 0 {
        return 0;
    }
    let addr = bufaddr(dq_na) + 20 * i;
    let q = TF_NONE;
    let end = wadd(dq_do[j], dq_dn[j]);
    dq_lfirst(dq_do[j]);
    let it = 0;
    while it < 1048576 fuel 1048576 {
        it = it + 1;
        let t = dq_lnext(end);
        if t == 0 {
            break;
        }
        if dq_nst[i] == 1 && t == 'Y' {
            get_hex(bufaddr(pa), 64);
            get_hex(bufaddr(pb), 64);
            get_hex(bufaddr(dq_t32), 32);
            if mem_eq(bufaddr(pa), addr, 20) == 1 && viszero(bufaddr(dq_t32), 32) == 1 {
                mem_copy(bufaddr(dq_w32), bufaddr(pb), 32);
                if dq_kmatch(bufaddr(dq_w32), 32, i, l - 1) == 1 {
                    if q == TF_NONE {
                        q = dq_reqn(j, addr, 1, i);
                    }
                    dq_slot(q, bufaddr(dq_w32));
                }
            }
        } else if dq_nst[i] == 0 && t == 'Z' {
            get_hex(bufaddr(pa), 64);
            mem_copy(bufaddr(dq_tmp), bufaddr(pa), 20);
            if dq_kmatch(bufaddr(dq_tmp), 20, i, l - 1) == 1 && q == TF_NONE {
                q = dq_reqn(j, bufaddr(dq_tmp), 1, i);
            }
        }
    }
    return q != TF_NONE;
}

// A fix request of need i (its own request: dq_req would merge it).
@span(a, 20) fn dq_reqn(j: u64, a: u64, at: u64, i: u64) -> u64 {
    let k = dq_qn;
    if k >= DQ_QMAX {
        return TF_NONE;
    }
    dq_qb[k] = j;
    dq_qat[k] = at;
    mem_copy(dq_qap(k), a, 20);
    dq_qs0[k] = dq_qsc;
    dq_qsn[k] = 0;
    dq_qneed[k] = i + 1;
    dq_qn = k + 1;
    return k;
}

// Round 2 for need i: a slot (or for the account trie an address) whose
// hash starts with the sibling's whole path, proved at the parent
// (drivers/node_state_grind.tl); none past DQ_GRIND_MAX nibbles.
fn dq_fix_grind(i: u64) -> u64 {
    if i >= DQ_NMAX {
        return 0;
    }
    let j = dq_nj[i];
    let l = dq_nl[i];
    if l == 0 || l > DQ_GRIND_MAX || j >= DQ_WMAX {
        return 0;
    }
    let n = 32;
    if dq_nst[i] == 0 {
        n = 20;
    }
    let c = 0;
    while c < 1073741824 fuel 1073741824 {
        let k = 0;
        while k < 32 fuel 32 {
            dq_w32[k] = 0;
            k = k + 1;
        }
        dq_w32[n - 4] = (c >> 24) & 255;
        dq_w32[n - 3] = (c >> 16) & 255;
        dq_w32[n - 2] = (c >> 8) & 255;
        dq_w32[n - 1] = c & 255;
        if dq_kmatch(bufaddr(dq_w32), n, i, l) == 1 {
            break;
        }
        c = c + 1;
    }
    if dq_nst[i] == 1 {
        let q = dq_reqn(j, bufaddr(dq_na) + 20 * i, 0, i);
        dq_slot(q, bufaddr(dq_w32));
    } else {
        dq_reqn(j, bufaddr(dq_w32), 0, i);
    }
    return 1;
}

// The grinder's fallback to the log: "fix_grind r <round> l <nibbles>" (the
// post-state proof did not hold the sibling, or it is a branch).
var dq_gb: [u8; 18] = "fix_grind r x l yy";
fn dq_grind_note(i: u64) -> u64 {
    let l = 0;
    if i < DQ_NMAX {
        l = dq_nl[i];
    }
    dq_gb[12] = '0' + dq_round % 10;
    dq_gb[16] = '0' + (l / 10) % 10;
    dq_gb[17] = '0' + l % 10;
    tf_log(bufaddr(dq_gb), 18);
    return 0;
}

// After a proof phase: every block's dry run; the blocks that need a
// sibling get the round's fix requests, or the window imports.
fn dq_after_proofs(now: u64) -> u64 {
    dq_nn = 0;
    let j = 0;
    while j < dq_wn && j < DQ_WMAX fuel DQ_WMAX {
        if dq_ok[j] != 1 {
            dq_dry(j);
        }
        j = j + 1;
    }
    if dq_nn > 0 && dq_round < 2 {
        dq_round = dq_round + 1;
        dq_qlo = dq_qn;
        let i = 0;
        while i < dq_nn && i < DQ_NMAX fuel DQ_NMAX {
            if dq_round == 1 {
                if dq_fix_post(i) == 0 {
                    dq_grind_note(i);
                    dq_fix_grind(i);
                }
            } else {
                dq_grind_note(i);
                dq_fix_grind(i);
            }
            i = i + 1;
        }
        if dq_qn > dq_qlo {
            return dq_begin_proofs(3, now);
        }
    }
    return dq_import(now);
}

// ---- the import ----

// The counters (pg table DQ_T, key "s": le64 each, then the last hash).
const DQ_T = 1;
const DQ_CN = 12;
var dq_cnt: [u64; 12];                 // next, ok, bad, err, fin_ok, fin_desc, blocks, txs, last, last_us, last_txs, last_lag_ms
var dq_last_hash: [u8; 32];
// The commit record (pg DQ_T "s", DQ_RECN bytes): the counters (96), the
// last block's hash (32), then the follower's parent (node/import.tl
// imp_advance's fields: state root 32, number, ms, gas limit, gas used, base
// fee, excess blob gas, blob gas used, have) so a boot links the next block
// to the committed head (link=ok, not anchor). A 128-byte record (no
// parent) still loads. Then the bad-block ring (src-tl/cf/badring.tl,
// BR_RECN bytes at DQ_RECP); a 224-byte record (no ring) loads with it empty.
const DQ_RECN = 440;
const DQ_RECP = 224;
var dq_rec: [u8; 440];
var dq_par: u64;                       // a saved parent waits for the boot's first block
var dq_key: [u8; 1] = "s";
var dq_line: [u8; 1024];               // the last blk line
@range(1024) var dq_linen: u64;

// Its verdict words after "hdr=": every one "ok" (fin also "desc").
var dq_w_txs: [u8; 4] = "txs=";
var dq_w_fin: [u8; 4] = "fin=";
var dq_w_us: [u8; 3] = "us=";

// The bytes [s, e) of fo_out start with the n bytes at w.
@span(w, n) fn dq_at(s: u64, e: u64, w: u64, n: u64) -> u64 {
    if e > FO_CAP || s > e || n > e - s {
        return 0;
    }
    let i = 0;
    while i < n && i < 64 fuel 64 {
        let q = s + i;
        if q >= FO_CAP || fo_out[q] != load8(w + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// A decimal at fo_out[s..e).
@total fn dq_odec(s: u64, e: u64) -> u64 {
    let v = 0;
    let i = s;
    let d = 0;
    while i < e && i < FO_CAP && d < 20 fuel 20 {
        d = d + 1;
        let c = fo_out[i];
        if c < '0' || c > '9' {
            break;
        }
        v = wadd(wmul(v, 10), c - '0');
        i = i + 1;
    }
    return v;
}

// One "blk" line fo_out[s..e) into the counters.
fn dq_blk(s: u64, e: u64) -> u64 {
    if e > FO_CAP || s + 4 > e {
        return 0;
    }
    let num = dq_odec(s + 4, e);
    let ok = 1;
    let fin = 0;
    br_begin();
    let i = s;
    // every "=" value from hdr= to fin=: ok, or (fin) desc
    let field = 0;
    while i < e && i < FO_CAP fuel FO_CAP {
        if fo_out[i] == '=' {
            field = field + 1;
            // fields: txs link hdr body txroot senders exec gas rcpt bloom state fin code us lag
            if field >= 3 && field <= 12 {
                let v0 = 0;
                let v1 = 0;
                if i + 2 < e {
                    v0 = fo_out[i + 1];
                    v1 = fo_out[i + 2];
                }
                br_field(field - 3, v0, v1);
                if field == 12 {
                    if v0 == 'o' && v1 == 'k' {
                        fin = 1;
                    } else if v0 == 'd' && v1 == 'e' {
                        fin = 2;
                    } else {
                        ok = 0;
                    }
                } else if v0 != 'o' || v1 != 'k' {
                    ok = 0;
                }
            }
            if field == 1 {
                dq_cnt[10] = dq_odec(i + 1, e);
                dq_cnt[7] = wadd(dq_cnt[7], dq_cnt[10]);
            }
            if field == 14 {
                dq_cnt[9] = dq_odec(i + 1, e);
            }
            if field == 15 {
                dq_cnt[11] = dq_odec(i + 1, e);
            }
        }
        i = i + 1;
    }
    dq_cnt[6] = wadd(dq_cnt[6], 1);
    br_end(num);
    if ok == 1 {
        dq_cnt[1] = wadd(dq_cnt[1], 1);
    } else {
        dq_cnt[2] = wadd(dq_cnt[2], 1);
    }
    if fin == 1 {
        dq_cnt[4] = wadd(dq_cnt[4], 1);
    } else if fin == 2 {
        dq_cnt[5] = wadd(dq_cnt[5], 1);
    }
    dq_cnt[8] = num;
    // the hash: the second field, 0x and 64 digits
    let h = s + 4;
    let d = 0;
    while h < e && h < FO_CAP && d < 32 && fo_out[h] != ' ' fuel 32 {
        h = h + 1;
        d = d + 1;
    }
    h = h + 3;
    if h + 64 <= e && e <= FO_CAP {
        let k = 0;
        while k < 32 fuel 32 {
            let q = h + 2 * k;
            if q + 1 >= FO_CAP {
                break;
            }
            dq_last_hash[k] = ((cj_hexv(fo_out[q]) & 15) << 4) | (cj_hexv(fo_out[q + 1]) & 15);
            k = k + 1;
        }
    }
    let n = wsub(e, s);
    if n > 1024 {
        n = 1024;
    }
    let k = 0;
    while k < n && k < 1024 fuel 1024 {
        let q = s + k;
        if q >= FO_CAP {
            break;
        }
        dq_line[k] = fo_out[q];
        k = k + 1;
    }
    dq_linen = k;
    return 0;
}

// The follower's output since the last drain: its blk lines counted, every
// line a log line; then emptied.
var dq_w_blk: [u8; 4] = "blk ";
fn dq_drain() -> u64 {
    fo_flush();
    let n = fo_n;
    if n > FO_CAP {
        n = FO_CAP;
    }
    let s = 0;
    let e = 0;
    while e < n && e < FO_CAP fuel FO_CAP {
        if fo_out[e] == 10 {
            dq_one(s, e);
            s = e + 1;
        }
        e = e + 1;
    }
    if s < n {
        dq_one(s, n);
    }
    fo_n = 0;
    return 0;
}

// One output line fo_out[s..e): a blk line counted, then logged unless it
// is an x, y or T line.
fn dq_one(s: u64, e: u64) -> u64 {
    if e > FO_CAP || s >= e {
        return 0;
    }
    if dq_at(s, e, bufaddr(dq_w_blk), 4) == 1 {
        dq_blk(s, e);
    }
    let c = fo_out[s];
    if c != 'x' && c != 'y' && c != 'T' {
        let k = e - s;
        let p = mem_sl(bufaddr(fo_out), FO_CAP, s, k);
        tf_log(p, k);
    }
    return 0;
}

// "<c> " and the hex of the store's n bytes at o into inb, through the follower.
fn dq_hexline(c: u64, o: u64, n: u64) -> u64 {
    if n > DQ_SCAP || o > DQ_SCAP - n || 2 * n + 2 >= IN_CAP {
        tf_halt(72);
        return 0;
    }
    inb[0] = c;
    inb[1] = ' ';
    let i = 0;
    while i < n && i < DQ_SCAP fuel DQ_SCAP {
        let q = o + i;
        if q >= DQ_SCAP {
            break;
        }
        let b = dq_s[q];
        let k = 2 + 2 * i;
        if k + 1 < IN_CAP {
            inb[k] = dq_hexd[(b >> 4) & 15];
            inb[k + 1] = dq_hexd[b & 15];
        }
        i = i + 1;
    }
    return fo_run(2 + 2 * n);
}

// The store's lines [o, o + n) through the follower.
fn dq_feed(o: u64, n: u64) -> u64 {
    let end = wadd(o, n);
    dq_lfirst(o);
    let it = 0;
    while it < 1048576 fuel 1048576 {
        it = it + 1;
        let t = dq_lnext(end);
        if t == 0 {
            break;
        }
        fol_tag(t);
    }
    return 0;
}

// Block j through the follower: B .. S, the parent's root node (the first
// W line), its certificate (Z), its raw block (R).
fn dq_import1(j: u64) -> u64 {
    if j >= DQ_WMAX {
        return 0;
    }
    dq_feed(dq_lo[j], dq_ln[j]);
    dq_par_restore(dq_num[j]);
    let s = wt_slot(dq_hp(j, 2));
    if s < WT_TCAP && wt_tkey[s] != 0 {
        witness_node(wt_tval[s], wt_tlen[s]);
    }
    if dq_cn[j] > 0 {
        dq_hexline('Z', dq_co[j], dq_cn[j]);
    }
    dq_hexline('R', dq_ro[j], dq_rn[j]);
    return dq_drain();
}

// The window through the follower, the counters committed, the next window.
fn dq_import(now: u64) -> u64 {
    if dq_kneed == 1 && dq_kn > 0 {
        fo_line(bufaddr(dq_kline), dq_kn);
        dq_kneed = 0;
        dq_drain();
    }
    let t0 = tf_now();
    let j = 0;
    while j < dq_wn && j < DQ_WMAX fuel DQ_WMAX {
        dq_import1(j);
        j = j + 1;
    }
    dq_next = wadd(dq_next, dq_wn);
    dq_cnt[0] = dq_next;
    pn_flush();
    dq_save();
    dq_wend();
    // caught up with the finalized head the window saw: the next poll at
    // its period, not at once (an empty head fetch per window otherwise)
    if dq_next > dq_fin {
        dq_phase = 0;
        dq_fn = 0;
        let at = wadd(dq_ptime, dq_idle_ns);
        if at < now {
            at = now;
        }
        tf_emit_alarm(at);
        return 0;
    }
    return dq_start(now);
}

// The window's tables emptied, and the witness table (nodes of this window only).
var dq_speak: u64;                     // the window store's peak bytes since boot (tf_status store_peak)
fn dq_wend() -> u64 {
    if dq_sn > dq_speak {
        dq_speak = dq_sn;
    }
    dq_wn = 0;
    dq_sn = 0;
    dq_sover = 0;
    dq_qn = 0;
    dq_qsc = 0;
    dq_qlo = 0;
    dq_nn = 0;
    dq_round = 0;
    let i = 0;
    while i < WT_TCAP fuel WT_TCAP {
        wt_tkey[i] = 0;
        i = i + 1;
    }
    wt_tn = 0;
    wt_tdo = 0;
    return 0;
}

// The follower's parent into the record (have 0 when it has none).
fn dq_par_save() -> u64 {
    let r = bufaddr(dq_rec);
    if imp_have_parent == 0 || imp_p_state_root == 0 {
        tf_put_le64(r + 216, 0);
        return 0;
    }
    mem_copy(r + 128, imp_p_sroot_m(), 32);
    tf_put_le64(r + 160, imp_p_number);
    tf_put_le64(r + 168, imp_p_ms);
    tf_put_le64(r + 176, imp_p_gas_limit);
    tf_put_le64(r + 184, imp_p_gas_used);
    tf_put_le64(r + 192, imp_p_base_fee);
    tf_put_le64(r + 200, imp_p_excess);
    tf_put_le64(r + 208, imp_p_blob_used);
    tf_put_le64(r + 216, 1);
    return 0;
}

// After a boot, before its first block's R line (the follower is set up by
// then): the saved parent back, when that block is the next one, as
// imp_advance left it.
fn dq_par_restore(num: u64) -> u64 {
    let r = bufaddr(dq_rec);
    if dq_par == 0 {
        return 0;
    }
    dq_par = 0;
    let pn = tf_le64(r + 160);
    if imp_have_parent == 1 || num != wadd(pn, 1) || imp_p_state_root == 0 {
        return 0;
    }
    imp_p_hash_buf();
    mem_copy(imp_p_hash_m(), bufaddr(dq_last_hash), 32);
    mem_copy(imp_p_sroot_m(), r + 128, 32);
    imp_p_number = pn;
    imp_p_ms = tf_le64(r + 168);
    imp_p_gas_limit = tf_le64(r + 176);
    imp_p_gas_used = tf_le64(r + 184);
    imp_p_base_fee = tf_le64(r + 192);
    imp_p_excess = tf_le64(r + 200);
    imp_p_blob_used = tf_le64(r + 208);
    if_bh_put(pn, bufaddr(dq_last_hash));
    imp_have_parent = 1;
    return 1;
}

fn dq_save() -> u64 {
    let i = 0;
    while i < DQ_CN fuel DQ_CN {
        tf_put_le64(bufaddr(dq_rec) + 8 * i, dq_cnt[i]);
        i = i + 1;
    }
    mem_copy(bufaddr(dq_rec) + 96, bufaddr(dq_last_hash), 32);
    dq_par_save();
    br_save(mem_sl(bufaddr(dq_rec), DQ_RECN, DQ_RECP, BR_RECN));
    pg_put(DQ_T, bufaddr(dq_key), 1, bufaddr(dq_rec), DQ_RECN);
    pg_sync();
    return 0;
}

fn dq_load(start: u64) -> u64 {
    let n = pg_get(DQ_T, bufaddr(dq_key), 1, bufaddr(dq_rec), DQ_RECN);
    dq_par = 0;
    let i = 0;
    while i < DQ_CN fuel DQ_CN {
        dq_cnt[i] = 0;
        i = i + 1;
    }
    br_reset();
    if (n == DQ_RECP || n == DQ_RECN) && tf_le64(bufaddr(dq_rec) + 216) == 1 {
        dq_par = 1;
    }
    if n == DQ_RECN {
        br_load(mem_sl(bufaddr(dq_rec), DQ_RECN, DQ_RECP, BR_RECN));
    }
    if n == 128 || n == DQ_RECP || n == DQ_RECN {
        i = 0;
        while i < DQ_CN fuel DQ_CN {
            dq_cnt[i] = tf_le64(bufaddr(dq_rec) + 8 * i);
            i = i + 1;
        }
        mem_copy(bufaddr(dq_last_hash), bufaddr(dq_rec) + 96, 32);
    }
    dq_next = dq_cnt[0];
    if dq_next == 0 {
        dq_next = start;
        dq_cnt[0] = start;
    }
    return 0;
}

// ---- phases ----

// The head phase: the finalized head, and the blocks up to it.
fn dq_start(now: u64) -> u64 {
    let w = 0;
    if dq_fin >= dq_next && dq_next > 0 {
        w = dq_fin - dq_next + 1;
    }
    if w > dq_wcap {
        w = dq_wcap;
    }
    dq_wn = w;
    dq_ptime = now;
    dq_begin(1, 1);
    return dq_pump(now);
}

// At tf_init: the counters from the pages, an empty window, a K line due.
fn dq_init(start: u64, boot: u64) -> u64 {
    dq_boot = boot;
    dq_gen = 0;
    dq_phase = 0;
    dq_fn = 0;
    dq_fin = 0;
    dq_ptime = 0;
    dq_wcap = DQ_WMAX;
    dq_idle_ns = DQ_IDLE_NS;
    dq_bo = 0;
    dq_hold = 0;
    dq_pbatch = DQ_PB;
    dq_kneed = 1;
    dq_kn = 0;
    dq_wend();
    dq_hist_init();
    dq_load(start);
    return 0;
}

// A TICK: a head poll when idle, else the phase's lost fetches again.
fn dq_tick(now: u64) -> u64 {
    if dq_phase == 0 {
        if now >= wadd(dq_ptime, dq_idle_ns) {
            return dq_start(now);
        }
        tf_emit_alarm(wadd(dq_ptime, dq_idle_ns));
        return 0;
    }
    dq_pump(now);
    tf_emit_alarm(wadd(now, 2000000000));
    return 0;
}

// ---- events ----

// The decimal at the url's bytes from o (in tf_inb), dq_up the offset after it.
var dq_up: u64;
@total fn dq_udec(o: u64, end: u64) -> u64 {
    let v = 0;
    let i = o;
    let d = 0;
    while i < end && d < 20 fuel 20 {
        let c = tf_in8(i);
        if c < '0' || c > '9' {
            break;
        }
        v = wadd(wmul(v, 10), c - '0');
        i = i + 1;
        d = d + 1;
    }
    dq_up = i;
    if d == 0 {
        return TF_NONE;
    }
    return v;
}

// A retried fetch to the log: "fetch_err <why> <status> <phase>" (why: 1
// too big, 2 not 200, 3 a head answer short of a block, 4 a proof answer
// short of a result; status mod 1000, 0 a network error).
var dq_eb: [u8; 17] = "fetch_err w sss p";
fn dq_ferr(why: u64, st: u64) -> u64 {
    dq_cnt[3] = wadd(dq_cnt[3], 1);
    dq_eb[10] = '0' + why % 10;
    dq_eb[12] = '0' + (st / 100) % 10;
    dq_eb[13] = '0' + (st / 10) % 10;
    dq_eb[14] = '0' + st % 10;
    dq_eb[16] = '0' + dq_phase % 10;
    tf_log(bufaddr(dq_eb), 17);
    return 0;
}

// Whether the FETCHED body says "burst" (the upstream's refusal of a request
// over its burst, as opposed to "try again in <n>ms").
var dq_w_burst: [u8; 5] = "burst";
fn dq_over_burst(len: u64) -> u64 {
    let b = tf_ev_body_off(len);
    let n = tf_ev_body_len(len);
    if n > 512 {
        n = 512;
    }
    let i = 0;
    while i + 5 <= n && i < 512 fuel 512 {
        if tf_in_eq(wadd(b, i), bufaddr(dq_w_burst), 5) == 1 {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// A FETCHED event of len bytes.
fn dq_fetched(len: u64, now: u64) -> u64 {
    if tf_ev_fetched_ok(len) == 0 {
        return 0;
    }
    let st = tf_ev_word(len);
    let un = tf_ev_nlen(len);
    // the tag after the url's '#'
    let h = 8;
    let ue = wadd(8, un);
    let d = 0;
    while h < ue && d < TF_URL_CAP && tf_in8(h) != '#' fuel TF_URL_CAP {
        h = h + 1;
        d = d + 1;
    }
    if h >= ue {
        return 0;
    }
    let boot = dq_udec(wadd(h, 1), ue);
    let gen = dq_udec(wadd(dq_up, 1), ue);
    let i = dq_udec(wadd(dq_up, 1), ue);
    if boot != dq_boot || gen != dq_gen || i >= dq_fn || i >= DQ_FMAX || dq_fdone[i] == 1 {
        return 0;
    }
    // a 429 for a request that costs more than the upstream's burst ("more
    // than the limit's burst") never passes: smaller, as for TOOBIG
    if st == 429 && dq_over_burst(len) == 1 {
        st = TF_ST_TOOBIG;
    }
    if st == TF_ST_TOOBIG {
        // a smaller window or batch, the phase from the start
        dq_ferr(1, st);
        if dq_phase == 1 {
            dq_wcap = (dq_wcap + 1) / 2;
            if dq_wcap == 0 {
                dq_wcap = 1;
            }
            return dq_start(now);
        }
        // a proof fetch over TF_IN_CAP: its requests split in two new
        // fetches of this phase, the others (answered or in flight) kept
        let lo = dq_flo[i];
        let hi = dq_fhi[i];
        let k = dq_fn;
        if hi > lo && hi - lo > 1 && k < DQ_FMAX - 1 {
            let mid = wadd(lo, (hi - lo) / 2);
            dq_fdone[i] = 1;
            dq_flo[k] = lo;
            dq_fhi[k] = mid;
            dq_fdone[k] = 0;
            dq_ft[k] = 0;
            dq_flo[k + 1] = mid;
            dq_fhi[k + 1] = hi;
            dq_fdone[k + 1] = 0;
            dq_ft[k + 1] = 0;
            dq_fn = k + 2;
            return dq_pump(now);
        }
        if dq_pbatch > 1 {
            dq_pbatch = dq_pbatch / 2;
        }
        return dq_begin_proofs(dq_phase, now);
    }
    if st != 200 {
        // refused (429), failed or timed out: again after a backoff that
        // doubles up to DQ_BO_MAX
        dq_ferr(2, st);
        dq_ft[i] = 0;
        if dq_bo == 0 {
            dq_bo = 1000000000;
        } else if dq_bo < DQ_BO_MAX / 2 {
            dq_bo = dq_bo * 2;
        } else {
            dq_bo = DQ_BO_MAX;
        }
        dq_hold = wadd(now, dq_bo);
        tf_emit_alarm(dq_hold);
        return 0;
    }
    dq_bo = 0;
    let b = tf_ev_body_off(len);
    cj_set(len);
    let root = cj_ws(b);
    let bad = 0;
    if dq_phase == 1 {
        dq_fdone[i] = 1;
        bad = dq_on_head(root, now);
        if bad != 0 {
            dq_ferr(3, st);
            dq_wend();
            return dq_idle(now);
        }
        return 0;
    }
    if dq_on_proofs(root) != 0 {
        dq_ferr(4, st);
        dq_ft[i] = 0;
        tf_emit_alarm(wadd(now, 1000000000));
        return 0;
    }
    dq_fdone[i] = 1;
    let k = 0;
    while k < dq_fn && k < DQ_FMAX fuel DQ_FMAX {
        if dq_fdone[k] == 0 {
            return dq_pump(now);
        }
        k = k + 1;
    }
    return dq_after_proofs(now);
}

// ---- RPC ----
var dq_k_method: [u8; 6] = "method";
var dq_m_status: [u8; 9] = "tf_status";
var dq_m_bn: [u8; 15] = "eth_blockNumber";
var dq_r_head: [u8; 22] = "{\"jsonrpc\":\"2.0\",\"id\":";
var dq_r_res: [u8; 10] = ",\"result\":";
var dq_r_err: [u8; 54] = ",\"error\":{\"code\":-32601,\"message\":\"method not found\"}}";
var dq_s_names: [u8; 102] = "height,ok,bad,err,fin_ok,fin_desc,blocks,txs,import_us,next,finalized,wcap,last_txs,lag_ms,store_peak,";

@total fn dq_name(k: u64) -> u64 {
    let i = 0;
    let n = 0;
    while i < 102 && n < k fuel 102 {
        if dq_s_names[i] == ',' {
            n = n + 1;
        }
        i = i + 1;
    }
    tf_rec_u8(34);
    while i < 102 && dq_s_names[i] != ',' fuel 102 {
        tf_rec_u8(dq_s_names[i]);
        i = i + 1;
    }
    tf_rec_u8(34);
    return tf_rec_u8(':');
}

// The end of a "#lines" test feed (step.tl fs_lines): nothing to commit here.
@total fn dq_lines_end() -> u64 {
    return 0;
}

fn dq_rpc(len: u64) -> u64 {
    cj_set(len);
    let root = cj_ws(0);
    let m = cj_get(root, bufaddr(dq_k_method), 6);
    let id = cj_get(root, bufaddr(cj_k_id), 2);
    if tf_rec_open(TF_ACT_REPLY) == 0 {
        return 0;
    }
    dq_lit(bufaddr(dq_r_head), 22);
    if id == TF_NONE {
        tf_rec_u8('n');
        tf_rec_u8('u');
        tf_rec_u8('l');
        tf_rec_u8('l');
    } else {
        let e = cj_skip(id);
        if e > id {
            tf_rec_in(id, e - id);
        }
    }
    if cj_is(m, bufaddr(dq_m_status), 9) == 1 {
        dq_lit(bufaddr(dq_r_res), 10);
        tf_rec_u8('{');
        dq_name(0);
        tf_rec_dec(dq_cnt[8]);
        tf_rec_u8(',');
        tf_rec_u8(34);
        tf_rec_u8('h');
        tf_rec_u8('a');
        tf_rec_u8('s');
        tf_rec_u8('h');
        tf_rec_u8(34);
        tf_rec_u8(':');
        tf_rec_u8(34);
        tf_rec_u8('0');
        tf_rec_u8('x');
        dq_rec_hex(bufaddr(dq_last_hash), 32);
        tf_rec_u8(34);
        let k = 1;
        while k < 15 fuel 15 {
            tf_rec_u8(',');
            dq_name(k);
            let v = 0;
            if k <= 7 {
                v = dq_cnt[k];
            } else if k == 8 {
                v = dq_cnt[9];
            } else if k == 9 {
                v = dq_next;
            } else if k == 10 {
                v = dq_fin;
            } else if k == 11 {
                v = dq_wcap;
            } else if k == 12 {
                v = dq_cnt[10];
            } else if k == 13 {
                v = dq_cnt[11];
            } else {
                v = dq_speak;
            }
            tf_rec_dec(v);
            k = k + 1;
        }
        br_status();
        tf_rec_u8(',');
        tf_rec_u8(34);
        tf_rec_u8('l');
        tf_rec_u8('a');
        tf_rec_u8('s');
        tf_rec_u8('t');
        tf_rec_u8(34);
        tf_rec_u8(':');
        tf_rec_u8(34);
        let i = 0;
        while i < dq_linen && i < 1024 fuel 1024 {
            let c = dq_line[i];
            if c != 34 && c != 92 && c >= 32 {
                tf_rec_u8(c);
            }
            i = i + 1;
        }
        tf_rec_u8(34);
        tf_rec_u8('}');
        tf_rec_u8('}');
    } else if cj_is(m, bufaddr(dq_m_bn), 15) == 1 {
        dq_lit(bufaddr(dq_r_res), 10);
        tf_rec_u8(34);
        tf_rec_hex(dq_cnt[8]);
        tf_rec_u8(34);
        tf_rec_u8('}');
    } else {
        dq_lit(bufaddr(dq_r_err), 54);
    }
    return tf_rec_close();
}
