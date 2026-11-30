// debug_trace* on the follower (node/rpc.tl dispatch): every block the RPC
// keeps can be re-executed over the state its import read
// (node/rpc_trace_state.tl's capture), with tl-exec's tracer
// (exec/trace.tl) on for the traced transactions, and the result written
// as reth's debug API writes it (revm-inspectors' geth builders):
//   debug_traceTransaction [hash, opts]
//   debug_traceBlockByNumber [tag | number, opts], debug_traceBlockByHash
//                 [hash, opts]: [{"result": .., "txHash": ..}, ...]
// opts.tracer: callTracer (tracerConfig withLog, onlyTopCall),
// prestateTracer (diffMode, disableCode, disableStorage), 4byteTracer,
// noopTracer.
//
// A replay runs the block's transactions in order from the block's first
// one, each on a fresh tl-exec state cache (so the state.tl entries at its
// end are exactly what it loaded, as revm's per-transaction state), checks
// each transaction's status and gas against the receipt the import kept,
// and answers "historical state unavailable" when the block's records are
// gone or a read missed them.

@deterministic;

var rn_dtTx: [u8; 24] = "debug_traceTransaction";
var rn_dtNum: [u8; 32] = "debug_traceBlockByNumber";
var rn_dtHash: [u8; 32] = "debug_traceBlockByHash";
var rk_tracer: [u8; 8] = "tracer";
var rk_tracerConfig: [u8; 16] = "tracerConfig";
var rk_withLog: [u8; 8] = "withLog";
var rk_onlyTopCall: [u8; 16] = "onlyTopCall";
var rk_diffMode: [u8; 16] = "diffMode";
var rk_disableCode: [u8; 16] = "disableCode";
var rk_disableStorage: [u8; 16] = "disableStorage";
var rt_call: [u8; 16] = "callTracer";
var rt_pre: [u8; 16] = "prestateTracer";
var rt_4b: [u8; 16] = "4byteTracer";
var rt_noop: [u8; 16] = "noopTracer";
var rk_txHash: [u8; 8] = "txHash";
var rk_gas: [u8; 4] = "gas";
var rk_input: [u8; 8] = "input";
var rk_output: [u8; 8] = "output";
var rk_value: [u8; 8] = "value";
var rk_calls: [u8; 8] = "calls";
var rk_error2: [u8; 8] = "error";
var rk_revertReason: [u8; 16] = "revertReason";
var rk_position: [u8; 16] = "position";
var rk_data2: [u8; 8] = "data";
var rk_balance: [u8; 8] = "balance";
var rk_tcode: [u8; 8] = "code";
var rk_storage: [u8; 8] = "storage";
var rk_pre: [u8; 4] = "pre";
var rk_post: [u8; 8] = "post";
var rm_txnf: [u8; 24] = "transaction not found";
var rm_genesis: [u8; 32] = "genesis is not traceable";
var rm_block: [u8; 8] = "block ";
var rm_notfound: [u8; 16] = " not found";
var rm_mismatch: [u8; 40] = "replay differs from the imported block";
var rm_tracer: [u8; 32] = "JS Tracer is not enabled";  // any other tracer name (-32603)
// '|'-separated tables (trs_nth): frame kinds (TraceKind), geth error strings
// (Halt), geth panic strings (by trp_panic's index)
var rtk_names: [u8; TraceKind] = {
    TraceKind.Call => "CALL",
    TraceKind.StaticCall => "STATICCALL",
    TraceKind.DelegateCall => "DELEGATECALL",
    TraceKind.CallCode => "CALLCODE",
    TraceKind.Create => "CREATE",
    TraceKind.Create2 => "CREATE2",
    TraceKind.SelfDestruct => "SELFDESTRUCT",
};
var rte_msgs: [u8; Halt] = {
    Halt.None => "",
    Halt.Revert => "execution reverted",
    Halt.OutOfGas => "out of gas",
    Halt.OpcodeNotFound => "invalid opcode",
    Halt.InvalidFE => "invalid opcode: INVALID",
    Halt.StackUnderflow => "stack underflow",
    Halt.StackOverflow => "Out of stack",
    Halt.InvalidJump => "invalid jump destination",
    Halt.StaticChange => "write protection",
    Halt.CodeSizeLimit => "max code size exceeded",
    Halt.StartsWithEF => "invalid code: must not begin with 0xef",
    Halt.Collision => "contract address collision",
    Halt.CallTooDeep => "max call depth exceeded",
    Halt.OutOfFunds => "insufficient balance for transfer",
    Halt.OutOfOffset => "return data out of bounds",
    Halt.NonceOverflow => "nonce uint64 overflow",
};
var rtp_msgs: [u8; 400] = "generic panic|assert(false)|arithmetic underflow or overflow|division or modulo by zero|enum overflow|invalid encoded storage byte array accessed|out-of-bounds array access; popping on an empty array|out-of-bounds access of an array or bytesN|out of memory|uninitialized function|";
var rtp_unknown: [u8; 24] = "unknown panic code: 0x";

enum Tracer {
    Struct,
    Call,
    Pre,
    FourByte,
    Noop,
    Parity,   // trace_* (node/rpc_trace_parity.tl)
    Bad = 9,
}

var trq_t: Tracer;
var trq_log: u64;
var trq_top: u64;
var trq_diff: u64;
var trq_nocode: u64;
var trq_nost: u64;
var trp_env: [u8; 256];
var trp_bh: u64;                // 256 x 32 saved BLOCKHASH ring
var trp_bhn: [u64; 256];
var trp_t: u64;                 // the traced tx's codec slot
var trp_e: u64;                 // its RS_TX entry
var trp_k: u64;                 // its index in the open block (trp_e != 0)
// scratch: index arrays (accounts or frames; slots), bytes
var trp_ix: [u64; 524288];
var trp_ix2: [u64; 524288];
var trp_wb: [u8; 256];
var trp_nfb: [u8; 224];         // "block ... not found"
var trf_dect: [u8; 32];
var trf_cx: [u8; 32];
var trf_cy: [u8; 32];
// trf_fb's mapping after rt_fatal (never reached: rt_fatal exits)
var trp_halt: [u8; 336];
const RTE_N = 336;              // rte_msgs' bytes: each string and its '|'
const RTK_N = 66;               // rtk_names'
const RTP_N = 400;              // rtp_msgs'
const TRF_DEP = 1100;           // frame nesting: 1024 calls deep under the root, and the batch root

@total fn trp_init() -> u64 {
    if trp_bh == 0 {
        trp_bh = nd_alloc(256 * 32);
    }
    return 0;
}

// Writes the '|'-separated string k of tab (tn bytes) as a JSON string
// ("" past its last).
@span(tab, tn) @pre(tn <= 4096) fn trs_nth(tab: u64, tn: u64, k: u64) -> u64 {
    let i = 0;
    let s = 0;
    let p = 0;
    while p < tn && p < 4096 fuel 4096 {
        if load8(tab + p) == '|' {
            if i == k {
                if s > p {
                    return rj_str(tab, 0);
                }
                let l = p - s;
                return rj_str(mem_sl(tab, tn, s, l), l);
            }
            if i < k {
                i = i + 1;
            }
            s = p + 1;
        }
        p = p + 1;
    }
    return rj_str(tab, 0);
}

// Index of a panic code in rtp_msgs, 10 when unknown.
@total fn trp_panic(c: u64) -> u64 {
    if c == 0x00 { return 0; }
    if c == 0x01 { return 1; }
    if c == 0x11 { return 2; }
    if c == 0x12 { return 3; }
    if c == 0x21 { return 4; }
    if c == 0x22 { return 5; }
    if c == 0x31 { return 6; }
    if c == 0x32 { return 7; }
    if c == 0x41 { return 8; }
    if c == 0x51 { return 9; }
    return 10;
}

@total @span(a, n) fn rq_true(a: u64, n: u64) -> u64 {
    return n == 4 && load8(a) == 't';
}

// A tracer config flag: 1 for true; a value other than true, false or null
// makes the config invalid (trq_cfg_bad, reth's "invalid tracer config").
var trq_cfg_bad: u64;
var rm_tracer_cfg: [u8; 24] = "invalid tracer config";
@total @span(a, n) fn trq_flag(a: u64, n: u64) -> u64 {
    let b = (n == 4 && load8(a) == 't') || (n == 5 && load8(a) == 'f') || (n == 4 && load8(a) == 'n');
    if b == 0 {
        trq_cfg_bad = 1;
    }
    return rq_true(a, n);
}

// Key k of the object o[0..n] as a config flag (trq_flag), 0 when absent.
@span(o, n) fn trq_flag_at(o: u64, n: u64, k: u64) -> u64 {
    if rq_get(o, n, k) != 1 {
        return 0;
    }
    let vo = rq_voff;
    let vn = rq_vn;
    return trq_flag(mem_sl(o, n, vo, vn), vn);
}

// The tracer the object o[0..n] names: Tracer.Struct without one.
@span(o, n) fn trq_tracer(o: u64, n: u64) -> Tracer {
    if rq_get(o, n, rk_tracer) != 1 {
        return Tracer.Struct;
    }
    let vo = rq_voff;
    let vn = rq_vn;
    if vn > 268435456 {
        return Tracer.Bad;
    }
    let v = mem_sl(o, n, vo, vn);
    if rq_is_str(v, vn, rt_call) == 1 {
        return Tracer.Call;
    }
    if rq_is_str(v, vn, rt_pre) == 1 {
        return Tracer.Pre;
    }
    if rq_is_str(v, vn, rt_4b) == 1 {
        return Tracer.FourByte;
    }
    if rq_is_str(v, vn, rt_noop) == 1 {
        return Tracer.Noop;
    }
    return Tracer.Bad;
}

// The tracerConfig object of o[0..n], when there is one.
@span(o, n) fn trq_config(o: u64, n: u64) -> u64 {
    if rq_get(o, n, rk_tracerConfig) != 1 {
        return 0;
    }
    let vo = rq_voff;
    let vn = rq_vn;
    let c = mem_sl(o, n, vo, vn);
    if vn == 0 {
        return 0;
    }
    if load8(c) != '{' {
        return 0;
    }
    if trq_t == Tracer.Call {
        trq_log = trq_flag_at(c, vn, rk_withLog);
        trq_top = trq_flag_at(c, vn, rk_onlyTopCall);
    }
    if trq_t == Tracer.Pre {
        trq_diff = trq_flag_at(c, vn, rk_diffMode);
        trq_nocode = trq_flag_at(c, vn, rk_disableCode);
        trq_nost = trq_flag_at(c, vn, rk_disableStorage);
    }
    return 0;
}

// Reads the options object (param i, when given).
fn trq_parse(i: u64) -> u64 {
    trq_t = Tracer.Struct;
    trq_log = 0;
    trq_top = 0;
    trq_diff = 0;
    trq_nocode = 0;
    trq_nost = 0;
    trq_cfg_bad = 0;
    if i >= rpc_np || i >= 64 {
        return 0;
    }
    let n = rpc_pl[i];
    if n == 0 {
        return 0;
    }
    let o = rq_param(i, n);
    if load8(o) != '{' {
        return 0;
    }
    trq_t = trq_tracer(o, n);
    return trq_config(o, n);
}

// ---- trace records -------------------------------------------------------------
// exec/trace.tl's tables, read through its checked word accessors (tr_fw,
// tr_ar) and as byte spans of its mappings (mem_sl halts past them).

// Bytes off..off + n of frame f's record.
@span(return, n) @pre(off <= TR_FS && n <= TR_FS) fn trf_fb(f: u64, off: u64, n: u64) -> u64 {
    if f >= TR_MAXF {
        rt_fatal(99);
        return mem_sl(bufaddr(trp_halt), 336, 0, n);
    }
    return mem_sl(tr_fm(), TR_FB, TR_FS * f + off, n);
}

// Bytes off..off + n of account j's record.
@span(return, n) @pre(off <= TR_AS && n <= TR_AS) fn trf_ab(j: u64, off: u64, n: u64) -> u64 {
    if j >= TR_MAXA {
        rt_fatal(99);
        return mem_sl(bufaddr(trp_halt), 336, 0, n);
    }
    return mem_sl(tr_am(), TR_AB, TR_AS * j + off, n);
}

// Bytes off..off + n of slot e's record.
@span(return, n) @pre(off <= TR_SS && n <= TR_SS) fn trf_sb(e: u64, off: u64, n: u64) -> u64 {
    if e >= TR_MAXS {
        rt_fatal(99);
        return mem_sl(bufaddr(trp_halt), 336, 0, n);
    }
    return mem_sl(tr_sm(), TR_SB, TR_SS * e + off, n);
}

// The callees in node/import.tl, not checked yet, wrapped one each.

// Slot e's account index.
fn trf_sacct(e: u64) -> u64 {
    return load64(trf_sb(e, 0, 8));
}

// Word w of log record l.
@halts("unreviewed") fn trf_lw(l: u64, w: u64) -> u64 {
    if l >= TR_MAXL { rt_fatal(99); return 0; }
    if w >= TR_LSW { rt_fatal(99); return 0; }
    return span_ld64(tr_lm(), TR_LW, l * TR_LSW + w);
}

// Account j's code (word w: 14 its pre code, 16 its post code; its length
// at word w + 1, which n must be).
@trusted("words w, w + 1 of an account record (14/15 pre, 16/17 post) are the code address and length exec/trace.tl's tr_state_pre/tr_state_post took from state.tl's code (if_code, if_code_len), mapped while the trace is written; halts unless n is that length") @span(return, n) fn trf_code(j: u64, w: u64, n: u64) -> u64 { if w != 14 && w != 16 { rt_fatal(99); return 0; } if n != tr_ar(j, w + 1) { rt_fatal(99); return 0; } return tr_ar(j, w); }

// Account j's code (word w, as trf_code) as hex.
fn trf_code_hex(j: u64, w: u64) -> u64 {
    if w != 14 && w != 16 {
        rt_fatal(99);
        return 0;
    }
    let n = tr_ar(j, w + 1);
    if n > 268435456 {
        rt_fatal(99);
        return 0;
    }
    return rj_hex(trf_code(j, w, n), n);
}

// The n heap bytes at offset o as hex.
fn trf_heap_hex(o: u64, n: u64) -> u64 {
    if n > TR_HEAP {
        rt_fatal(99);
        return 0;
    }
    return rj_hex(trl_heap(o, n), n);
}

// ---- replay --------------------------------------------------------------------

// Replays block slot s (decoded: rpc_open) through tx last, tracing tx want
// (RS_NONE: each one), writing each traced result (block 1: an array of
// {"result": .., "txHash": ..}; 2: each into the caller's open array). 0,
// or 1 with the error set.
fn trp_run(s: u64, last: u64, want: u64, block: u64) -> u64 {
    trp_init();
    let rec = rpc_hdr();
    let num = load64(rec);
    let hdr = fld(rpc_root, 0);
    let ntx = pool_l(fld(rpc_root, B_TXS));
    let rn = rpc_ntx();
    if (load64(rec + 24) & RS_F_RCPT) == 0 || trs_load(num) != 0 {
        return rpc_fail(1, 32000, rm_hist, 32);
    }
    // the env, the BLOCKHASH ring and the head's fork rule are the import's:
    // put them back afterwards
    mem_copy(bufaddr(trp_env), imp_env, BE_SIZE);
    let hf_save = if_state_hf;
    if_bh_init();
    mem_copy(trp_bh, if_bh, 256 * 32);
    let i = 0;
    while i < 256 fuel 256 {
        trp_bhn[i] = if_bh_num[i];
        i = i + 1;
    }
    if_bh_reset();
    let m = 0;
    if num > 256 {
        m = num - 256;
    }
    let j = 0;
    while j < 256 && m < num fuel 256 {
        let bs = rs_slot(m);
        if bs != RS_NONE {
            if_bh_put(m, rs_rec(bs) + 32);
        }
        m = m + 1;
        j = j + 1;
    }
    imp_block_env(hdr);
    trs_mode = 2;
    let err = 0;
    if imp_env == 0 {
        err = 1;
    } else if exec_block_begin(imp_env) != IfRes.Ok {
        err = 1;
    }
    if block == 1 {
        rj_arr();
    }
    let k = 0;
    while err == 0 && k <= last && k < ntx && k < rn && k < IMP_MAX_TX fuel IMP_MAX_TX {
        let t = rpc_tx_slot(k);
        let e = rpc_txe(k);
        if trc_idx_on == 1 && k == want {
            // debug_traceCall's txIndex: the call in the tx's place
            // (node/rpc_trace_call.tl)
            err = trc_idx_hook(imp_env);
            break;
        }
        let tm = tp_miss;
        tp_miss = 0;
        sx_reset();
        tp_miss = tm;
        let on = want == RS_NONE || want == k;
        if on {
            tr_begin();
            tr_on = 1;
            tr_st_vm = 0;
            if trq_t == Tracer.Struct {
                tr_steps_init();
                ev_trace = 3;            // the struct logger's steps (node/rpc_trace_struct.tl)
            }
            if trq_t == Tracer.Parity && rpt_vm == 1 {
                tr_steps_init();         // vmTrace (node/rpc_trace_parity.tl)
                tr_st_vm = 1;
                tr_st_stack = 0;
                tr_st_mem = 0;
                tr_st_rd = 0;
                ev_trace = 3;
            }
        }
        let r = IfRes.Ok;
        if imp_is_system(t) == 1 {
            if_success = 1;
            if_gas_used = 0;
        } else if imp_env == 0 {
            r = IfRes.Unavailable;
        } else {
            r = IfRes(exec_tx(t, e, imp_env));
        }
        tr_on = 0;
        ev_trace = 0;
        if r != IfRes.Ok || trs_miss == 1 || if_bh_miss == 1 {
            err = 1;
        } else if if_success != load64(e + 88) || if_gas_used != load64(e + 104) {
            err = 2;
        } else if on {
            trp_t = t;
            trp_e = e;
            trp_k = k;
            if block == 1 {
                rj_obj();
                rj_key(rk_result);
            }
            trf_result();
            if block == 1 {
                rj_key(rk_txHash);
                rj_hex(e + 32, 32);
                rj_end_obj();
            }
        }
        k = k + 1;
    }
    if block == 1 {
        rj_end_arr();
    }
    trs_mode = 0;
    mem_copy(imp_env, bufaddr(trp_env), BE_SIZE);
    if_state_hf = hf_save;
    mem_copy(if_bh, trp_bh, 256 * 32);
    i = 0;
    while i < 256 fuel 256 {
        if_bh_num[i] = trp_bhn[i];
        i = i + 1;
    }
    if_bh_miss = 0;
    if err == 3 {
        return 1;               // the hook's error, already set
    }
    if err == 1 {
        return rpc_fail(1, 32000, rm_hist, 32);
    }
    if err == 2 {
        return rpc_fail(1, 32000, rm_mismatch, 40);
    }
    return 0;
}

fn trf_result() -> u64 {
    // A transaction that opened more than TR_MAXF frames has no complete
    // trace (exec/trace.tl tr_enter drops the rest): every tracer answers
    // the size error, as reth does for a trace past --rpc.max-response-size,
    // never a partial trace.
    if tr_fdrop == 1 {
        rj_full = 1;
        return 0;
    }
    if trq_t == Tracer.Call {
        return trf_call_root();
    }
    if trq_t == Tracer.Pre {
        if trq_diff == 1 {
            return trf_diff();
        }
        return trf_prestate();
    }
    if trq_t == Tracer.FourByte {
        return trf_4byte();
    }
    if trq_t == Tracer.Struct {
        return trf_struct();
    }
    if trq_t == Tracer.Parity {
        return trf_parity();
    }
    rj_obj();
    return rj_end_obj();
}

// ---- methods ---------------------------------------------------------------------

var trq_th: [u8; 32];          // m_trace_tx: the transaction hash
fn m_trace_tx() -> u64 {
    if rpc_np < 1 {
        return rpc_inv();
    }
    let n0 = rpc_pl[0];
    if n0 > 268435456 {
        return rpc_inv();
    }
    let h = bufaddr(trq_th);
    if rq_hex(rq_param(0, n0), n0, h, 32) != 32 {
        return rpc_inv();
    }
    let s = rs_tx_by_hash(h);
    if s == RS_NONE {
        return rpc_fail(1, 32000, rm_txnf, 24);
    }
    let k = rs_found_idx;
    trq_parse(1);
    trl_parse(1);
    if trq_t == Tracer.Bad {
        return rpc_fail(1, 32603, rm_tracer, 32);
    }
    if trq_cfg_bad == 1 {
        return rpc_fail(1, 32602, rm_tracer_cfg, 24);
    }
    rs_pool_mark();
    if rpc_open(s) == 0 {
        rs_pool_release();
        return rpc_fail(1, 32000, rm_txnf, 24);
    }
    let r = trp_run(s, k, k, 0);
    rs_pool_release();
    return r;
}

// "block <param> not found"
fn trp_block_nf(i: u64) -> u64 {
    if i >= 64 {
        return rpc_inv();
    }
    let n = rpc_pl[i];
    let p = rq_param(i, n);
    let st = 0;
    let m = n;
    if n >= 2 && load8(p) == '"' {
        st = 1;
        m = n - 2;
    }
    let b = bufaddr(trp_nfb);
    let j = 0;
    while j < 6 fuel 6 {
        store8(b + j, rm_block[j]);
        j = j + 1;
    }
    let q = 0;
    while q < m && q < 200 fuel 200 {
        let x = st + q;
        if x < n {
            store8(b + 6 + q, load8(p + x));
        }
        q = q + 1;
    }
    j = 0;
    while j < 10 fuel 10 {
        store8(b + 6 + q + j, rm_notfound[j]);
        j = j + 1;
    }
    return rpc_fail_buf(1, 32000, b, 16 + q);
}

fn m_trace_block(by_hash: u64) -> u64 {
    if rpc_np < 1 {
        return rpc_inv();
    }
    let s = rpc_sel0(by_hash);
    if rpc_bad == 1 {
        return rpc_inv();
    }
    if s == RS_NONE {
        return trp_block_nf(0);
    }
    if load64(rs_rec(s)) == 0 {
        return rpc_fail(1, 32000, rm_genesis, 32);
    }
    trq_parse(1);
    trl_parse(1);
    if trq_t == Tracer.Bad {
        return rpc_fail(1, 32603, rm_tracer, 32);
    }
    if trq_cfg_bad == 1 {
        return rpc_fail(1, 32602, rm_tracer_cfg, 24);
    }
    rs_pool_mark();
    if rpc_open(s) == 0 {
        rs_pool_release();
        return trp_block_nf(0);
    }
    let r = trp_run(s, RS_NONE - 1, RS_NONE, 1);
    rs_pool_release();
    return r;
}

@roots(report) @span(m, mn) fn rpc_trace_dispatch(m: u64, mn: u64) -> u64 {
    if mn > 65536 {
        return 0;
    }
    if rpc_ptrace_dispatch(m, mn) == 1 {
        return 1;
    }
    if rpc_tcall_dispatch(m, mn) == 1 {
        return 1;               // node/rpc_trace_call.tl
    }
    if rq_eq(m, mn, rn_dtTx) == 1 {
        rpc_extra_ret = m_trace_tx();
        return 1;
    }
    if rq_eq(m, mn, rn_dtNum) == 1 {
        rpc_extra_ret = m_trace_block(0);
        return 1;
    }
    if rq_eq(m, mn, rn_dtHash) == 1 {
        rpc_extra_ret = m_trace_block(1);
        return 1;
    }
    return 0;
}

// ---- callTracer ------------------------------------------------------------------

// The revert reason of an output (revm-inspectors maybe_revert_reason):
// Error(string) as its string, Panic(uint256) as geth names it; written
// with the key when there is one.
@span(p, n) fn trf_revert_reason(p: u64, n: u64) -> u64 {
    if n < 4 {
        return 0;
    }
    let sel = (load8(p) << 24) | (load8(p + 1) << 16) | (load8(p + 2) << 8) | load8(p + 3);
    if sel == 0x08c379a0 && n >= 68 {
        let off = trf_be64(mem_sl(p, n, 4, 32));
        if off == RS_NONE || off > n - 36 {
            return 0;
        }
        let lo = 4 + off;
        let len = trf_be64(mem_sl(p, n, lo, 32));
        let e = lo + 32;
        if e > n {
            return 0;
        }
        let rest = n - e;
        if len == RS_NONE || len > rest || len > 268435456 {
            return 0;
        }
        let a = mem_sl(p, n, e, len);
        let nz = 0;
        let i = 0;
        while i < len && i < 268435456 fuel 268435456 {
            if load8(a + i) != 0 {
                nz = 1;
            }
            i = i + 1;
        }
        if nz == 0 {
            return 0;
        }
        rj_key(rk_revertReason);
        return rj_str(a, len);
    }
    if sel == 0x4e487b71 && n >= 36 {
        let w = mem_sl(p, n, 4, 32);
        let c = trf_be64(w);
        rj_key(rk_revertReason);
        let pk = trp_panic(c);
        if pk < 10 {
            return trs_nth(bufaddr(rtp_msgs), RTP_N, pk);
        }
        // unknown panic code: {:#x}
        let b = bufaddr(trp_wb);
        let j = 0;
        while j < 22 fuel 22 {
            store8(b + j, rtp_unknown[j]);
            j = j + 1;
        }
        let q = 0;
        while q < 31 && load8(w + q) == 0 fuel 32 {
            q = q + 1;
        }
        let first = 1;
        while q < 32 && j < 250 fuel 32 {
            let x = load8(w + q);
            if first == 0 || x >= 16 {
                store8(b + j, hex_nib(x >> 4));
                j = j + 1;
            }
            store8(b + j, hex_nib(x & 15));
            j = j + 1;
            first = 0;
            q = q + 1;
        }
        return rj_str(b, j);
    }
    return 0;
}

// A 32-byte big-endian word as u64, RS_NONE when it does not fit.
@total @span(p, 32) fn trf_be64(p: u64) -> u64 {
    let i = 0;
    while i < 24 fuel 24 {
        if load8(p + i) != 0 {
            return RS_NONE;
        }
        i = i + 1;
    }
    let v = 0;
    let k = 0;
    while k < 8 fuel 8 {
        v = (v << 8) | load8(p + 24 + k);
        k = k + 1;
    }
    return v;
}

// 1 when frame f's logs show: withLog, and neither it nor an ancestor failed.
fn trf_logs_visible(f: u64) -> u64 {
    if trq_log == 0 {
        return 0;
    }
    let g = wadd(f, 1);
    let t = 0;
    while g != 0 && t < TR_MAXF fuel TR_MAXF {
        let failed = tr_fw(g - 1, TRF_ST / 8) != EvStatus.Ok;
        if g == 1 && tr_batch == 1 {
            failed = 0;
        }
        if failed == 1 {
            return 0;
        }
        g = tr_fw(g - 1, TRF_PARENT / 8);
        t = t + 1;
    }
    return 1;
}

fn trf_call_root() -> u64 {
    if tr_nf == 0 {
        rj_obj();
        return rj_end_obj();
    }
    return trf_call(TRF_DEP, 0, 1);
}

// Gas frame f used (its given gas less what it returned).
fn trf_used(f: u64) -> u64 {
    let g = tr_fw(f, TRF_GAS / 8);
    let left = tr_fw(f, TRF_LEFT / 8);
    if left > g {
        return 0;
    }
    return g - left;
}

@rec(TRF_DEP) fn trf_call(dep: u64, f: u64, root: u64) -> u64 {
    if dep == 0 {
        return rj_null();
    }
    let kind = TraceKind(tr_fw(f, TRF_KIND / 8));
    let st = EvStatus(tr_fw(f, TRF_ST / 8));
    if root == 1 && tr_batch == 1 {
        st = EvStatus.Ok;
    }
    let ok = st == EvStatus.Ok;
    let rev = st == EvStatus.Revert;
    rj_obj();
    rj_key(rk_from);
    rj_hex(trf_fb(f, TRF_FROM, 20), 20);
    rj_key(rk_gas);
    let gas = tr_fw(f, TRF_GAS / 8);
    if root == 1 {
        gas = hd_gas_limit(trp_t);
    }
    rj_qty(gas);
    rj_key(rk_gasUsed);
    let used = trf_used(f);
    let h = Halt(tr_fw(f, TRF_HALT / 8));
    if ok == 0 && rev == 0 && h != Halt.OutOfFunds && h != Halt.CallTooDeep {
        used = tr_fw(f, TRF_GAS / 8);  // a halt spends it all; a call refused before its frame spends none
    }
    if root == 1 {
        used = if_gas_used;
    }
    rj_qty(used);
    if ok == 1 || (kind != TraceKind.Create && kind != TraceKind.Create2) {
        rj_key(rk_to);
        rj_hex(trf_fb(f, TRF_TO, 20), 20);
    }
    rj_key(rk_input);
    trf_heap_hex(tr_fw(f, TRF_IN / 8), tr_fw(f, TRF_INN / 8));
    let on = tr_fw(f, TRF_OUTN / 8);
    if on > 0 && (ok == 1 || rev == 1) {
        rj_key(rk_output);
        trf_heap_hex(tr_fw(f, TRF_OUT / 8), on);
    }
    if ok == 0 {
        rj_key(rk_error2);
        trs_nth(bufaddr(rte_msgs), RTE_N, tr_fw(f, TRF_HALT / 8));
        trf_revert_reason(trl_heap(tr_fw(f, TRF_OUT / 8), on), on);
    }
    let sd = tr_fw(f, TRF_SD / 8);
    if (tr_fw(f, TRF_FIRST / 8) != 0 || sd == 1) && (root == 0 || trq_top == 0) {
        rj_key(rk_calls);
        rj_arr();
        let c = tr_fw(f, TRF_FIRST / 8);
        let t = 0;
        while c != 0 && t < TR_MAXF fuel TR_MAXF {
            trf_call(dep - 1, c - 1, 0);
            c = tr_fw(c - 1, TRF_NEXT / 8);
            t = t + 1;
        }
        if sd == 1 {
            rj_obj();
            rj_key(rk_from);
            if kind == TraceKind.DelegateCall || kind == TraceKind.CallCode {
                rj_hex(trf_fb(f, TRF_FROM, 20), 20);
            } else {
                rj_hex(trf_fb(f, TRF_TO, 20), 20);
            }
            rj_key(rk_gas);
            rj_qty(0);
            rj_key(rk_gasUsed);
            rj_qty(0);
            rj_key(rk_to);
            rj_hex(trf_fb(f, TRF_SDTO, 20), 20);
            rj_key(rk_input);
            rj_hex(bufaddr(trp_wb), 0);
            rj_key(rk_value);
            rj_qty_be(trf_fb(f, TRF_SDVAL, 32), 32);
            rj_key(rk_type);
            trs_nth(bufaddr(rtk_names), RTK_N, TraceKind.SelfDestruct);
            rj_end_obj();
        }
        rj_end_arr();
    }
    if tr_fw(f, TRF_LOG0 / 8) != 0 && trf_logs_visible(f) == 1 {
        rj_key(rk_logs);
        rj_arr();
        let l = tr_fw(f, TRF_LOG0 / 8);
        let u = 0;
        while l != 0 && u < TR_MAXL fuel TR_MAXL {
            let ho = trf_lw(l - 1, 4);
            let nt = trf_lw(l - 1, 5);
            if ho > TR_HEAP || nt > 4 {
                rt_fatal(99);
                return 0;
            }
            rj_obj();
            rj_key(rk_address);
            rj_hex(trl_heap(ho, 20), 20);
            rj_key(rk_topics);
            rj_arr();
            let t = 0;
            while t < nt && t < 4 fuel 4 {
                rj_hex(trl_heap(ho + 20 + 32 * t, 32), 32);
                t = t + 1;
            }
            rj_end_arr();
            rj_key(rk_data2);
            trf_heap_hex(ho + 20 + 32 * nt, trf_lw(l - 1, 6));
            rj_key(rk_position);
            rj_qty(trf_lw(l - 1, 1));
            rj_key(rk_index);
            rj_qty(trf_lw(l - 1, 2));
            rj_end_obj();
            l = trf_lw(l - 1, 3);
            u = u + 1;
        }
        rj_end_arr();
    }
    if kind != TraceKind.StaticCall {
        rj_key(rk_value);
        rj_qty_be(trf_fb(f, TRF_VAL, 32), 32);
    }
    rj_key(rk_type);
    trs_nth(bufaddr(rtk_names), RTK_N, kind);
    return rj_end_obj();
}

// ---- 4byteTracer -------------------------------------------------------------------

// Frame f's input length less its 4-byte selector.
fn trf_args_len(f: u64) -> Len {
    let n = tr_fw(f, TRF_INN / 8);
    if n < 4 {
        return 0;
    }
    return n - 4;
}

fn trf_4byte() -> u64 {
    // keys "0x<selector>-<calldata size>" with counts, in key order
    let n = 0;
    let f = 0;
    while f < tr_nf && f < TR_MAXF fuel TR_MAXF {
        let k = tr_fw(f, TRF_KIND / 8);
        // evm2's precompile set is Ethereum's: calls to Tempo's precompiles count
        let std = tr_fw(f, TRF_PRE / 8) == 1 && hd_iszero(trf_fb(f, TRF_TO, 18), 18) == 1;
        if tr_fw(f, TRF_INN / 8) >= 4 && std == 0 && k != TraceKind.Create && k != TraceKind.Create2 && n < TR_MAXF {
            trp_ix[n] = f;
            n = n + 1;
        }
        f = f + 1;
    }
    trs_sort(n, 2);
    rj_obj();
    let i = 0;
    let it = 0;
    while i < n && it < TR_MAXF fuel TR_MAXF {
        let fi = trp_ix[i];
        let c = 1;
        while i + c < n && c < TR_MAXF && trs_cmp4(fi, trp_ix[i + c]) == 1 fuel TR_MAXF {
            c = c + 1;
        }
        // the key
        let b = bufaddr(trp_wb);
        let p = trl_heap(tr_fw(fi, TRF_IN / 8), 4);
        store8(b, '0');
        store8(b + 1, 'x');
        let j = 0;
        while j < 4 fuel 4 {
            store8(b + 2 + 2 * j, hex_nib(load8(p + j) >> 4));
            store8(b + 3 + 2 * j, hex_nib(load8(p + j) & 15));
            j = j + 1;
        }
        store8(b + 10, '-');
        let q = trf_dec(mem_sl(b, 256, 11, 24), trf_args_len(fi));
        if q > 24 {
            q = 24;
        }
        store8(b + 11 + q, 0);
        rj_key(b);
        rj_num(c);
        i = i + c;
        it = it + 1;
    }
    return rj_end_obj();
}

// v in decimal at d: its digits.
@span(d, 24) fn trf_dec(d: u64, v: u64) -> u64 {
    let t = bufaddr(trf_dect);
    let k = 0;
    if v == 0 {
        store8(d, '0');
        return 1;
    }
    while v > 0 && k < 24 fuel 24 {
        store8(t + k, '0' + v % 10);
        v = v / 10;
        k = k + 1;
    }
    let i = 0;
    while i < k && i < 24 fuel 24 {
        let j = wsub(wsub(k, 1), i);
        if j < 24 {
            store8(d + i, load8(t + j));
        }
        i = i + 1;
    }
    return k;
}

// The key order of frames a and b for 4byteTracer: selector bytes, then
// the size as its decimal string (HashMap keys sorted as strings).
fn trs_cmp4(a: u64, b: u64) -> u64 {
    let c = trs_memcmp(trl_heap(tr_fw(a, TRF_IN / 8), 4), trl_heap(tr_fw(b, TRF_IN / 8), 4), 4);
    if c != 1 {
        return c;
    }
    let x = bufaddr(trf_cx);
    let y = bufaddr(trf_cy);
    let nx = trf_dec(x, trf_args_len(a));
    let ny = trf_dec(y, trf_args_len(b));
    if nx > 24 || ny > 24 {
        return 1;
    }
    let m = nx;
    if ny < m {
        m = ny;
    }
    c = trs_memcmp(x, y, m);
    if c != 1 {
        return c;
    }
    if nx < ny {
        return 0;
    }
    if nx > ny {
        return 2;
    }
    return 1;
}

// 0 when a < b, 1 equal, 2 greater (n bytes).
@total @span(a, n, b, n) @pre(n <= 268435456) fn trs_memcmp(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 268435456 {
        let x = load8(a + i);
        let y = load8(b + i);
        if x < y {
            return 0;
        }
        if x > y {
            return 2;
        }
        i = i + 1;
    }
    return 1;
}

// Order of elements a, b of the index array for mode: 0 accounts by
// address, 1 slots by key, 2 4byte keys.
fn trs_less(mode: u64, a: u64, b: u64) -> u64 {
    if mode == 0 {
        return trs_word_cmp(trf_ab(a, 0, 32), trf_ab(b, 0, 32));
    }
    if mode == 1 {
        return trs_slot_cmp(a, b);
    }
    return trs_cmp4(a, b);
}

fn trs_slot_cmp(a: u64, b: u64) -> u64 {
    return trs_word_cmp(trf_sb(a, 8, 32), trf_sb(b, 8, 32));
}

// Words (little-endian limbs) compared from the top limb: 0 less, 1 equal, 2 greater.
@total @span(x, 32, y, 32) fn trs_word_cmp(x: u64, y: u64) -> u64 {
    let k = 0;
    while k < 4 fuel 4 {
        let i = 3 - k;
        let u = load64(x + 8 * i);
        let v = load64(y + 8 * i);
        if u < v {
            return 0;
        }
        if u > v {
            return 2;
        }
        k = k + 1;
    }
    return 1;
}

// Insertion sort of n indices at trp_ix (stable).
fn trs_sort(n: u64, mode: u64) -> u64 {
    let i = 1;
    while i < n && i < TR_MAXF fuel TR_MAXF {
        let v = trp_ix[i];
        let j = i;
        let t = 0;
        while j > 0 && t < TR_MAXF && trs_less(mode, v, trp_ix[j - 1]) == 0 fuel TR_MAXF {
            trp_ix[j] = trp_ix[j - 1];
            j = j - 1;
            t = t + 1;
        }
        trp_ix[j] = v;
        i = i + 1;
    }
    return 0;
}

// ---- prestateTracer ------------------------------------------------------------------

// The accounts in address order at trp_ix: their count.
fn trf_accounts() -> u64 {
    let n = tr_na;
    if n > TR_MAXA {
        n = TR_MAXA;
    }
    let i = 0;
    while i < n && i < TR_MAXA fuel TR_MAXA {
        trp_ix[i] = i;
        i = i + 1;
    }
    trs_sort(n, 0);
    return n;
}

// Account j's slots in key order at trp_ix2 (only changed ones when
// changed): their count.
fn trf_slots(j: u64, changed: u64) -> u64 {
    let n = 0;
    let e = 0;
    while e < tr_ns && e < TR_MAXS fuel TR_MAXS {
        if trf_sacct(e) == j && (changed == 0 || w_eq(trf_sb(e, 40, 32), trf_sb(e, 72, 32)) == 0) && n < TR_MAXS {
            trp_ix2[n] = e;
            n = n + 1;
        }
        e = e + 1;
    }
    // insertion sort by key (trs_slot_cmp)
    let i = 1;
    while i < n && i < TR_MAXS fuel TR_MAXS {
        let v = trp_ix2[i];
        let k = i;
        let t = 0;
        while k > 0 && t < TR_MAXS && trs_slot_cmp(v, trp_ix2[k - 1]) == 0 fuel TR_MAXS {
            trp_ix2[k] = trp_ix2[k - 1];
            k = k - 1;
            t = t + 1;
        }
        trp_ix2[k] = v;
        i = i + 1;
    }
    return n;
}

// A balance word (little-endian limbs) as a quantity.
@span(w, 32) fn trf_bal(w: u64) -> u64 {
    w_to_be(bufaddr(trp_wb), 0, w);
    return rj_qty_be(bufaddr(trp_wb), 32);
}

@span(w, 32) fn trf_word(w: u64) -> u64 {
    w_to_be(bufaddr(trp_wb), 0, w);
    return rj_hex(bufaddr(trp_wb), 32);
}

// A storage key written as an object key.
@span(w, 32) fn trf_word_key(w: u64) -> u64 {
    let a = bufaddr(trp_wb);
    w_to_be(a, 0, w);
    let b = a + 64;
    store8(b, '0');
    store8(b + 1, 'x');
    let i = 0;
    while i < 32 fuel 32 {
        store8(b + 2 + 2 * i, hex_nib(load8(a + i) >> 4));
        store8(b + 3 + 2 * i, hex_nib(load8(a + i) & 15));
        i = i + 1;
    }
    store8(b + 66, 0);
    return rj_key(b);
}

@span(a, 20) fn trf_addr_key(a: u64) -> u64 {
    let b = bufaddr(trp_wb) + 160;
    store8(b, '0');
    store8(b + 1, 'x');
    let i = 0;
    while i < 20 fuel 20 {
        store8(b + 2 + 2 * i, hex_nib(load8(a + i) >> 4));
        store8(b + 3 + 2 * i, hex_nib(load8(a + i) & 15));
        i = i + 1;
    }
    store8(b + 42, 0);
    return rj_key(b);
}

// The 20 address bytes of account j.
@span(return, 20) fn trf_aaddr(j: u64) -> u64 {
    w_to_be(bufaddr(trp_wb) + 224, 0, trf_ab(j, 0, 32));
    return mem_sl(bufaddr(trp_wb), 256, 236, 20);
}

// 1 when account j is a Tempo precompile (code 0xef) that tl-exec looked at
// without revm loading it: no frame calls it and no slot of it was read
// (the handler's keychain transient slot, configurable-account checks).
fn trf_internal(j: u64) -> u64 {
    let ef = 0;
    if tr_ar(j, 15) == 1 {
        ef = load8(trf_code(j, 14, 1)) == 0xef;
    }
    if ef == 0 && trf_delegate_target(j) == 0 {
        return 0;
    }
    let e = 0;
    while e < tr_ns && e < TR_MAXS fuel TR_MAXS {
        if trf_sacct(e) == j {
            return 0;
        }
        e = e + 1;
    }
    let a = trf_aaddr(j);
    let f = 0;
    while f < tr_nf && f < TR_MAXF fuel TR_MAXF {
        if mem_eq(trf_fb(f, TRF_TO, 20), a, 20) == 1 || mem_eq(trf_fb(f, TRF_FROM, 20), a, 20) == 1 {
            return 0;
        }
        f = f + 1;
    }
    return 1;
}

// 1 when account k's code (word w: 14 pre, 16 post) is an EIP-7702
// designator for the address at trp_wb + 96.
fn trf_delegates(k: u64, w: u64) -> u64 {
    if w != 14 && w != 16 {
        return 0;
    }
    if tr_ar(k, w + 1) != 23 {
        return 0;
    }
    let c = trf_code(k, w, 23);
    return load8(c) == 0xef && load8(c + 1) == 0x01 && load8(c + 2) == 0x00 && mem_eq(c + 3, bufaddr(trp_wb) + 96, 20) == 1;
}

// 1 when account j is the code an EIP-7702 delegation of another loaded
// account points at (tl-exec loads it to run the code; revm reads only its
// code).
fn trf_delegate_target(j: u64) -> u64 {
    mem_copy(bufaddr(trp_wb) + 96, trf_aaddr(j), 20);
    let k = 0;
    while k < tr_na && k < TR_MAXA fuel TR_MAXA {
        let pre = k != j && trf_delegates(k, 14) == 1;
        let post = k != j && trf_delegates(k, 16) == 1;
        if pre || post {
            // a call into the delegating account ran the code (the
            // delegation in force after the authorizations): revm loaded it
            if post {
                let ka = trf_aaddr(k);
                let f = 0;
                while f < tr_nf && f < TR_MAXF fuel TR_MAXF {
                    if mem_eq(trf_fb(f, TRF_TO, 20), ka, 20) == 1 {
                        return 0;
                    }
                    f = f + 1;
                }
            }
            return 1;
        }
        k = k + 1;
    }
    return 0;
}

fn trf_prestate() -> u64 {
    let n = trf_accounts();
    rj_obj();
    let i = 0;
    while i < n && i < TR_MAXA fuel TR_MAXA {
        let j = trp_ix[i];
        let nonce = tr_ar(j, 12);
        let clen = tr_ar(j, 15);
        // geth omits accounts that were empty before the transaction
        if (nonce != 0 || w_is_zero(trf_ab(j, 32, 32)) == 0 || clen != 0) && trf_internal(j) == 0 {
            trf_addr_key(trf_aaddr(j));
            rj_obj();
            rj_key(rk_balance);
            trf_bal(trf_ab(j, 32, 32));
            if clen != 0 && trq_nocode == 0 {
                rj_key(rk_tcode);
                trf_code_hex(j, 14);
            }
            if nonce != 0 {
                rj_key(rk_nonce);
                rj_num(nonce);
            }
            if trq_nost == 0 {
                let m = trf_slots(j, 0);
                if m > 0 {
                    rj_key(rk_storage);
                    rj_obj();
                    let q = 0;
                    while q < m && q < TR_MAXS fuel TR_MAXS {
                        let s = trp_ix2[q];
                        trf_word_key(trf_sb(s, 8, 32));
                        trf_word(trf_sb(s, 40, 32));
                        q = q + 1;
                    }
                    rj_end_obj();
                }
            }
            rj_end_obj();
        }
        i = i + 1;
    }
    return rj_end_obj();
}

// 1 when account j's pre and post code bytes are the same.
fn trf_same_code(j: u64) -> u64 {
    let n = tr_ar(j, 15);
    if n != tr_ar(j, 17) || n > 268435456 {
        return 0;
    }
    return trs_memcmp(trf_code(j, 14, n), trf_code(j, 16, n), n) == 1;
}

// prestateTracer diffMode (geth_prestate_diff_traces, retain_changed,
// remove_zero_storage_values, diff_traces).
fn trf_diff() -> u64 {
    let n = trf_accounts();
    rj_obj();
    let side = 0;
    while side < 2 fuel 2 {
        if side == 0 {
            rj_key(rk_post);
        } else {
            rj_key(rk_pre);
        }
        rj_obj();
        let i = 0;
        while i < n && i < TR_MAXA fuel TR_MAXA {
            let j = trp_ix[i];
            let pn = tr_ar(j, 12);
            let qn = tr_ar(j, 13);
            let pc = tr_ar(j, 15);
            let dead = (tr_ar(j, 19) >> 1) & 1;
            let created = (tr_ar(j, 18) >> 2) & 1;
            let pre_empty = pn == 0 && w_is_zero(trf_ab(j, 32, 32)) == 1 && pc == 0;
            // an EIP-7702 delegation installed on an empty account counts
            // as its creation (evm2 marks the authority created)
            if pre_empty == 1 && (qn != 0 || tr_ar(j, 17) != 0 || w_is_zero(trf_ab(j, 64, 32)) == 0) {
                created = 1;                 // evm2 marks an account that comes into being created
            }
            let same_bal = w_eq(trf_ab(j, 32, 32), trf_ab(j, 64, 32));
            let same_code = trf_same_code(j);
            let m = trf_slots(j, 1);
            let unchanged = same_bal && pn == qn && same_code && m == 0;
            let show = 1;
            if dead == 0 && unchanged == 1 {
                show = 0;                    // retain_changed
            }
            if side == 0 && dead == 1 {
                show = 0;                    // no post state for a self-destructed account
            }
            if side == 1 && created == 1 && pre_empty == 1 {
                show = 0;                    // diff_traces: created accounts have no pre state
            }
            if trq_nost == 1 {
                m = 0;
            }
            if show == 1 {
                trf_addr_key(trf_aaddr(j));
                rj_obj();
                if side == 1 {
                    rj_key(rk_balance);
                    trf_bal(trf_ab(j, 32, 32));
                    if pc != 0 && trq_nocode == 0 {
                        rj_key(rk_tcode);
                        trf_code_hex(j, 14);
                    }
                    if pn != 0 {
                        rj_key(rk_nonce);
                        rj_num(pn);
                    }
                } else {
                    if same_bal == 0 {
                        rj_key(rk_balance);
                        trf_bal(trf_ab(j, 64, 32));
                    }
                    if same_code == 0 && trq_nocode == 0 {
                        rj_key(rk_tcode);
                        trf_code_hex(j, 16);
                    }
                    if pn != qn && qn != 0 {
                        rj_key(rk_nonce);
                        rj_num(qn);
                    }
                }
                // changed slots, zero values left out
                let nz = 0;
                let q = 0;
                while q < m && q < TR_MAXS fuel TR_MAXS {
                    let s = trp_ix2[q];
                    let vo = 72;
                    if side == 1 {
                        vo = 40;
                    }
                    let v = trf_sb(s, vo, 32);
                    if w_is_zero(v) == 0 {
                        if nz == 0 {
                            rj_key(rk_storage);
                            rj_obj();
                        }
                        nz = 1;
                        trf_word_key(trf_sb(s, 8, 32));
                        trf_word(v);
                    }
                    q = q + 1;
                }
                if nz == 1 {
                    rj_end_obj();
                }
                rj_end_obj();
            }
            i = i + 1;
        }
        rj_end_obj();
        side = side + 1;
    }
    return rj_end_obj();
}

unitless trf_fb.off "a field offset in a frame record, kept u64: this small accessor is inlined at callers passing const offsets, and tl0c binds a const argument only to a parameter spelled u64 (a unit here changes the ELF)";
unitless trf_ab.off "a field offset in an account record, kept u64: this small accessor is inlined at callers passing const offsets, and tl0c binds a const argument only to a parameter spelled u64 (a unit here changes the ELF)";
unitless trf_sb.off "a field offset in a slot record, kept u64: this small accessor is inlined at callers passing const offsets, and tl0c binds a const argument only to a parameter spelled u64 (a unit here changes the ELF)";
unitless m_trace_block.by_hash "a 0/1 flag: select the block by hash rather than by number, not a hash";
unitless trf_call.root "a 0/1 flag: this is the outermost call frame, not a trie root";
