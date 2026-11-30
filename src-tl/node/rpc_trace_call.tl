// debug_traceCall and trace_call on the follower (node/rpc_trace.tl's
// dispatch): the request is prepared as eth_call prepares it
// (node/rpc_call.tl rc_prepare: its checks, errors and gas limit) and run
// once at the head with tl-exec's tracer on (rc_tr: rc_exec calls
// rc_tr_begin before the run and rc_tr_done once it ran, before the block
// is dropped), and the result is written by the same builders as a replayed
// transaction's (callTracer, prestateTracer, 4byteTracer, noopTracer, the
// struct logger; trace_call's trace, stateDiff and vmTrace), as reth's
// debug_trace_call and trace_call write them.
//   debug_traceCall [call, block, opts]   (opts.stateOverrides, blockOverrides)
//   trace_call      [call, types, block, stateOverrides, blockOverrides]
//   trace_callMany  [[[call, types], ...], block]   (below)
// An older block runs on the state positioned there (node/rpc.tl rh_goto,
// as eth_call); one the history does not reach answers "historical state
// unavailable", an unknown one reth's not-found error.

@deterministic;

var rn_dtCall: [u8; 16] = "debug_traceCall";
var rn_trCall: [u8; 16] = "trace_call";

// node/rpc_call.tl's hooks around a traced run.
fn rc_tr_begin() -> u64 {
    trp_init();
    let tm = tp_miss;
    tp_miss = 0;
    sx_reset();
    tp_miss = tm;
    tr_begin();
    tr_on = 1;
    tr_st_vm = 0;
    if trq_t == Tracer.Struct {
        tr_steps_init();
        ev_trace = 3;
    }
    if trq_t == Tracer.Parity && rpt_vm == 1 {
        tr_steps_init();
        tr_st_vm = 1;
        tr_st_stack = 0;
        tr_st_mem = 0;
        tr_st_rd = 0;
        ev_trace = 3;
    }
    return 0;
}

fn rc_tr_done(t: u64) -> u64 {
    trp_t = t;
    trp_e = 0;
    return trf_result();
}

// The block of param i (absent or null: latest) must be the head: 0, or 1
// with the error set (nf 0: debug's "block <id> not found", 1: trace's
// "block not found: <id>").
fn trc_block(i: u64, nf: u64) -> u64 {
    if rs_have == 0 {
        return rpc_fail(1, 32000, rm_nostate, 32);
    }
    if i >= rpc_np || i >= 64 {
        return 0;
    }
    let n = rpc_pl[i];
    if n > RQ_CAP {
        return rpc_inv();       // never: rpc_params keeps a param within RQ_CAP
    }
    if n == 4 && load8(rq_param(i, 1)) == 'n' {
        return 0;
    }
    let s = rpc_sel_id(rq_param(i, n), n);
    if rpc_bad == 1 {
        return rpc_inv();
    }
    if rpc_sel_pend == 1 {
        return 0;
    }
    if s == RS_NONE {
        return trc_nf(nf);
    }
    if rpc_sel_num != rs_head {
        return rh_goto(s, rpc_sel_num);       // node/rpc.tl's historical state
    }
    return 0;
}

// reth's not-found error of the block rpc_sel_tag selected: debug's
// "block <id> not found" (-32000), trace's "block not found: <id>" (-32001),
// the id a number as a quantity or "[hash ]0x<hash>".
var rm_trc_nf1: [u8; 8] = "block ";
var rm_trc_nf2: [u8; 16] = " not found";
var rm_trc_nf3: [u8; 24] = "block not found: ";
var rm_trc_hash: [u8; 8] = "hash ";
// Error messages are built with node/rpc_override.tl's rom_m_* (cut at
// 65536 bytes as rc_msg cut them).

var trc_hb: [u8; 32];
fn trc_nf(nf: u64) -> u64 {
    rom_mn = 0;
    if nf == 1 {
        rom_m_lit(rm_trc_nf3, 24);
        if rpc_sel_hash == 1 {
            rom_m_lit(rm_trc_hash, 8);
        }
    } else {
        rom_m_lit(rm_trc_nf1, 8);
    }
    rom_m_b('0');
    rom_m_b('x');
    if rpc_sel_hash == 1 {
        if rs_tmp == 0 {
            return rpc_inv();   // never: rpc_sel_id left the hash in rs_tmp
        }
        // the hash's bytes first: rom_m_b's stores come after
        let k = 0;
        while k < 32 fuel 32 {
            trc_hb[k] = load8(rs_tmp + k);
            k = k + 1;
        }
        k = 0;
        while k < 32 fuel 32 {
            let c = trc_hb[k];
            rom_m_b(hex_nib((c >> 4) & 15));
            rom_m_b(hex_nib(c & 15));
            k = k + 1;
        }
    } else {
        let v = rpc_sel_num;
        let d = 16;
        while d > 1 && ((v >> (4 * (d - 1))) & 15) == 0 fuel 16 {
            d = d - 1;
        }
        while d > 0 fuel 16 {
            rom_m_b(hex_nib((v >> (4 * (d - 1))) & 15));
            d = d - 1;
        }
    }
    if nf == 1 {
        return rom_m_fail(32001);
    }
    rom_m_lit(rm_trc_nf2, 16);
    return rom_m_fail(32000);
}


// "Invalid params" with jsonrpsee's "No more params" (a required param absent).
fn trc_no_more() -> u64 {
    return flt_no_more();
}

// Runs the prepared request traced; its result is written, or the error set.
fn trc_run() -> u64 {
    rc_tr = 1;
    let k = rc_exec(rc_gl);
    rc_tr = 0;
    if k == RcOutcome.Invalid {
        return rc_fail_invalid();
    }
    if k == RcOutcome.Na {
        return rpc_fail(1, 32603, rc_m_na, 40);
    }
    return 0;
}

// The options' stateOverrides and blockOverrides (node/rpc_override.tl)
// apply as eth_call's. txIndex i runs the call in block B's tx i's place,
// as reth's debug_trace_call_at_tx_index: any block the RPC keeps, replayed
// over its trace capture (node/rpc_trace.tl trp_run: txs 0..i-1, then the
// call with B's env); a read the capture lacks falls back to later blocks'
// records or the head state (node/rpc_trace_state.tl trs_fb_find), else
// answers "historical state unavailable".
var rk_stateOv: [u8; 16] = "stateOverrides";
var rk_blockOv: [u8; 16] = "blockOverrides";
var rk_txIndex: [u8; 8] = "txIndex";
var rm_trc_idx1: [u8; 16] = "tx_index ";
var rm_trc_idx2: [u8; 32] = " out of bounds for block with ";
var rm_trc_idx3: [u8; 16] = " transactions";
var rm_trc_pend: [u8; 24] = "block pending not found";
var rm_trc_idxty: [u8; 64] = "invalid type: integer `";
var rm_trc_idxty2: [u8; 64] = "`, expected a 8 byte hex string at line 1 column ";
// Whether the object o[0..n] has key k with a value other than null (its
// span left in rq_vo / rq_vn / rq_voff).
@span(o, n) fn trc_has(o: u64, n: u64, k: u64) -> u64 {
    if rq_get(o, n, k) != 1 {
        return 0;
    }
    if rq_vn != 4 {
        return 1;
    }
    return load8(mem_sl(o, n, rq_voff, 4)) != 'n';
}

var trc_idx_on: u64;
var trc_idx_n: u64;          // param 0's length (the call object, rq_param(0, n))

// trp_run's hook at tx want: 0 the result written, 1 historical state
// unavailable, 3 an error set.
fn trc_idx_hook(env: u64) -> u64 {
    rc_base = env;
    trs_miss = 0;
    trs_fb = 1;                 // node/rpc_trace_state.tl's head-state fallback
    let n0 = trc_idx_n;
    let p = rc_prepare(rq_param(0, n0), n0);
    if trs_miss == 1 {
        rc_base = 0;
        return 1;
    }
    if p != 0 {
        rc_base = 0;
        return 3;
    }
    rc_tr = 1;
    let k = rc_exec(rc_gl);
    rc_tr = 0;
    rc_base = 0;
    if trs_miss == 1 {
        return 1;
    }
    if k == RcOutcome.Invalid {
        rc_fail_invalid();
        return 3;
    }
    if k == RcOutcome.Na {
        rpc_fail(1, 32603, rc_m_na, 40);
        return 3;
    }
    return 0;
}

// debug_traceCall at block param 1's tx i.
fn trc_at_index(i: u64) -> u64 {
    if rs_have == 0 {
        return rpc_fail(1, 32000, rm_nostate, 32);
    }
    let s = rs_slot(rs_head);
    if 1 < rpc_np {
        let n1 = rpc_pl[1];
        if n1 > RQ_CAP {
            return rpc_inv();   // never: rpc_params keeps a param within RQ_CAP
        }
        if n1 != 4 || load8(rq_param(1, 1)) != 'n' {
            s = rpc_sel_tag(rq_param(1, n1), n1);
            if rpc_bad == 1 {
                return rpc_inv();
            }
            if rpc_sel_pend == 1 {
                return rpc_fail(1, 32000, rm_trc_pend, 24);
            }
            if s == RS_NONE {
                return trc_nf(0);
            }
        }
    }
    rs_pool_mark();
    if s == RS_NONE || rpc_open(s) == 0 {
        rs_pool_release();
        return trc_nf(0);
    }
    let n = pool_l(fld(rpc_root, B_TXS));
    if i >= n {
        rs_pool_release();
        rom_mn = 0;
        rom_m_lit(rm_trc_idx1, 16);
        rom_m_dec(i);
        rom_m_lit(rm_trc_idx2, 32);
        rom_m_dec(n);
        rom_m_lit(rm_trc_idx3, 16);
        return rom_m_fail(32602);
    }
    let n0 = rpc_pl[0];
    trc_idx_n = n0;
    trc_idx_on = 1;
    let r = trp_run(s, i, i, 0);
    trc_idx_on = 0;
    trs_fb = 0;
    rs_pool_release();
    return r;
}

fn m_trace_call() -> u64 {
    if rpc_np < 1 {
        return trc_no_more();
    }
    let n0 = rpc_pl[0];
    if n0 > RQ_CAP {
        return rpc_inv();       // never: rpc_params keeps a param within RQ_CAP
    }
    if n0 == 0 || load8(rq_param(0, 1)) != '{' {
        return rpc_inv();
    }
    let has_idx = 0;
    let idx = 0;
    if rpc_np > 2 {
        let n2 = rpc_pl[2];
        if n2 > RQ_CAP {
            return rpc_inv();       // never: as n0
        }
        if n2 > 0 && load8(rq_param(2, 1)) == '{' {
            let o = rq_param(2, n2);
            if trc_has(o, n2, rk_stateOv) {
                let svn = rq_vn;
                if ro_parse_state(mem_sl(o, n2, rq_voff, svn), svn, o) != 0 {
                    return 1;
                }
            }
            if trc_has(o, n2, rk_blockOv) {
                let bvn = rq_vn;
                if ro_parse_block(mem_sl(o, n2, rq_voff, bvn), bvn, o) != 0 {
                    return 1;
                }
            }
            if trc_has(o, n2, rk_txIndex) {
                // a U64: a quantity string or a JSON number
                let voff = rq_voff;
                let vn = rq_vn;
                if vn == 0 || vn > RQ_CAP || voff > RQ_CAP {
                    return rpc_inv();   // never: a value has a byte and lies in the param
                }
                let vo = mem_sl(o, n2, voff, vn);
                if load8(vo) == '"' {
                    idx = rq_qty(vo, vn);
                    if rq_bad == 1 {
                        return rpc_inv();
                    }
                } else if load8(vo) == '-' {
                    rom_mn = 0;
                    rom_m_lit(rm_trc_idxty, 64);
                    rom_m_bytes(vo, vn);
                    rom_m_lit(rm_trc_idxty2, 64);
                    rom_m_dec(voff + vn);
                    rpc_inv();
                    return rom_m_data();
                } else {
                    idx = 0;
                    let j = 0;
                    while j < vn && j < 24 fuel 24 {
                        let d = load8(vo + j);
                        if d < '0' || d > '9' {
                            return rpc_inv();
                        }
                        // past u64 (the run trapped on the overflow before)
                        if idx > 1844674407370955161 {
                            return rpc_inv();
                        }
                        let t = wadd(idx * 10, d - '0');
                        if t < idx * 10 {
                            return rpc_inv();
                        }
                        idx = t;
                        j = j + 1;
                    }
                    if j < vn {
                        return rpc_inv();   // past 24 digits (the run ran out of fuel and trapped before)
                    }
                }
                has_idx = 1;
            }
        }
    }
    trq_parse(2);
    trl_parse(2);
    if has_idx == 1 {
        if trq_t == Tracer.Bad {
            return rpc_fail(1, 32603, rm_tracer, 32);
        }
        if trq_cfg_bad == 1 {
            return rpc_fail(1, 32602, rm_tracer_cfg, 24);
        }
        return trc_at_index(idx);
    }
    if trc_block(1, 0) != 0 {
        return 1;
    }
    let c0 = rq_param(0, n0);
    if rc_prepare(c0, n0) != 0 {
        return 1;
    }
    if trq_t == Tracer.Bad {
        return rpc_fail(1, 32603, rm_tracer, 32);
    }
    if trq_cfg_bad == 1 {
        return rpc_fail(1, 32602, rm_tracer_cfg, 24);
    }
    return trc_run();
}

fn m_ptrace_call() -> u64 {
    if rpc_np < 2 {
        return trc_no_more();
    }
    let n0 = rpc_pl[0];
    if n0 > RQ_CAP {
        return rpc_inv();       // never: rpc_params keeps a param within RQ_CAP
    }
    if n0 == 0 || load8(rq_param(0, 1)) != '{' {
        return rpc_inv();
    }
    rpt_reset();
    rpt_mode = 0;
    if rpt_types_parse(1) != 0 {
        return rpc_inv();
    }
    if rpc_np > 3 {
        let n3 = rpc_pl[3];
        let a3 = rq_param(3, n3);
        if ro_parse_state(a3, n3, a3) != 0 {
            return 1;
        }
    }
    if rpc_np > 4 {
        let n4 = rpc_pl[4];
        let a4 = rq_param(4, n4);
        if ro_parse_block(a4, n4, a4) != 0 {
            return 1;
        }
    }
    if trc_block(2, 1) != 0 {
        return 1;
    }
    let c0 = rq_param(0, n0);
    if rc_prepare(c0, n0) != 0 {
        return 1;
    }
    trp_pmode = 2;
    return trc_run();
}

// trace_callMany [[[call, types], ...], block]: the calls run in order on
// one block at the head, each seeing the state the calls before it left
// (rc_many), with reth's CallManyBudget: at most 1024 calls sharing the RPC
// gas cap (a call's gas limit is lowered to what is left; one that then
// fails its intrinsic gas or runs out of gas answers the budget's error)
// and each call's gas used charged against it.
var rn_trCallMany: [u8; 16] = "trace_callMany";
var rm_trc_many1: [u8; 16] = "call count ";
var rm_trc_many2: [u8; 24] = " exceeds limit 1024";
var rm_trc_cap: [u8; 48] = "the request's calls exceed the RPC gas cap of ";
const TRC_MANY_MAX = 1024;

fn trc_cap_err() -> u64 {
    rom_mn = 0;
    rom_m_lit(rm_trc_cap, 48);
    rom_m_dec(RC_GASCAP);
    return rom_m_fail(32000);
}

// The next element of the array a[0..n], from offset p (past '[' or ','):
// its offset and length in trc_eo / trc_en and the offset past its ',' or
// ']' (trc_last 1 at ']'); 0 when malformed.
var trc_eo: u64;
var trc_en: u64;
var trc_last: u64;
@span(a, n) @pre(n <= 16777216) fn trc_elem(a: u64, n: u64, p: u64) -> u64 {
    let vs = rq_ws_i(a, n, p);
    let ve = rq_skip_i(a, n, vs);
    if ve == 0 || ve < vs || ve > n {
        return 0;               // malformed (ve < vs, ve > n: never)
    }
    trc_eo = vs;
    trc_en = ve - vs;
    let q = rq_ws_i(a, n, ve);
    if q >= n {
        return 0;
    }
    trc_last = 0;
    if load8(a + q) == ']' {
        trc_last = 1;
        return q + 1;
    }
    if load8(a + q) != ',' {
        return 0;
    }
    return q + 1;
}

// A trace type that is not one: serde's unknown variant, its column
// counted from the bundle param's first byte.
var rm_trc_var1: [u8; 24] = "unknown variant `";
var rm_trc_var2: [u8; 80] = "`, expected one of `trace`, `vmTrace`, `stateDiff` at line 1 column ";
@span(a, n) fn trc_bad_type(a: u64, n: u64) -> u64 {
    if n == 0 || load8(a) != '[' {
        return rpc_inv();
    }
    let c = rq_elems(a, n);
    if c == 4294967295 || c > 8 {
        return rpc_inv();
    }
    let k = 0;
    while k < c && k < 8 fuel 8 {
        let sn = rq_en[k];
        if sn > RQ_CAP {
            return rpc_inv();   // never: an element of a param (a in rq_buf)
        }
        let s = rq_elem(k, sn);
        if rq_is_str(s, sn, rt_trace) == 0 && rq_is_str(s, sn, rt_stateDiff) == 0 && rq_is_str(s, sn, rt_vmTrace) == 0 {
            if sn < 2 || load8(s) != '"' {
                return rpc_inv();
            }
            rom_mn = 0;
            rom_m_lit(rm_trc_var1, 24);
            rom_m_inner(s, sn);
            rom_m_lit(rm_trc_var2, 80);
            rom_m_dec(wsub(wadd(s, sn), rq_param(0, 0)));
            rpc_inv();
            return rom_m_data();
        }
        k = k + 1;
    }
    return rpc_inv();
}

// One call of the bundle at e..e+n: [call, types], run and written; 0, or 1
// with the error set.
var trc_rem: u64;
var trc_parse_only: u64;
@span(e, n) fn trc_many_one(e: u64, n: u64) -> u64 {
    if n == 0 || load8(e) != '[' {
        return rpc_inv();       // n 0: never (an element has a byte)
    }
    let c = rq_elems(e, n);
    if c != 2 {
        return rpc_inv();
    }
    // e is an element of param 0, so its elements lie in rq_buf
    let cn = rq_en[0];
    if cn == 0 || load8(rq_elem(0, 1)) != '{' {
        return rpc_inv();       // cn 0: never
    }
    let co = rq_elem(0, cn);
    rpt_reset();
    rpt_mode = 0;
    let np = rpc_np;
    let l1 = rq_en[1];
    let e1 = rq_eo[1];
    if e1 < rq_buf || l1 > RQ_CAP {
        return rpc_inv();
    }
    rpc_po[63] = e1 - rq_buf;
    rpc_pl[63] = l1;
    rpc_np = 64;
    let bad = rpt_types_parse(63);
    rpc_np = np;
    if bad != 0 {
        let l63 = rpc_pl[63];
        return trc_bad_type(rq_param(63, l63), l63);
    }
    if trc_parse_only == 1 {
        // the params' serde pass: the call object's own errors only
        if rc_parse(co, cn) != 0 && rpc_ecode == 32602 && rpc_emsg_is_inv() == 1 {
            return 1;
        }
        return 0;
    }
    if rc_prepare(co, cn) != 0 {
        return 1;
    }
    let gl = rc_gl;
    let capped = 0;
    if gl > trc_rem {
        gl = trc_rem;
        capped = 1;
    }
    trp_pmode = 2;
    rc_tr = 1;
    rc_keep = 1;
    let k = rc_exec(gl);
    rc_keep = 0;
    rc_tr = 0;
    if k == RcOutcome.Invalid {
        if capped == 1 && rc_gas_low(k) {
            return trc_cap_err();
        }
        return rc_fail_invalid();
    }
    if k == RcOutcome.Na {
        return rpc_fail(1, 32603, rc_m_na, 40);
    }
    if capped == 1 && k == RcOutcome.Halt && (rc_halt == RcHalt.Oog || rc_halt == RcHalt.PcOog || rc_halt == RcHalt.CDep) {
        return trc_cap_err();
    }
    if rc_used > trc_rem {
        return rpc_fail(1, 32603, rc_m_na, 40);
    }
    trc_rem = trc_rem - rc_used;
    return 0;
}

fn m_ptrace_call_many() -> u64 {
    if rpc_np < 1 {
        return trc_no_more();
    }
    let n0 = rpc_pl[0];
    if n0 > RQ_CAP {
        return rpc_inv();       // never: rpc_params keeps a param within RQ_CAP
    }
    let a = rq_param(0, n0);
    if n0 == 0 || load8(a) != '[' {
        return rpc_inv();
    }
    // jsonrpsee reads every call and its types first, then the handler
    // counts them (CallManyBudget::new)
    rc_init();
    let cnt = 0;
    let p = rq_ws_i(a, n0, 1);
    let empty = p < n0 && load8(a + p) == ']';
    if empty == 0 {
        p = 1;
        trc_parse_only = 1;
        let it = 0;
        while p != 0 && it < 1048576 fuel 1048576 {
            it = it + 1;
            p = trc_elem(a, n0, p);
            if p == 0 {
                trc_parse_only = 0;
                return rpc_inv();
            }
            let eo = trc_eo;
            let en = trc_en;
            let e = mem_sl(a, n0, eo, en);
            if trc_many_one(e, en) != 0 {
                trc_parse_only = 0;
                return 1;
            }
            cnt = cnt + 1;
            if trc_last == 1 {
                break;
            }
        }
        trc_parse_only = 0;
        if trc_last == 0 {
            return rpc_inv();   // past 1048576 calls (the loop's fuel trapped before)
        }
    }
    if cnt > TRC_MANY_MAX {
        rom_mn = 0;
        rom_m_lit(rm_trc_many1, 16);
        rom_m_dec(cnt);
        rom_m_lit(rm_trc_many2, 24);
        return rom_m_fail(32602);
    }
    if trc_block(1, 1) != 0 {
        return 1;
    }
    rj_arr();
    if empty == 1 {
        return rj_end_arr();
    }
    rc_set_env();
    rc_zero_bf = 0;
    if rc_open() != 0 {
        return rpc_fail(1, 32603, rc_m_na, 40);
    }
    let pn0 = rc_save_pn;
    rc_many = 1;
    trc_rem = RC_GASCAP;
    let r = 0;
    p = 1;
    let it2 = 0;
    // at most 1024 calls (cnt above), as the pass before counted them
    while p != 0 && r == 0 && it2 < 1048576 fuel 1048576 {
        it2 = it2 + 1;
        p = trc_elem(a, n0, p);
        let eo2 = trc_eo;
        let en2 = trc_en;
        let e2 = mem_sl(a, n0, eo2, en2);
        r = trc_many_one(e2, en2);
        if trc_last == 1 {
            break;
        }
    }
    rc_many = 0;
    rc_close();
    pn = pn0;
    if r != 0 {
        rj_full = 0;            // reth fails before writing any result
        return 1;
    }
    return rj_end_arr();
}

// Called from rpc_trace_dispatch (node/rpc_trace.tl): 1 when m (its mn
// bytes) names one of these methods, its answer's return in rpc_extra_ret;
// a name past 65536 bytes is none of them.
@roots(report) @span(m, mn) fn rpc_tcall_dispatch(m: u64, mn: u64) -> u64 {
    if mn > 65536 { return 0; }
    if rq_eq(m, mn, rn_trCallMany) == 1 { rpc_extra_ret = m_ptrace_call_many(); return 1; }
    if rq_eq(m, mn, rn_dtCall) == 1 { rpc_extra_ret = m_trace_call(); return 1; }
    if rq_eq(m, mn, rn_trCall) == 1 { rpc_extra_ret = m_ptrace_call(); return 1; }
    return 0;
}
