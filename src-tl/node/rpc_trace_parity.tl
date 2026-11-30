// Parity-style trace_* on the follower (node/rpc.tl dispatch, through
// node/rpc_trace.tl's dispatcher): the same replay of a held block as
// debug_trace*, written as reth's trace namespace writes it
// (revm-inspectors' ParityTraceBuilder):
//   trace_transaction [hash], trace_get [hash, [indices]], trace_block
//   [block], trace_filter [{fromBlock, toBlock, fromAddress, toAddress,
//   after, count}], trace_replayTransaction [hash, types] and
//   trace_replayBlockTransactions [block, types] (types: "trace",
//   "stateDiff", "vmTrace").
// Calls to Ethereum precompiles without value are left out (and from their
// parent's subtraces), a self-destruct adds a "suicide" trace after its
// frame's children, a 0x76 batch runs under an all-zero root, and the root's
// gasUsed is its frame's (before refunds).

@deterministic;

var rn_trTx: [u8; 24] = "trace_transaction";
var rn_trGet: [u8; 16] = "trace_get";
var rn_trBlock: [u8; 16] = "trace_block";
var rn_trFilter: [u8; 16] = "trace_filter";
var rn_trReplayTx: [u8; 32] = "trace_replayTransaction";
var rn_trReplayBlock: [u8; 32] = "trace_replayBlockTransactions";
var rk_action: [u8; 8] = "action";
var rk_callType: [u8; 16] = "callType";
var rk_init: [u8; 8] = "init";
var rk_creationMethod: [u8; 16] = "creationMethod";
var rk_subtraces: [u8; 16] = "subtraces";
var rk_traceAddress: [u8; 16] = "traceAddress";
var rk_transactionPosition: [u8; 24] = "transactionPosition";
var rk_refundAddress: [u8; 16] = "refundAddress";
var rk_trace: [u8; 8] = "trace";
var rk_stateDiff: [u8; 16] = "stateDiff";
var rk_vmTrace: [u8; 8] = "vmTrace";
var rk_fromAddress: [u8; 16] = "fromAddress";
var rk_toAddress: [u8; 16] = "toAddress";
var rk_after: [u8; 8] = "after";
var rk_count: [u8; 8] = "count";
var rk_plus: [u8; 4] = "+";
var rk_minus: [u8; 4] = "-";
var rk_star: [u8; 4] = "*";
var rt_eq: [u8; 4] = "=";
var rt_trace: [u8; 8] = "trace";
var rt_stateDiff: [u8; 16] = "stateDiff";
var rt_vmTrace: [u8; 8] = "vmTrace";
var rpt_kinds: [u8; TraceKind] = {
    TraceKind.Call => "call",
    TraceKind.StaticCall => "staticcall",
    TraceKind.DelegateCall => "delegatecall",
    TraceKind.CallCode => "callcode",
    TraceKind.Create => "create",
    TraceKind.Create2 => "create2",
    TraceKind.SelfDestruct => "suicide",
};
var rpt_types: [u8; TraceKind] = {
    TraceKind.Call => "call",
    TraceKind.StaticCall => "call",
    TraceKind.DelegateCall => "call",
    TraceKind.CallCode => "call",
    TraceKind.Create => "create",
    TraceKind.Create2 => "create",
    TraceKind.SelfDestruct => "suicide",
};
var rpt_errs: [u8; Halt] = {
    Halt.None => "",
    Halt.Revert => "Reverted",
    Halt.OutOfGas => "Out of gas",
    Halt.OpcodeNotFound => "Bad instruction",
    Halt.InvalidFE => "Bad instruction",
    Halt.StackUnderflow => "Stack underflow",
    Halt.StackOverflow => "Out of stack",
    Halt.InvalidJump => "Bad jump destination",
    Halt.StaticChange => "Mutable Call In Static Context",
    Halt.CodeSizeLimit => "Out of gas",
    Halt.StartsWithEF => "Invalid code",
    Halt.Collision => "Contract address collision",
    Halt.CallTooDeep => "Max call depth exceeded",
    Halt.OutOfFunds => "Insufficient balance for transfer",
    Halt.OutOfOffset => "Out of bounds",
    Halt.NonceOverflow => "Nonce overflow",
};
var rpt_suicide: [u8; 8] = "suicide";

const RPT_LOCAL = 1;            // write block fields (trace_transaction, trace_block, trace_filter, trace_get)
var rpt_mode: u64;              // 0 per-method replay; RPT_LOCAL
var rpt_trace: u64;             // replay types asked
var rpt_diff: u64;
var rpt_vm: u64;
var rpt_get: u64;               // trace_get: the address asked (count in rpt_getn, at rpt_geta)
var rpt_getn: u64;
var rpt_geta: [u64; 64];
var rpt_found: u64;
var rpt_addr: [u64; 1026];      // the trace address being written
var rpt_flt: u64;               // trace_filter active
var rpt_fa: u64;                // from / to address lists (20 bytes each)
var rpt_fan: u64;
var rpt_ta: u64;
var rpt_tan: u64;
var rpt_after: u64;
var rpt_count: u64;             // RS_NONE: no limit
var rpt_seen: u64;              // traces matching the filter so far
var rpt_out: u64;               // traces written
const RPT_KN = 61;              // rpt_kinds' bytes: each string and its '|'
const RPT_TN = 42;              // rpt_types'
const RPT_EN = 272;             // rpt_errs'
const RPT_LB = 5120;            // rpt_fa / rpt_ta: 256 addresses
var rpt_z: [u8; 32];            // 32 zero bytes (never written)

// A JSON number (decimal digits) at a..a+n: its value, rq_bad = 1 when it
// is not one.
@span(a, n) fn rq_num_or(a: u64, n: u64) -> u64 {
    rq_bad = 1;
    if n == 0 || n > 19 {
        return 0;
    }
    let v = 0;
    let i = 0;
    while i < n && i < 19 fuel 19 {
        let c = load8(a + i);
        if c < '0' || c > '9' {
            return 0;
        }
        if v > 1844674407370955160 {
            return 0;           // past u64 (19 digits never are)
        }
        v = v * 10 + (c - '0');
        i = i + 1;
    }
    rq_bad = 0;
    return v;
}

@total fn rpt_init() -> u64 {
    if rpt_fa == 0 {
        rpt_fa = nd_alloc(RPT_LB);
        rpt_ta = nd_alloc(RPT_LB);
    }
    return 0;
}

// 1 when frame f is a call parity leaves out: an Ethereum precompile called
// without value.
fn rpt_excluded(f: u64) -> u64 {
    if tr_fw(f, TRF_PRE / 8) == 0 || hd_iszero(trf_fb(f, TRF_TO, 18), 18) == 0 {
        return 0;
    }
    return hd_iszero(trf_fb(f, TRF_VAL, 32), 32);
}

// Subtraces of frame f: children parity keeps (plus a self-destruct).
fn rpt_subtraces(f: u64) -> u64 {
    let n = 0;
    let c = tr_fw(f, TRF_FIRST / 8);
    let t = 0;
    while c != 0 && t < TR_MAXF fuel TR_MAXF {
        if rpt_excluded(c - 1) == 0 {
            n = wadd(n, 1);
        }
        c = tr_fw(c - 1, TRF_NEXT / 8);
        t = t + 1;
    }
    if tr_fw(f, TRF_SD / 8) == 1 {
        n = wadd(n, 1);
    }
    return n;
}

// The addresses of a trace_filter match (from, to).
@span(list, RPT_LB, a, 20) fn rpt_in(list: u64, n: u64, a: u64) -> u64 {
    if n == 0 {
        return 1;
    }
    let i = 0;
    while i < n && i < 256 fuel 256 {
        if mem_eq(list + 20 * i, a, 20) == 1 {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// 1 when the trace about to be written is wanted (trace_get's address,
// trace_filter's addresses and window); counts it.
@span(from, 20, to, 20) fn rpt_want(depth: u64, from: u64, to: u64) -> u64 {
    if rpt_get == 1 {
        if depth != rpt_getn || rpt_found == 1 {
            return 0;
        }
        let i = 0;
        while i < depth && i < 64 fuel 64 {
            if rpt_addr[i] != rpt_geta[i] {
                return 0;
            }
            i = i + 1;
        }
        rpt_found = 1;
        return 1;
    }
    if rpt_flt == 1 {
        if rpt_fa == 0 || rpt_ta == 0 {
            return 0;
        }
        if rpt_in(rpt_fa, rpt_fan, from) == 0 {
            return 0;
        }
        if rpt_ta == 0 || rpt_in(rpt_ta, rpt_tan, to) == 0 {
            return 0;
        }
        if rpt_seen < 18446744073709551615 {
            rpt_seen = rpt_seen + 1;
        }
        if rpt_seen <= rpt_after {
            return 0;
        }
        if rpt_count != RS_NONE && rpt_out >= rpt_count {
            return 0;
        }
    }
    if rpt_out < 18446744073709551615 {
        rpt_out = rpt_out + 1;
    }
    return 1;
}

fn rpt_trace_address(depth: u64) -> u64 {
    rj_key(rk_traceAddress);
    rj_arr();
    let i = 0;
    while i < depth && i < 1026 fuel 1026 {
        rj_num(rpt_addr[i]);
        i = i + 1;
    }
    return rj_end_arr();
}

@total fn rpt_local() -> u64 {
    if rpt_mode != RPT_LOCAL {
        return 0;
    }
    rj_key(rk_blockHash);
    rj_hex(rpc_hdr() + 32, 32);
    rj_key(rk_blockNumber);
    rj_num(load64(rpc_hdr()));
    return 0;
}

fn rpt_local_tx() -> u64 {
    if rpt_mode != RPT_LOCAL {
        return 0;
    }
    rj_key(rk_transactionHash);
    rj_hex(rpc_txe(trp_k) + 32, 32);
    rj_key(rk_transactionPosition);
    rj_num(trp_k);
    return 0;
}

// Writes frame f's trace (at trace address rpt_addr[0..depth)) and its
// descendants', in reth's order.
@rec(TRF_DEP) fn rpt_frame(dep: u64, f: u64, depth: u64) -> u64 {
    if dep == 0 || depth > 1025 {
        return 0;
    }
    let kind = TraceKind(tr_fw(f, TRF_KIND / 8));
    let st = EvStatus(tr_fw(f, TRF_ST / 8));
    let zero_root = f == 0 && tr_batch == 1;
    let create = kind == TraceKind.Create || kind == TraceKind.Create2;
    let rev = st == EvStatus.Revert;
    let err = st != EvStatus.Ok && zero_root == 0;
    let want = 0;
    if zero_root {
        want = rpt_want(depth, bufaddr(rpt_z), bufaddr(rpt_z));
    } else {
        want = rpt_want(depth, trf_fb(f, TRF_FROM, 20), trf_fb(f, TRF_TO, 20));
    }
    if want == 1 {
        // field order: a replay's (TransactionTrace) puts the type first; a
        // localized trace's own serializer writes action, blockHash,
        // blockNumber, error, result, subtraces, traceAddress,
        // transactionHash, transactionPosition, type
        rj_obj();
        if rpt_mode != RPT_LOCAL {
            rj_key(rk_type);
            trs_nth(bufaddr(rpt_types), RPT_TN, kind);
        }
        rj_key(rk_action);
        rj_obj();
        rj_key(rk_from);
        if zero_root {
            rj_hex(bufaddr(rpt_z), 20);
        } else {
            rj_hex(trf_fb(f, TRF_FROM, 20), 20);
        }
        if create == 0 {
            rj_key(rk_callType);
            if zero_root {
                trs_nth(bufaddr(rpt_kinds), RPT_KN, 0);
            } else {
                trs_nth(bufaddr(rpt_kinds), RPT_KN, kind);
            }
        }
        rj_key(rk_gas);
        if zero_root {
            rj_qty(0);
        } else {
            rj_qty(tr_fw(f, TRF_GAS / 8));
        }
        if create {
            rj_key(rk_init);
        } else {
            rj_key(rk_input);
        }
        trf_heap_hex(tr_fw(f, TRF_IN / 8), tr_fw(f, TRF_INN / 8));
        if create == 0 {
            rj_key(rk_to);
            if zero_root {
                rj_hex(bufaddr(rpt_z), 20);
            } else {
                rj_hex(trf_fb(f, TRF_TO, 20), 20);
            }
        }
        rj_key(rk_value);
        rj_qty_be(trf_fb(f, TRF_VAL, 32), 32);
        if create {
            rj_key(rk_creationMethod);
            trs_nth(bufaddr(rpt_kinds), RPT_KN, kind);
        }
        rj_end_obj();
        rpt_local();
        if err {
            rj_key(rk_error2);
            trs_nth(bufaddr(rpt_errs), RPT_EN, tr_fw(f, TRF_HALT / 8));
        }
        if err == 0 || rev {
            rj_key(rk_result);
            rj_obj();
            let used = trf_used(f);
            if zero_root {
                used = 0;
            }
            if create && rev == 0 {
                rj_key(rk_address);
                rj_hex(trf_fb(f, TRF_TO, 20), 20);
                rj_key(rk_tcode);
                trf_heap_hex(tr_fw(f, TRF_OUT / 8), tr_fw(f, TRF_OUTN / 8));
                rj_key(rk_gasUsed);
                rj_qty(used);
            } else {
                rj_key(rk_gasUsed);
                rj_qty(used);
                rj_key(rk_output);
                trf_heap_hex(tr_fw(f, TRF_OUT / 8), tr_fw(f, TRF_OUTN / 8));
            }
            rj_end_obj();
        } else {
            rj_key(rk_result);
            rj_null();
        }
        rj_key(rk_subtraces);
        rj_num(rpt_subtraces(f));
        rpt_trace_address(depth);
        rpt_local_tx();
        if rpt_mode == RPT_LOCAL {
            rj_key(rk_type);
            trs_nth(bufaddr(rpt_types), RPT_TN, kind);
        }
        rj_end_obj();
    }
    let k = 0;
    let c = tr_fw(f, TRF_FIRST / 8);
    let t = 0;
    while c != 0 && t < TR_MAXF fuel TR_MAXF {
        if rpt_excluded(c - 1) == 0 {
            if depth < 1024 {
                rpt_addr[depth] = k;
            }
            rpt_frame(dep - 1, c - 1, depth + 1);
            if k < TR_MAXF {
                k = k + 1;
            }
        }
        c = tr_fw(c - 1, TRF_NEXT / 8);
        t = t + 1;
    }
    if tr_fw(f, TRF_SD / 8) == 1 {
        rpt_addr[depth] = k;
        let so = TRF_TO;
        if kind == TraceKind.DelegateCall || kind == TraceKind.CallCode {
            so = TRF_FROM;
        }
        let self = trf_fb(f, so, 20);
        if rpt_want(depth + 1, self, trf_fb(f, TRF_SDTO, 20)) == 1 {
            rj_obj();
            if rpt_mode != RPT_LOCAL {
                rj_key(rk_type);
                rj_strz(rpt_suicide);
            }
            rj_key(rk_action);
            rj_obj();
            rj_key(rk_address);
            rj_hex(self, 20);
            rj_key(rk_balance);
            rj_qty_be(trf_fb(f, TRF_SDVAL, 32), 32);
            rj_key(rk_refundAddress);
            rj_hex(trf_fb(f, TRF_SDTO, 20), 20);
            rj_end_obj();
            rpt_local();
            rj_key(rk_result);
            rj_null();
            rj_key(rk_subtraces);
            rj_num(0);
            rpt_trace_address(depth + 1);
            rpt_local_tx();
            if rpt_mode == RPT_LOCAL {
                rj_key(rk_type);
                rj_strz(rpt_suicide);
            }
            rj_end_obj();
        }
    }
    return 0;
}

// The flat traces of the traced tx (into an open array).
fn rpt_traces() -> u64 {
    if tr_nf == 0 {
        return 0;
    }
    return rpt_frame(TRF_DEP, 0, 0);
}

// ---- stateDiff -----------------------------------------------------------------------

@total fn rpt_delta1(key: u64) -> u64 {
    rj_obj();
    rj_key(key);
    return 0;
}

fn rpt_state_diff() -> u64 {
    let n = trf_accounts();
    rj_obj();
    let i = 0;
    while i < n && i < TR_MAXA fuel TR_MAXA {
        let j = trp_ix[i];
        let existed = tr_ar(j, 19) & 1;
        let dead = (tr_ar(j, 19) >> 1) & 1;
        let created = (tr_ar(j, 18) >> 2) & 1;
        let pn = tr_ar(j, 12);
        let qn = tr_ar(j, 13);
        let post_empty = qn == 0 && w_is_zero(trf_ab(j, 64, 32)) == 1 && tr_ar(j, 17) == 0;
        let same_code = trf_same_code(j);
        let m = trf_slots(j, 1);
        let show = 1;
        let born = existed == 0 && (created == 1 || post_empty == 0);
        if dead == 1 && existed == 0 {
            show = 0;
        }
        if dead == 0 && born == 0 && m == 0 && w_eq(trf_ab(j, 32, 32), trf_ab(j, 64, 32)) == 1 && pn == qn && same_code == 1 {
            show = 0;
        }
        if show == 1 {
            trf_addr_key(trf_aaddr(j));
            rj_obj();
            if dead == 1 {
                rj_key(rk_balance); rpt_delta1(rk_minus); trf_bal(trf_ab(j, 32, 32)); rj_end_obj();
                rj_key(rk_tcode); rpt_delta1(rk_minus); trf_code_hex(j, 14); rj_end_obj();
                rj_key(rk_nonce); rpt_delta1(rk_minus); rj_qty(pn); rj_end_obj();
                rj_key(rk_storage); rj_obj(); rj_end_obj();
            } else if born == 1 {
                rj_key(rk_balance); rpt_delta1(rk_plus); trf_bal(trf_ab(j, 64, 32)); rj_end_obj();
                rj_key(rk_tcode); rpt_delta1(rk_plus); trf_code_hex(j, 16); rj_end_obj();
                rj_key(rk_nonce); rpt_delta1(rk_plus); rj_qty(qn); rj_end_obj();
                rj_key(rk_storage);
                rj_obj();
                let q = 0;
                while q < m && q < TR_MAXS fuel TR_MAXS {
                    let s = trp_ix2[q];
                    trf_word_key(trf_sb(s, 8, 32));
                    rpt_delta1(rk_plus);
                    trf_word(trf_sb(s, 72, 32));
                    rj_end_obj();
                    q = q + 1;
                }
                rj_end_obj();
            } else {
                rj_key(rk_balance);
                if w_eq(trf_ab(j, 32, 32), trf_ab(j, 64, 32)) == 1 {
                    rj_strz(rt_eq);
                } else {
                    rpt_delta1(rk_star);
                    rj_obj();
                    rj_key(rk_from); trf_bal(trf_ab(j, 32, 32));
                    rj_key(rk_to); trf_bal(trf_ab(j, 64, 32));
                    rj_end_obj();
                    rj_end_obj();
                }
                rj_key(rk_tcode);
                if same_code == 1 {
                    rj_strz(rt_eq);
                } else {
                    rpt_delta1(rk_star);
                    rj_obj();
                    rj_key(rk_from); trf_code_hex(j, 14);
                    rj_key(rk_to); trf_code_hex(j, 16);
                    rj_end_obj();
                    rj_end_obj();
                }
                rj_key(rk_nonce);
                if pn == qn {
                    rj_strz(rt_eq);
                } else {
                    rpt_delta1(rk_star);
                    rj_obj();
                    rj_key(rk_from); rj_qty(pn);
                    rj_key(rk_to); rj_qty(qn);
                    rj_end_obj();
                    rj_end_obj();
                }
                rj_key(rk_storage);
                rj_obj();
                let q = 0;
                while q < m && q < TR_MAXS fuel TR_MAXS {
                    let s = trp_ix2[q];
                    trf_word_key(trf_sb(s, 8, 32));
                    rpt_delta1(rk_star);
                    rj_obj();
                    rj_key(rk_from); trf_word(trf_sb(s, 40, 32));
                    rj_key(rk_to); trf_word(trf_sb(s, 72, 32));
                    rj_end_obj();
                    rj_end_obj();
                    q = q + 1;
                }
                rj_end_obj();
            }
            rj_end_obj();
        }
        i = i + 1;
    }
    return rj_end_obj();
}

// One tx's replay result {output, stateDiff, trace, vmTrace} (and
// transactionHash for a block).
fn rpt_replay_result(block: u64) -> u64 {
    rj_obj();
    rj_key(rk_output);
    trl_init();
    trl_return_value();
    rj_key(rk_stateDiff);
    if rpt_diff == 1 && tr_nf > 0 {
        rpt_state_diff();
    } else {
        rj_null();
    }
    rj_key(rk_trace);
    rj_arr();
    if rpt_trace == 1 {
        rpt_traces();
    }
    rj_end_arr();
    rj_key(rk_vmTrace);
    if rpt_vm == 1 {
        rpt_vm_root();
    } else {
        rj_null();
    }
    if trp_e != 0 {
        rj_key(rk_transactionHash);  // not for trace_call (node/rpc_trace_call.tl)
        rj_hex(rpc_txe(trp_k) + 32, 32);
    }
    return rj_end_obj();
}

// ---- vmTrace -------------------------------------------------------------------------
// The struct log steps (exec/trace.tl, with tr_st_vm) of each frame as
// revm-inspectors' make_vm_trace nests them: {code, ops: [{cost, ex: {used,
// push, mem, store} (null for a halting step), pc, sub (the frame a call or
// create step entered), op}]}. Steps rejected before they ran (undefined
// opcode, INVALID, stack under/overflow) and the implicit STOP past the end
// of the code are left out; a 0x76 batch's root has no steps.

var rk_ops: [u8; 4] = "ops";
var rk_cost: [u8; 8] = "cost";
var rk_ex: [u8; 4] = "ex";
var rk_used: [u8; 8] = "used";
var rk_push: [u8; 8] = "push";
var rk_mem: [u8; 4] = "mem";
var rk_off: [u8; 4] = "off";
var rk_store: [u8; 8] = "store";
var rk_key2: [u8; 4] = "key";
var rk_val: [u8; 4] = "val";
var rk_sub: [u8; 4] = "sub";

// Each frame's steps as a chain and each call step's child frame, built in
// one pass, so writing a frame walks its own steps only.
var rpt_vm_next: [u64; TR_MAXST];   // per step: the next step of its frame + 1
var rpt_vm_kid: [u64; TR_MAXST];    // per step: the frame its call entered + 1
var rpt_vm_first: [u64; TR_MAXF];   // per frame: its first step + 1
var rpt_vm_last: [u64; TR_MAXF];    // per frame: its last step + 1

fn rpt_vm_index() -> u64 {
    let f = 0;
    while f < tr_nf && f < TR_MAXF fuel TR_MAXF {
        rpt_vm_first[f] = 0;
        rpt_vm_last[f] = 0;
        f = f + 1;
    }
    let i = 0;
    while i < tr_nst && i < TR_MAXST fuel TR_MAXST {
        rpt_vm_next[i] = 0;
        rpt_vm_kid[i] = 0;
        let g = tr_s2(i, 13);
        if g != 0 && g <= TR_MAXF {
            let l = rpt_vm_last[g - 1];
            if l == 0 {
                rpt_vm_first[g - 1] = i + 1;
            } else if l <= TR_MAXST {
                rpt_vm_next[l - 1] = i + 1;
            }
            rpt_vm_last[g - 1] = i + 1;
        }
        i = i + 1;
    }
    let c = 1;
    while c < tr_nf && c < TR_MAXF fuel TR_MAXF {
        let s = tr_fw(c, TRF_CSTEP / 8);
        if s != 0 && s <= tr_nst && s <= TR_MAXST && rpt_vm_kid[s - 1] == 0 {
            rpt_vm_kid[s - 1] = c + 1;
        }
        c = c + 1;
    }
    return 0;
}

fn rpt_vm_root() -> u64 {
    if tr_nf == 0 || tr_batch == 1 {
        rj_obj();
        rj_key(rk_tcode);
        rj_hex(bufaddr(rpt_z), 0);
        rj_key(rk_ops);
        rj_arr();
        rj_end_arr();
        return rj_end_obj();
    }
    rpt_vm_index();
    return rpt_vm_frame(TRF_DEP, 0, 0);
}

// The frame child of f whose call step is step s, or TR_MAXF.
fn rpt_vm_child(f: u64, s: u64) -> u64 {
    if s >= TR_MAXST || f >= TR_MAXF {
        return TR_MAXF;
    }
    let c = rpt_vm_kid[s];
    if c == 0 || tr_fw(c - 1, TRF_PARENT / 8) != f + 1 {
        return TR_MAXF;
    }
    return c - 1;
}

@rec(TRF_DEP) fn rpt_vm_frame(dep: u64, f: u64, from: u64) -> u64 {
    if dep == 0 || f >= TR_MAXF {
        return rj_null();
    }
    trl_init();
    let clen = tr_fw(f, TRF_CODE_LEN / 8);
    rj_obj();
    rj_key(rk_tcode);
    trf_heap_hex(tr_fw(f, TRF_CODE_OFF / 8), clen);
    rj_key(rk_ops);
    rj_arr();
    let q = rpt_vm_first[f];
    let t = 0;
    while q != 0 && q <= TR_MAXST && t < TR_MAXST fuel TR_MAXST {
        let i = q - 1;
        q = rpt_vm_next[i];
        t = t + 1;
        if i >= from {
            let op = tr_s1(i, 1);
            let h = trl_halt(i);
            let rejected = h == Halt.OpcodeNotFound || h == Halt.InvalidFE || h == Halt.StackUnderflow || h == Halt.StackOverflow || tr_s1(i, 0) >= clen;
            if rejected == 0 {
                rj_obj();
                rj_key(rk_cost);
                if h == Halt.OutOfGas {
                    rj_num(tr_s1(i, 2));
                } else {
                    rj_num(tr_s1(i, 3));
                }
                rj_key(rk_ex);
                if h != Halt.None {
                    rj_null();
                } else {
                    rj_obj();
                    rj_key(rk_used);
                    rj_num(tr_s2(i, 18));
                    rj_key(rk_push);
                    rj_arr();
                    let po = tr_s2(i, 16);
                    let pn = tr_s2(i, 17);
                    if po > TR_HEAP {
                        rt_fatal(99);
                        return 0;
                    }
                    let k = 0;
                    while k < pn && k < 1025 fuel 1025 {
                        trl_word_qty(trl_heap(po + 32 * k, 32));
                        k = k + 1;
                    }
                    rj_end_arr();
                    rj_key(rk_mem);
                    if tr_s2(i, 15) != TRS_NONE {
                        rj_obj();
                        rj_key(rk_off);
                        rj_num(tr_s2(i, 14));
                        rj_key(rk_data2);
                        rpt_vm_mem(i);
                        rj_end_obj();
                    } else {
                        rj_null();
                    }
                    rj_key(rk_store);
                    if op == 0x55 {
                        rj_obj();
                        rj_key(rk_key2);
                        rj_qty_be(trl_s2b(i, 8, 32), 32);
                        rj_key(rk_val);
                        rj_qty_be(trl_s2b(i, 40, 32), 32);
                        rj_end_obj();
                    } else {
                        rj_null();
                    }
                    rj_end_obj();
                }
                rj_key(rk_pc);
                rj_num(tr_s1(i, 0));
                rj_key(rk_sub);
                let c = TR_MAXF;
                if h == Halt.None && (op == 0xf0 || op == 0xf1 || op == 0xf2 || op == 0xf4 || op == 0xf5 || op == 0xfa) {
                    c = rpt_vm_child(f, i);
                    if c != TR_MAXF {
                        let ch = tr_fw(c, TRF_HALT / 8);
                        if ch == Halt.OutOfFunds || ch == Halt.CallTooDeep {
                            c = TR_MAXF;     // refused before its frame: no sub
                        }
                    }
                }
                if c == TR_MAXF {
                    rj_null();
                } else {
                    rpt_vm_frame(dep - 1, c, i + 1);
                }
                rj_key(rk_op);
                trl_opname(op);
                rj_end_obj();
            }
        }
    }
    rj_end_arr();
    return rj_end_obj();
}

// The bytes step i wrote, zero past the memory it had then.
fn rpt_vm_mem(i: u64) -> u64 {
    let n = tr_s2(i, 15);
    let have = tr_s2(i, 20);
    if have > TR_HEAP {
        rt_fatal(99);
        return 0;
    }
    // tr_bytes copied only what memory held: the rest reads as zero
    let p = trl_heap(tr_s2(i, 19), have);
    rj_pre();
    rj_b('"');
    rj_b('0');
    rj_b('x');
    let k = 0;
    while k < n && k < 268435456 fuel 268435456 {
        let b = 0;
        if k < have {
            b = load8(p + k);
        }
        rj_nib(b >> 4);
        rj_nib(b & 15);
        k = k + 1;
    }
    rj_b('"');
    return 0;
}

// ---- methods ---------------------------------------------------------------------------

// The trace types of param i: 0 ok, 1 malformed.
fn rpt_types_parse(i: u64) -> u64 {
    rpt_trace = 0;
    rpt_diff = 0;
    rpt_vm = 0;
    if i >= rpc_np || i >= 64 {
        return 1;
    }
    let n = rpc_pl[i];
    if n == 0 {
        return 1;
    }
    let o = rq_param(i, n);
    if load8(o) != '[' {
        return 1;
    }
    let c = rq_elems(o, n);
    if c == 4294967295 || c > 8 {
        return 1;
    }
    let k = 0;
    while k < c && k < 8 fuel 8 {
        let en = rq_en[k];
        if en > 268435456 {
            return 1;
        }
        let a = rq_elem(k, en);
        if rq_is_str(a, en, rt_trace) == 1 {
            rpt_trace = 1;
        } else if rq_is_str(a, en, rt_stateDiff) == 1 {
            rpt_diff = 1;
        } else if rq_is_str(a, en, rt_vmTrace) == 1 {
            rpt_vm = 1;
        } else {
            return 1;
        }
        k = k + 1;
    }
    return 0;
}

@total fn rpt_reset() -> u64 {
    rpt_init();
    rpt_mode = RPT_LOCAL;
    rpt_get = 0;
    rpt_found = 0;
    rpt_flt = 0;
    rpt_count = RS_NONE;
    rpt_after = 0;
    rpt_seen = 0;
    rpt_out = 0;
    trq_t = Tracer.Parity;
    return 0;
}

// trace_get's indices (param 1) into rpt_geta: 0, or 1 when malformed.
fn rpt_get_parse() -> u64 {
    if rpc_np < 2 {
        return 1;
    }
    let n = rpc_pl[1];
    if n == 0 {
        return 1;
    }
    let o = rq_param(1, n);
    if load8(o) != '[' {
        return 1;
    }
    let c = rq_elems(o, n);
    if c == 4294967295 || c > 64 {
        return 1;
    }
    let k = 0;
    while k < c && k < 64 fuel 64 {
        let en = rq_en[k];
        if en > 268435456 {
            return 1;
        }
        let a = rq_elem(k, en);
        let v = rq_qty(a, en);
        if rq_bad == 1 {
            v = rq_num_or(a, en);
            if rq_bad == 1 {
                return 1;
            }
        }
        rpt_geta[k] = v;
        k = k + 1;
    }
    rpt_get = 1;
    rpt_getn = c;
    return 0;
}

// trace_transaction / trace_get / trace_replayTransaction: replays tx hash's
// block through it. mode: 0 traces, 1 get, 2 replay.
fn m_ptrace_tx(mode: u64) -> u64 {
    if rpc_np < 1 {
        return rpc_inv();
    }
    let n0 = rpc_pl[0];
    if rs_tmp == 0 || n0 > 268435456 {
        return rpc_inv();
    }
    if rq_hex(rq_param(0, n0), n0, rs_tmp, 32) != 32 {
        return rpc_inv();
    }
    rpt_reset();
    if mode == 1 {
        if rpt_get_parse() != 0 {
            return rpc_inv();
        }
    }
    if mode == 2 {
        rpt_mode = 0;
        if rpt_types_parse(1) != 0 {
            return rpc_inv();
        }
    }
    if rs_tmp == 0 {
        return rpc_inv();
    }
    let s = rs_tx_by_hash(rs_tmp);
    if s == RS_NONE {
        return rj_null();
    }
    let k = rs_found_idx;
    rs_pool_mark();
    if rpc_open(s) == 0 {
        rs_pool_release();
        return rj_null();
    }
    trp_pmode = mode;
    let mark = rj_n;
    if mode == 0 {
        rj_arr();
    }
    let r = trp_run(s, k, k, 0);
    if r == 0 && mode == 0 {
        rj_end_arr();
    }
    if r == 0 && mode == 1 && rpt_found == 0 {
        rj_n = mark;
        rj_need = 0;
        rj_afterkey = 1;
        rj_null();
    }
    rs_pool_release();
    return r;
}

var trp_pmode: u64;             // what trf_result writes per traced tx (m_ptrace_*)

// The parity result of the traced tx (trf_result's Tracer.Parity case).
fn trf_parity() -> u64 {
    if trp_pmode == 2 {
        return rpt_replay_result(0);
    }
    if trp_pmode == 3 {
        return rpt_replay_result(1);
    }
    return rpt_traces();
}

// trace_block / trace_replayBlockTransactions / trace_filter's blocks.
fn m_ptrace_block(mode: u64) -> u64 {
    if rpc_np < 1 {
        return rpc_inv();
    }
    rpt_reset();
    if mode == 3 {
        rpt_mode = 0;
        if rpt_types_parse(1) != 0 {
            return rpc_inv();
        }
    }
    let n0 = rpc_pl[0];
    if n0 > 268435456 {
        return rpc_inv();
    }
    let s = rpc_sel_tag(rq_param(0, n0), n0);
    if rpc_bad == 1 {
        return rpc_inv();
    }
    if s == RS_NONE {
        return rpt_block_nf(0);
    }
    rs_pool_mark();
    if rpc_open(s) == 0 {
        rs_pool_release();
        return rpt_block_nf(0);
    }
    trp_pmode = mode;
    rj_arr();
    let r = 0;
    if load64(rpc_hdr()) != 0 {
        r = trp_run(s, RS_NONE - 1, RS_NONE, 2);
    }
    if r == 0 {
        rj_end_arr();
    }
    rs_pool_release();
    return r;
}

// "block not found: <param>" (-32001, reth's trace namespace)
var rm_bnf: [u8; 24] = "block not found: ";
fn rpt_block_nf(i: u64) -> u64 {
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
    while j < 17 fuel 17 {
        store8(b + j, rm_bnf[j]);
        j = j + 1;
    }
    let q = 0;
    while q < m && q < 200 fuel 200 {
        let x = st + q;
        if x < n {
            store8(b + 17 + q, load8(p + x));
        }
        q = q + 1;
    }
    return rpc_fail_buf(1, 32001, b, 17 + q);
}

// The address list of key k of the filter o[0..n] into list (256 at most):
// its count, 0 when absent or null, RS_NONE when malformed.
@span(o, n, list, RPT_LB) fn rpt_addr_list(o: u64, n: u64, k: u64, list: u64) -> u64 {
    if rq_get(o, n, k) == 0 {
        return 0;
    }
    let vo = rq_voff;
    let vn = rq_vn;
    let v = mem_sl(o, n, vo, vn);
    if vn == 0 {
        return RS_NONE;
    }
    if vn == 4 && load8(v) == 'n' {
        return 0;
    }
    if load8(v) != '[' {
        return RS_NONE;
    }
    let c = rq_elems(v, vn);
    if c == 4294967295 || c > 64 {
        return RS_NONE;             // (rq_elems finds 64 at most)
    }
    let i = 0;
    while i < c && i < 64 fuel 64 {
        let en = rq_en[i];
        if en > 268435456 {
            return RS_NONE;
        }
        if rq_hex(rq_elem(i, en), en, list + 20 * i, 20) != 20 {
            return RS_NONE;
        }
        i = i + 1;
    }
    return c;
}

var rk_fromBlock2: [u8; 16] = "fromBlock";
var rm_range100: [u8; 56] = "Block range too large; currently limited to 100 blocks";
var rk_toBlock2: [u8; 8] = "toBlock";

// Key k of the filter o[0..n] as a quantity or decimal number (rq_bad set),
// def when absent.
@span(o, n) fn rpt_filter_num(o: u64, n: u64, k: u64, def: u64) -> u64 {
    if rq_get(o, n, k) != 1 {
        return def;
    }
    let vo = rq_voff;
    let vn = rq_vn;
    if vn > 268435456 {
        rq_bad = 1;
        return 0;
    }
    let v = mem_sl(o, n, vo, vn);
    let x = rq_qty(v, vn);
    if rq_bad == 1 {
        x = rq_num_or(v, vn);
    }
    return x;
}

// Key k of the filter o[0..n] as a block (rpc_sel_tag: rpc_sel_num, rpc_bad
// set): 1 when present.
@span(o, n) fn rpt_filter_block(o: u64, n: u64, k: u64) -> u64 {
    if rq_get(o, n, k) != 1 {
        return 0;
    }
    let vo = rq_voff;
    let vn = rq_vn;
    if vn > 268435456 {
        rpc_bad = 1;
        return 1;
    }
    rpc_sel_tag(mem_sl(o, n, vo, vn), vn);
    return 1;
}

fn m_ptrace_filter() -> u64 {
    if rpc_np < 1 {
        return rpc_inv();
    }
    let n = rpc_pl[0];
    if n == 0 {
        return rpc_inv();
    }
    let o = rq_param(0, n);
    if load8(o) != '{' {
        return rpc_inv();
    }
    rpt_reset();
    rpt_flt = 1;
    if rpt_fa == 0 {
        return rpc_inv();
    }
    rpt_fan = rpt_addr_list(o, n, rk_fromAddress, rpt_fa);
    if rpt_ta == 0 {
        return rpc_inv();
    }
    rpt_tan = rpt_addr_list(o, n, rk_toAddress, rpt_ta);
    if rpt_fan == RS_NONE || rpt_tan == RS_NONE {
        return rpc_inv();
    }
    rpt_after = rpt_filter_num(o, n, rk_after, 0);
    rpt_count = rpt_filter_num(o, n, rk_count, RS_NONE);
    let from = 0;
    let to = rs_head;
    if rpt_filter_block(o, n, rk_fromBlock2) == 1 {
        if rpc_bad == 1 { return rpc_inv(); }
        from = rpc_sel_num;
    }
    if rpt_filter_block(o, n, rk_toBlock2) == 1 {
        if rpc_bad == 1 { return rpc_inv(); }
        to = rpc_sel_num;
    }
    let cnt = 0;
    if to >= from {
        let d = to - from;
        if d > 100 {
            return rpc_fail(1, 32602, rm_range100, 56);
        }
        cnt = d + 1;
    }
    trp_pmode = 0;
    rj_arr();
    let t = 0;
    while t < cnt && t < 101 fuel 101 {
        let b = wadd(from, t);
        let s = rs_slot(b);
        if s != RS_NONE && b != 0 {
            rs_pool_mark();
            if rpc_open(s) == 1 {
                let r = trp_run(s, RS_NONE - 1, RS_NONE, 2);
                if r != 0 {
                    rs_pool_release();
                    return r;
                }
            }
            rs_pool_release();
        }
        t = t + 1;
    }
    return rj_end_arr();
}

@span(m, mn) @pre(mn <= 65536) fn rpc_ptrace_dispatch(m: u64, mn: u64) -> u64 {
    if rq_eq(m, mn, rn_trTx) == 1 { rpc_extra_ret = m_ptrace_tx(0); return 1; }
    if rq_eq(m, mn, rn_trGet) == 1 { rpc_extra_ret = m_ptrace_tx(1); return 1; }
    if rq_eq(m, mn, rn_trReplayTx) == 1 { rpc_extra_ret = m_ptrace_tx(2); return 1; }
    if rq_eq(m, mn, rn_trBlock) == 1 { rpc_extra_ret = m_ptrace_block(0); return 1; }
    if rq_eq(m, mn, rn_trReplayBlock) == 1 { rpc_extra_ret = m_ptrace_block(3); return 1; }
    if rq_eq(m, mn, rn_trFilter) == 1 { rpc_extra_ret = m_ptrace_filter(); return 1; }
    return 0;
}
