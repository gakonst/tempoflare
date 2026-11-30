// Block import driver (built from rt.tl node/hex.tl crypto/keccak.tl
// node/rlp.tl node/codec.tl node/tempo.tl node/vectors.tl node/iface.tl,
// then tl-store's store/keccak.tl
// store/rlp.tl store/mpt.tl store/trie_iface.tl (real ordered-list roots),
// then node/import.tl drivers/node_import.tl). Reads the vectors of
// node/fetch.sh on stdin (B <number> <hash> <ntx> / T <tx hash> / R <raw block hex>, and
// optionally C <chain id> first; mainnet 4217 by default; P prints the fork
// schedule in force), runs each block
// through the import pipeline in order, and prints per-stage counts:
//
//   decoded      the block decodes with the typed codec
//   hash_ok      keccak(rlp(header)) equals the RPC's block hash
//   header_valid TempoConsensus::validate_header checks pass
//   linked       validate_header_against_parent passes against the previous
//                block (the first block has no parent and is not counted)
//   body_valid   ommers, transactions and withdrawals roots vs the header
//   tx_root      blocks whose transactions root was actually verified
//   senders, executed, matched   imp_execute stages (0 while stubs)
//
// then mutation canaries: copies of headers with one field broken that the
// checks must reject with the expected code.

var n_blocks: u64;
var n_decoded: u64;
var n_hash_ok: u64;
var n_hdr_ok: u64;
var n_with_parent: u64;
var n_linked: u64;
var n_body_ok: u64;
var n_txroot: u64;
var n_senders: u64;
var n_exec: u64;
var n_gas_ok: u64;
var n_rcpt_ok: u64;
var n_exec_tx: u64;
// Input scratch (global arrays in place of vectors.tl's arena pointers):
// the raw block, its expected hash, A/S/G line operands and the code or
// value bytes of A/S/W lines.
const NI_PC = 1048576;
const NI_GX = 65536;
var ni_raw: [u8; RAW_CAP];
var ni_bh: [u8; 64];
var ni_tmp: [u8; 64];
var ni_tx: [u8; 32];     // a T line's tx hash (read and dropped)
var pa: [u8; 64];
var pb: [u8; 64];
var pc: [u8; NI_PC];
var n_matched: u64;
var n_txs: u64;
var n_genesis: u64;
var n_genesis_root: u64;
var n_unlinked: u64;
var g_extra: [u8; NI_GX];
var g_bad: u64;     // block 0 failed its genesis checks: nothing links to it
var n_unavail: [u64; 8];
@capacity(CANARY_BLOCKS, drop) var n_canary_blocks: u64;
const CANARY_BLOCKS = 100;
const N_CANARY = 14;
var c_tried: [u64; N_CANARY];
var c_ok: [u64; N_CANARY];
var c_expect: [u64; N_CANARY];

// Result code k's name (import.tl E_* order; 0 = ok).
var clbl: [u8; 512] = "ok millis shared_gas general_gas extra gas_used gas_limit_max base_fee_missing difficulty nonce ommers_hash wd_root_missing blob_fields parent_hash number gas_limit_delta gas_limit_min base_fee excess_blob timestamp ommers_body tx_root wd_root tx_invalid gas_sum receipts_root bloom state_root sender system_tx subblock_tx genesis genesis_state incentive_gas dkg_outcome beneficiary tx_gas_limit ";
var wl: [u8; 384] = "blocks decoded hash_ok header_valid linked body_valid tx_root senders executed matched txs reject decode_fail hash_mismatch unavailable sender state exec trie state_root canary tried rejected with_parent gas_ok receipts_ok exec_with_txs genesis genesis_root unlinked cap_full truncated ";

var ll: [u8; 256] = "lanes payment non_payment system np_gas_max incentive_blocks lane_canary hf np_gas at_budget below_budget classify txs payment_v1 payment_v2 payment_v3 dkg_checked gas_limit_canary need floor at_need below_need ";

// Word k of clbl (which = 0), wl (which = 1) or ll (which = 2).
// Past the table it reads ' ' (every word ends inside it).
fn wch(which: u64, i: u64) -> u64 {
    if which == 0 {
        if i >= 512 {
            return ' ';
        }
        return clbl[i];
    }
    if which == 2 {
        if i >= 256 {
            return ' ';
        }
        return ll[i];
    }
    if i >= 384 {
        return ' ';
    }
    return wl[i];
}

// Pool slot i's value and length, set (an index past the pool halts as
// pv[i] / pl[i] did).
fn ni_set_v(i: u64, v: u64) -> u64 {
    if i >= POOL { exit(99); }
    pv[i] = v;
    return 0;
}
fn ni_set_l(i: u64, v: u64) -> u64 {
    if i >= POOL { exit(99); }
    pl[i] = v;
    return 0;
}

// Flips bit 0 of byte i of slot f's span.
fn ni_flip(f: u64, i: u64) -> u64 {
    let n = pool_l(f);
    if i >= n { exit(99); }
    let p = pool_span(f, n);
    mem_st8(p, n, i, (mem_ld8(p, n, i) ^ 1) & 255);
    return 0;
}

// Lane canaries: on the first block before T4 and the first from T4 that
// hold both payment and non-payment txs, the block is executed again with
// the header's general gas limit (the non-payment budget) set to the
// block's non-payment gas (must still match) and to one less (a
// non-payment tx spills into the incentive section: valid before T4,
// ImpErr.IncentiveGas from T4), then once more for real.
var n_lc_pre: u64;
var n_lc_post: u64;

fn lkv(w: u64, v: u64) -> u64 {
    put(' ');
    put_word(2, w);
    put('=');
    put_num(v);
    return 0;
}

// Every non-system tx classified under each rule, whatever fork its block
// is in: is_payment_v1 (pre-T5), v2 (T5+) and v3 (T15+).
var n_cls: u64;
var n_cls_v1: u64;
var n_cls_v2: u64;
var n_cls_v3: u64;

fn classify_by_fork() -> u64 {
    let txs = fld(0, B_TXS);
    let k = 0;
    let nt = pool_l(txs);
    let t0 = pool_v(txs);
    if nt > IMP_MAX_TX {
        px_exit(6);              // more txs than a block holds (MAX_TX)
    }
    while k < nt fuel IMP_MAX_TX {
        let t = wadd(t0, k);
        if imp_is_system(t) == 0 {
            n_cls = wadd(n_cls, 1);
            n_cls_v1 = wadd(n_cls_v1, imp_is_payment(t, Hardfork.T4));
            n_cls_v2 = wadd(n_cls_v2, imp_is_payment(t, Hardfork.T5));
            n_cls_v3 = wadd(n_cls_v3, imp_is_payment(t, Hardfork.T15));
        }
        k = k + 1;
    }
    return 0;
}

// e0: the block's own result, returned unchanged when no canary runs.
fn lane_canary(num: u64, e0: u64) -> u64 {
    let hdr = fld(0, 0);
    let hf = imp_hf_at(imp_u(hdr, I_TIMESTAMP));
    if imp_blk_pay == 0 || imp_blk_nonpay == 0 {
        return e0;
    }
    if hf_before(hf, Hardfork.T4) {
        if n_lc_pre != 0 {
            return e0;
        }
        n_lc_pre = 1;
    } else {
        if n_lc_post != 0 {
            return e0;
        }
        n_lc_post = 1;
    }
    let np = imp_blk_np_gas;
    let s_pay = imp_lane_pay;
    let s_np = imp_lane_nonpay;
    let s_sys = imp_lane_sys;
    let s_max = imp_lane_np_gas_max;
    let s_inc = imp_lane_incentive;
    state_abort();
    // LCB ... LCE frame the reruns' own output (debug lines of the
    // precompiles and handler), so tests that read it can skip them.
    put('L'); put('C'); put('B'); put('\n');
    let gs = fld(hdr, H_GENERAL_GAS);
    let old = pool_v(gs);
    ni_set_v(gs, np);
    let e1 = imp_execute(0);
    state_abort();
    ni_set_v(gs, wsub(np, 1));
    let e2 = imp_execute(0);
    state_abort();
    ni_set_v(gs, old);
    put_word(2, 6);
    put(' ');
    put_num(num);
    lkv(7, hf);
    lkv(8, np);
    put(' ');
    put_word(2, 9);
    put('=');
    put_code(e1);
    put(' ');
    put_word(2, 10);
    put('=');
    put_code(e2);
    put('
');
    let e = imp_execute(0);
    put('L'); put('C'); put('E'); put('\n');
    imp_lane_pay = s_pay;
    imp_lane_nonpay = s_np;
    imp_lane_sys = s_sys;
    imp_lane_np_gas_max = s_max;
    imp_lane_incentive = s_inc;
    return e;
}

// Gas-limit canary (an L line in the input turns it on: tests/node/run.sh):
// on the first block whose transactions leave a gap between the two gas
// limits below, the block is executed again with its header's gas limit
// set to need and to need - 1, then once more for real.
// need is the least gas limit under which every transaction's gas limit
// fits the gas the block has left before it (evm2 EthBlockExecutor
// validate_transaction_gas_limit: gas limit <= block gas limit - gas the
// earlier transactions used); floor is the least one the other checks need
// (the block's gas used, and each transaction's gas limit). With need >
// floor, need - 1 keeps every transaction's gas used within the block, yet
// one transaction's gas limit no longer fits: Rust tempo rejects the block.
var gl_on: u64;
var n_gl: u64;

fn gl_canary(num: u64, e0: u64) -> u64 {
    if gl_on == 0 || n_gl != 0 {
        return e0;
    }
    let hdr = fld(0, 0);
    let txs = fld(0, B_TXS);
    let nt = pool_l(txs);
    let t0 = pool_v(txs);
    if nt == 0 || nt > IMP_MAX_TX {
        return e0;
    }
    let s_pay = imp_lane_pay;
    let s_np = imp_lane_nonpay;
    let s_sys = imp_lane_sys;
    let s_max = imp_lane_np_gas_max;
    let s_inc = imp_lane_incentive;
    let s_dkg = imp_dkg_checked;
    let s_fr = imp_fr_checked;
    // each transaction's cumulative gas (imp_keep_tx's kept receipts)
    state_abort();
    put('L'); put('C'); put('B'); put('\n');
    imp_keep = 1;
    let e1 = imp_execute(0);
    imp_keep = 0;
    let need = 0;
    let floor = imp_gas_sum;
    if e1 == e0 && imp_kept_n == nt {
        let prev = 0;
        let k = 0;
        while k < nt fuel IMP_MAX_TX {
            let lim = imp_tx_gaslim(wadd(t0, k));
            if wadd(prev, lim) > need {
                need = wadd(prev, lim);
            }
            if lim > floor {
                floor = lim;
            }
            prev = load64(imp_kept_m() + k * 32 + 8);
            k = k + 1;
        }
    }
    state_abort();
    if need > floor {
        n_gl = 1;
        let gs = fld(imp_inner(hdr), I_GAS_LIMIT);
        let old = pool_v(gs);
        ni_set_v(gs, need);
        let ea = imp_execute(0);
        state_abort();
        ni_set_v(gs, wsub(need, 1));
        let eb = imp_execute(0);
        state_abort();
        ni_set_v(gs, old);
        put_word(2, 17);
        put(' ');
        put_num(num);
        lkv(7, imp_hf_at(imp_u(hdr, I_TIMESTAMP)));
        lkv(18, need);
        lkv(19, floor);
        put(' ');
        put_word(2, 20);
        put('=');
        put_code(ea);
        put(' ');
        put_word(2, 21);
        put('=');
        put_code(eb);
        put('\n');
    }
    let e = imp_execute(0);
    put('L'); put('C'); put('E'); put('\n');
    imp_lane_pay = s_pay;
    imp_lane_nonpay = s_np;
    imp_lane_sys = s_sys;
    imp_lane_np_gas_max = s_max;
    imp_lane_incentive = s_inc;
    imp_dkg_checked = s_dkg;
    imp_fr_checked = s_fr;
    return e;
}

fn put_word(which: u64, k: u64) -> u64 {
    let i = 0;
    while i < 512 && k > 0 fuel 512 {
        if wch(which, i) == ' ' {
            k = k - 1;
        }
        i = i + 1;
    }
    while i < 512 && wch(which, i) != ' ' fuel 512 {
        put(wch(which, i));
        i = i + 1;
    }
    return 0;
}

fn put_code(e: u64) -> u64 {
    if e >= E_COUNT {
        return put_num(e);
    }
    return put_word(0, e);
}

fn kv(w: u64, v: u64) -> u64 {
    put(' ');
    put_word(1, w);
    put('=');
    put_num(v);
    return 0;
}

fn reject(num: u64, what: u64, e: u64) -> u64 {
    put_word(1, 11);
    put(' ');
    put_num(num);
    put(' ');
    put_word(1, what);
    put(' ');
    put_code(e);
    put('\n');
    return 0;
}

// Applies mutation m to block slot 0, runs imp_check, restores. Returns the
// code, or 255 when m does not apply to this block.
fn canary(m: u64) -> u64 {
    let hdr = fld(0, 0);
    let inner = imp_inner(hdr);
    let e = 0;
    if m == 0 || m == 9 || m == 11 || m == 12 {
        let k = I_PARENT;
        if m == 9 {
            k = I_OMMERS;
        } else if m == 11 {
            k = I_TX_ROOT;
            if imp_tx_root_checked == 0 {
                return 255;
            }
        } else if m == 12 {
            k = I_WD_ROOT;
        }
        let f = fld(inner, k);
        ni_flip(f, 0);
        e = imp_check(0);
        ni_flip(f, 0);
        return e;
    }
    if m == 10 {
        let f = fld(inner, I_NONCE);
        ni_flip(f, 7);
        e = imp_check(0);
        ni_flip(f, 7);
        return e;
    }
    if m == 13 {
        let s = fld(inner, I_EXTRA);
        let v = pool_l(s);
        ni_set_l(s, MAX_EXTRA + 1);
        e = imp_check(0);
        ni_set_l(s, v);
        return e;
    }
    if m == 4 {
        let st = fld(inner, I_TIMESTAMP);
        let sm = fld(hdr, H_MILLIS);
        let vt = pool_v(st);
        let vm = pool_v(sm);
        ni_set_v(st, imp_p_ms / 1000);
        ni_set_v(sm, imp_p_ms % 1000);
        e = imp_check(0);
        ni_set_v(st, vt);
        ni_set_v(sm, vm);
        return e;
    }
    // single u64 fields
    let s = 0;
    let nv = 0;
    if m == 1 {
        s = fld(inner, I_NUMBER);
        nv = wadd(pool_v(s), 1);
    } else if m == 2 {
        s = fld(inner, I_GAS_USED);
        nv = wadd(pool_v(fld(inner, I_GAS_LIMIT)), 1);
    } else if m == 3 {
        s = fld(hdr, H_MILLIS);
        nv = 1000;
    } else if m == 5 {
        s = fld(inner, I_BASE_FEE);
        nv = wadd(pool_v(s), 1);
    } else if m == 6 {
        s = fld(hdr, H_GENERAL_GAS);
        nv = wadd(pool_v(s), 1);
    } else if m == 7 {
        s = fld(hdr, H_SHARED_GAS);
        nv = wadd(pool_v(s), 1);
    } else if m == 8 {
        s = fld(inner, I_GAS_LIMIT);
        nv = wadd(imp_p_gas_limit, imp_p_gas_limit / GAS_LIMIT_DIV);
    } else {
        return 255;
    }
    let old = pool_v(s);
    ni_set_v(s, nv);
    e = imp_check(0);
    ni_set_v(s, old);
    return e;
}

fn run_canaries(num: u64) -> u64 {
    let m = 0;
    while m < N_CANARY fuel N_CANARY {
        let e = canary(m);
        if e != 255 {
            c_tried[m] = wadd(c_tried[m], 1);
            if e == c_expect[m] {
                c_ok[m] = wadd(c_ok[m], 1);
            } else {
                put_word(1, 20);
                put(' ');
                put_num(num);
                put(' ');
                put_code(c_expect[m]);
                put(' ');
                put_code(e);
                put('\n');
            }
        }
        m = m + 1;
    }
    return 0;
}

fn do_block(num: u64, rawlen: u64) -> u64 {
    n_blocks = wadd(n_blocks, 1);
    if rawlen > RAW_CAP {
        px_exit(5);
    }
    pn = 1;
    codec_err = 0;
    cap_full = 0;
    let e = dec_field(DEC_DEP, FieldKind.Struct, S_BLOCK, 0, bufaddr(ni_raw), rawlen);
    if e != 0 && cap_full != 0 {
        n_unavail[6] = wadd(n_unavail[6], 1);
        imp_have_parent = 0;
        return 0;
    }
    if e != 0 || rd_end != wadd(bufaddr(ni_raw), rawlen) {
        reject(num, 12, 0);
        imp_have_parent = 0;
        return 0;
    }
    n_decoded = wadd(n_decoded, 1);
    let hdr = fld(0, 0);
    n_txs = wadd(n_txs, pool_l(fld(0, B_TXS)));
    imp_seal(0);
    if mem_eq(bufaddr(imp_hash), bufaddr(ni_bh), 32) == 1 {
        n_hash_ok = wadd(n_hash_ok, 1);
    } else {
        reject(num, 13, 0);
    }
    if imp_u(hdr, I_NUMBER) == 0 {
        // Block 0: checked against the chainspec genesis, not the header rules.
        e = imp_genesis(0);
        if e == 0 {
            n_genesis = wadd(n_genesis, 1);
            n_genesis_root = wadd(n_genesis_root, imp_genesis_root_ok);
            imp_advance(0);
        } else {
            reject(num, 27, e);
            g_bad = 1;
        }
        return 0;
    }
    if g_bad == 1 {
        reject(num, 4, ImpErr.ParentHash);
        n_unlinked = wadd(n_unlinked, 1);
        return 0;
    }
    e = imp_header_alone(hdr);
    if e == 0 {
        n_hdr_ok = wadd(n_hdr_ok, 1);
    } else {
        reject(num, 3, e);
    }
    if imp_have_parent == 1 {
        n_with_parent = wadd(n_with_parent, 1);
        e = imp_header_parent(hdr);
        if e == 0 {
            n_linked = wadd(n_linked, 1);
        } else {
            // Not a child of the current head (a gap, a reordered or a
            // foreign block): rejected without executing, and the head stays.
            reject(num, 4, e);
            n_unlinked = wadd(n_unlinked, 1);
            return 0;
        }
    }
    e = imp_body(0);
    if e == 0 {
        n_body_ok = wadd(n_body_ok, 1);
    } else {
        reject(num, 5, e);
    }
    n_txroot = wadd(n_txroot, imp_tx_root_checked);
    if imp_have_parent == 1 && n_canary_blocks < CANARY_BLOCKS {
        n_canary_blocks = n_canary_blocks + 1;
        run_canaries(num);
    }
    classify_by_fork();
    e = imp_execute(0);
    if (e == 0 || e == ImpErr.UnavStateRoot) && imp_blk_pay > 0 && imp_blk_nonpay > 0 {
        e = lane_canary(num, e);
    }
    if e == 0 || e == ImpErr.UnavStateRoot {
        e = gl_canary(num, e);
    }
    if imp_exec_reached >= 1 {
        n_senders = wadd(n_senders, 1);
    }
    if imp_exec_reached >= 2 {
        n_exec = wadd(n_exec, 1);
    }
    if imp_exec_reached >= 2 && e != ImpErr.GasSum {
        n_gas_ok = wadd(n_gas_ok, 1);
        if pool_l(fld(0, B_TXS)) > 0 {
            n_exec_tx = wadd(n_exec_tx, 1);
        }
    }
    if e == 0 || e == ImpErr.UnavStateRoot || e == ImpErr.StateRoot {
        n_rcpt_ok = wadd(n_rcpt_ok, 1);
    }
    if e == 0 {
        n_matched = wadd(n_matched, 1);
        state_commit();
    } else if e == ImpErr.UnavStateRoot {
        n_unavail[e - 100] = wadd(n_unavail[e - 100], 1);
        state_commit();
    } else if e > 100 && e < 107 {
        n_unavail[e - 100] = wadd(n_unavail[e - 100], 1);
    } else {
        reject(num, 8, e);
        if e == ImpErr.GasSum {
            put_word(1, 24);
            put(' ');
            put_num(num);
            put(' ');
            put_num(imp_gas_sum);
            put(' ');
            put_num(imp_u(hdr, I_GAS_USED));
            put('\n');
        }
        state_abort();
    }
    imp_advance(0);
    return 0;
}

fn main() -> u64 {
    hash_use_jit();                  // crypto/hash_jit.tl: generated keccak and sha256
    tempo_schemas();
    c_expect[0] = ImpErr.ParentHash;
    c_expect[1] = ImpErr.Number;
    c_expect[2] = ImpErr.GasUsed;
    c_expect[3] = ImpErr.Millis;
    c_expect[4] = ImpErr.Timestamp;
    c_expect[5] = ImpErr.BaseFee;
    c_expect[6] = ImpErr.GeneralGas;
    c_expect[7] = ImpErr.SharedGas;
    c_expect[8] = ImpErr.GasLimitDelta;
    c_expect[9] = ImpErr.OmmersHash;
    c_expect[10] = ImpErr.Nonce;
    c_expect[11] = ImpErr.TxRoot;
    c_expect[12] = ImpErr.WdRoot;
    c_expect[13] = ImpErr.Extra;
    read_in();
    let chain = 4217;
    let inited = 0;
    let num = 0;
    let nt = 0;
    let it = 0;
    while it < 100000000 fuel 100000000 {
        it = it + 1;
        let tag = get_tag();
        if tag == 0 {
            break;
        }
        if tag == 'V' {
            // V <fork ordinal> <activation timestamp | n>: the chain spec
            if imp_v_line() != 0 {
                px_exit(41);
            }
        } else if tag == 'C' {
            chain = get_dec();
        } else if tag == 'B' {
            if inited == 0 {
                imp_init(imp_sched_spec(chain));
                inited = 1;
            }
            num = get_dec();
            get_hex(bufaddr(ni_bh), 64);
            get_dec();
            nt = 0;
            prestate_reset();
            if num == 0 {
                imp_genesis_reset();
            }
        } else if tag == 'T' {
            if nt >= MAX_TX {
                px_exit(6);
            }
            get_hex(bufaddr(ni_tx), 32);
            nt = nt + 1;
        } else if tag == 'A' {
            get_hex(bufaddr(pa), 64);
            get_hex(bufaddr(pb), 64);
            let pnonce = get_dec();
            let cl = get_hex(bufaddr(pc), NI_PC);
            if cl > NI_PC {
                px_exit(5);          // get_hex writes at most its cap
            }
            prestate_account(bufaddr(pa), bufaddr(pb), pnonce, bufaddr(pc), cl);
            if num == 0 {
                imp_genesis_account(bufaddr(pa), bufaddr(pb), pnonce, bufaddr(pc), cl);
            }
        } else if tag == 'S' {
            get_hex(bufaddr(pa), 64);
            get_hex(bufaddr(pb), 64);
            get_hex(bufaddr(pc), NI_PC);
            prestate_slot(bufaddr(pa), bufaddr(pb), bufaddr(pc));
            if num == 0 {
                imp_genesis_slot(bufaddr(pa), bufaddr(pb), bufaddr(pc));
            }
        } else if tag == 'G' {
            // G <nonce> <timestamp> <gas limit> <base fee> <extra> <mix> <coinbase>
            if inited == 0 {
                imp_init(imp_sched_spec(chain));
                inited = 1;
            }
            get_hex(bufaddr(pa), 64);
            let gts = get_dec();
            let ggl = get_dec();
            let gbf = get_dec();
            let gxl = get_hex(bufaddr(g_extra), NI_GX);
            get_hex(bufaddr(pb), 64);
            get_hex(bufaddr(ni_tmp), 64);
            imp_genesis_header(bufaddr(pa), gts, ggl, gbf, bufaddr(g_extra), gxl, bufaddr(pb), bufaddr(ni_tmp));
        } else if tag == 'E' {
            if_epoch_len = get_dec();
        } else if tag == 'P' {
            // P: print the fork schedule imp_init applied for the chain (and
            // any V lines) as "V <ordinal> <timestamp>", scheduled forks only
            // (src-tl/node/forks.sh's form; tests/node/fork_schedule)
            if inited == 0 {
                imp_init(imp_sched_spec(chain));
                inited = 1;
            }
            let pf = 1;
            while pf < HF_N fuel HF_N {
                if imp_hf_ts[pf] != HF_NEVER {
                    put('V'); put(' '); put_num(pf); put(' '); put_num(imp_hf_ts[pf]); put('\n');
                }
                pf = pf + 1;
            }
            flush();
        } else if tag == 'K' {
            // K <fork ordinal> <timestamp>: schedule a fork (tests only)
            if inited == 0 {
                imp_init(imp_sched_spec(chain));
                inited = 1;
            }
            let kf = get_dec();
            imp_set_fork(kf, get_dec());
        } else if tag == 'L' {
            // L: run the gas-limit canary (gl_canary; tests only)
            gl_on = 1;
        } else if tag == 'W' {
            let wl = get_hex(bufaddr(pc), NI_PC);
            witness_node(bufaddr(pc), wl);
        } else if tag == 'H' || tag == 'X' || tag == 'Y' || tag == 'Z' {
            skip_line();
        } else if tag == 'F' {
            get_hex(bufaddr(ni_tmp), 64);
        } else if tag == 'R' {
            let n = get_hex(bufaddr(ni_raw), RAW_CAP);
            do_block(num, n);
            flush();
        } else {
            px_exit(4);
        }
    }
    put_word(1, 0);
    put('=');
    put_num(n_blocks);
    kv(1, n_decoded);
    kv(2, n_hash_ok);
    kv(3, n_hdr_ok);
    kv(23, n_with_parent);
    kv(4, n_linked);
    kv(5, n_body_ok);
    kv(6, n_txroot);
    kv(7, n_senders);
    kv(8, n_exec);
    kv(9, n_matched);
    kv(24, n_gas_ok);
    kv(25, n_rcpt_ok);
    kv(26, n_exec_tx);
    kv(10, n_txs);
    kv(27, n_genesis);
    kv(28, n_genesis_root);
    kv(29, n_unlinked);
    put('\n');
    put_word(1, 14);
    kv(15, n_unavail[1]);
    kv(16, n_unavail[2]);
    kv(17, n_unavail[3]);
    kv(18, n_unavail[4]);
    kv(19, n_unavail[5]);
    if n_unavail[6] != 0 {
        kv(30, n_unavail[6]);
    }
    if in_trunc != 0 {
        kv(31, 1);
    }
    put('\n');
    put_word(2, 0);
    lkv(1, imp_lane_pay);
    lkv(2, imp_lane_nonpay);
    lkv(3, imp_lane_sys);
    lkv(4, imp_lane_np_gas_max);
    lkv(5, imp_lane_incentive);
    if imp_dkg_checked != 0 {
        lkv(16, imp_dkg_checked);
    }
    put('\n');
    put_word(2, 11);
    lkv(12, n_cls);
    lkv(13, n_cls_v1);
    lkv(14, n_cls_v2);
    lkv(15, n_cls_v3);
    put('\n');
    let m = 0;
    while m < N_CANARY fuel N_CANARY {
        put_word(1, 20);
        put(' ');
        put_code(c_expect[m]);
        kv(21, c_tried[m]);
        kv(22, c_ok[m]);
        put('\n');
        m = m + 1;
    }
    flush();
    return 0;
}
