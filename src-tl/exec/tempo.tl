// tl-exec tempo.tl: Tempo semantics on top of the Ethereum EVM (evm.tl,
// tx.tl), gated on the Tempo hardfork (gas.tl's Fork; Fork.None is plain
// Ethereum, which the state tests run). Reference: tempoxyz/tempo at 123d4f7
// (evm2 66687c18). evm.tl calls into this file from a few one-line hooks:
//   ev_env_op   0x4f MILLIS_TIMESTAMP          -> tp_op_millis()
//   ev_step     0xef configurable account       -> tp_op_ef()
//   ev_sstore   TIP-1060 storage credits (T7+)  -> tp_sstore_credits(owner, cur, new)
//   ev_is_precompile / ev_precompile            -> tp_is_precompile(a) / tp_precompile(...)
// tx.tl calls tp_settle_credits() after execution (T7+).
//
// Seams to other lanes (signatures match node/iface.tl; the exec build gets
// stubs from tempo_iface_stub.tl, the node build from iface.tl):
//   tempo_precompile_call(addr20, caller20, value32, inp, in_len, gas, env)
//   tempo_account_call(account20, inp, in_len, gas, env)     (0xef shim, T14+)
// both answering IfRes.Ok / IfRes.Unavailable / IfRes.NotPrecompile with if_pc_*.

@deterministic;

// Block-env record (same offsets as node/iface.tl's BE_*).
const TPE_NUMBER = 0;
const TPE_TIMESTAMP = 8;
const TPE_MILLIS = 16;
const TPE_GAS_LIMIT = 24;
const TPE_BASE_FEE = 32;
const TPE_CHAIN_ID = 56;
const TPE_HARDFORK = 64;
const TPE_COINBASE = 72;
const TPE_PARENT_HASH = 136;   // 32 bytes (BE_PARENT_HASH)
field TPE_NUMBER: BlockNum;
field TPE_TIMESTAMP: Timestamp;
field TPE_MILLIS: Millis;
field TPE_GAS_LIMIT: Gas;
field TPE_BASE_FEE: GasPrice;
field TPE_CHAIN_ID: ChainId;
const TPE_SIZE = 200;
const TPE_WORDS = 25;          // TPE_SIZE / 8

const TP_CREDIT_VALUE = 245000;   // STORAGE_CREDIT_VALUE = SSTORE_CREATE_COST - SSTORE_SET_COST
const TP_MAX = 18446744073709551615;
const TP_PTR_MAX = 140737488355328;   // arena and global memory lie below 2^47
const TP_ADDR_MAX = 281474976710656;  // 2^48: a pointer into such memory plus a small offset
const TP_MAXCALLS = 65536;            // calls of a 0x76 tx (the fuel of its loops)

var tp_inited: u64;
var tp_millis: u64;       // header timestamp_millis_part (0..999)
@range(140737488355328) var tp_t: u64;            // scratch words tp_t + 32k, k < 16
@range(140737488355328) var tp_env: u64;          // TPE record handed to the precompile seams
var tp_env_ext: u64;      // nonzero: a caller-owned env record (node adapter)
@range(140737488355328) var tp_cred: u64;         // STORAGE_CREDITS_ADDRESS 0x1060..00 as a word
var tp_reg: [u8; 65536];  // configurable-account registration per account slot (SX_MAXA)
@range(140737488355328) var tp_cc: u64;           // 32 * SX_MAXA: the slot's TIP-1108 config commitment as loaded (node build)
var tp_ccd: [u8; 65536];  // the slot's commitment was written (tp_cc_set) since it was loaded or written back
var tp_cc_bad: u64;       // the node could not give a loaded account's commitment (state_config_commitment's
                          // status, sticky until tempo_cc_reset): the embedder makes the block unavailable
var tp_caller: u64;       // 1 + account slot of the caller for a top-level precompile call, else 0
var tp_unsup: u64;        // count of seam calls answered IfRes.Unavailable
var tp_miss: u64;         // 1: state.tl misses load from state_* (node adapter)
@range(140737488355328) var tp_mb: u64;           // 128 scratch bytes for the miss hooks
// Lazy-load retries (SPF zone EVM; other ifaces never set tp_load_failed):
// an iface sets tp_load_failed when a load it was asked to make softly (a
// warm-only address) failed; the entry then stays absent and every later
// access outside tp_warming retries the load, as revm reads the database
// at its first real access. tp_live_empty: the iface found the account in
// the state (an EIP-161-empty account that exists is live, so a touch
// deletes it). tp_cur: the slot / entry the iface is asked to load.
@range(1) var tp_load_failed: u64;
var tp_live_empty: u64;
var tp_warming: u64;
var tp_blobfee_fixed: u64;   // 1: ev_blobfee is set per block by the embedder (tx.tl keeps it)
var tp_cur: u64;
var tp_apend: [u8; 65536];   // SX_MAXA
var tp_cmiss: [u8; 65536];   // the account's code was missing (the iface set tp_load_failed in state_code)
var tp_cmiss_h: [u8; 2097152];  // 32 * SX_MAXA: its code hash
// The code hash the node gave with slot i's account (tp_miss_acct), while
// the slot still holds the code loaded with it (same buffer and length;
// exec never changes a code buffer in place, it points the slot at a new
// one): tp_write_back reuses it instead of hashing the code again.
var tp_chv: [u8; 65536];     // valid
var tp_chp: [u64; 65536];    // the code buffer it describes
var tp_chl: [u64; 65536];    // its length
@range(140737488355328) var tp_chh: u64;             // 32 * SX_MAXA: the hash
var tp_code_retry: u64;      // 1 while tp_code_load asks the iface to report the missing code
// What tp_write_back last wrote for slot i (valid while tp_wbv[i] is 1:
// cleared when the slot is made or reused, tp_miss_acct, and when the
// account goes): an account a later tx of the block did not change is not
// written again. state.tl's cache lives for the block, so before this every
// tx wrote back every account the block had touched so far, which made a
// block's node journal grow with the square of its transactions.
var tp_wbv: [u8; 65536];
var tp_wbn: [u64; 65536];    // nonce
var tp_wbc: [u64; 65536];    // code buffer
var tp_wbl: [u64; 65536];    // code length
@range(140737488355328) var tp_wbb: u64;             // 32 * SX_MAXA: balance (word)
var tp_n_wb_skip: u64;       // accounts not written again (stats)
var tp_spend: [u8; 524288];  // SX_MAXS
var tp_shint: [u64; 524288];  // SX_MAXS: the backend's handle of each slot entry's read (if_shint), stamped with sx_gen
const TP_SH_IDX = 1099511627775;   // a handle's bits (40); sx_gen's low 24 bits above them

const TP_ENVB = 288;        // 32 * ENV_N: evm.tl ev_env

@span(return, TPE_SIZE) fn tp_envg() -> u64 {
    if tp_env == 0 { rt_fatal(93); return 0; }
    return tp_env;
}

@span(return, TP_ENVB) fn tp_evenv() -> u64 {
    if ev_env == 0 { rt_fatal(93); return 0; }
    return ev_env;
}

@span(return, 512) fn tp_tg() -> u64 {
    if tp_t == 0 { rt_fatal(93); return 0; }
    return tp_t;
}

// STORAGE_CREDITS_ADDRESS as a word at c; returns c.
@span(c, 32) fn tp_cred_set(c: u64) -> u64 {
    w_zero(c);
    w_st(c, 2, 0x10600000);
    return c;
}

fn tp_init() -> u64 {
    if tp_inited == 1 {
        return 0;
    }
    tp_inited = 1;
    tp_t = rt_alloc(32 * 16);
    tp_env = rt_alloc(TPE_SIZE);
    tp_mb = rt_alloc(128);
    tp_cred = tp_cred_set(rt_alloc(32));
    ev_io(0x4f, 0x4f, 0, 1);
    ev_io(0xef, 0xef, 0, 0);
    return 0;
}

@total @pre(k < 16) fn tp_tw(k: u64) -> u64 {
    return tp_tg() + 32 * k;
}

// Gas sums: a + b and a * b, halting where the sum would wrap (as an
// unchecked + or * traps).
@halts("unreviewed") fn tp_add(a: u64, b: u64) -> u64 {
    let s = wadd(a, b);
    if s < a {
        rt_fatal(99); return 0;
    }
    return s;
}
@halts("unreviewed") fn tp_sub(a: u64, b: u64) -> u64 {
    if a < b {
        rt_fatal(99); return 0;
    }
    return a - b;
}
@halts("unreviewed") fn tp_mul(a: u64, b: u64) -> u64 {
    if mulhi(a, b) != 0 {
        rt_fatal(99); return 0;
    }
    return wmul(a, b);
}

@total fn tempo_set_millis(m: u64) -> u64 {
    tp_millis = m;
    return 0;
}

// Marks the account at addr_w as a registered configurable account (its
// account extension carries a non-zero config commitment), or clears it.
fn tempo_set_registered(addr_w: u64, on: u64) -> u64 {
    if on > 255 {
        rt_fatal(99); return 0;
    }
    tp_reg[sx_slot(addr_w)] = on;
    return 0;
}

// Starts a block: forgets an earlier block's unavailable commitment.
@total fn tempo_cc_reset() -> u64 {
    tp_cc_bad = 0;
    return 0;
}

// The TIP-1108 config commitment of account slot i (32 bytes, zero when
// it has none): as loaded by tp_cc_load, or as tp_cc_set last wrote it.
@span(return, 128) fn tp_mbb() -> u64 {
    if tp_mb == 0 { rt_fatal(99); return 0; }
    return tp_mb;
}

// The code tp_if_code fetched: if_code holds if_code_len bytes after it
// returned IfRes.Ok (the state interface's contract, set together).
@trusted("if_code holds if_code_len bytes once tp_if_code returned IfRes.Ok (the interface sets them together); halts unless n == if_code_len and if_code != 0") @span(return, n) fn tp_ifcode(n: u64) -> u64 {
    if n != if_code_len || if_code == 0 { rt_fatal(99); return 0; }
    return if_code;
}

const TP_CCB = 2097152;       // 32 * 65536: tp_cc's bytes
@span(return, TP_CCB) fn tp_ccb() -> u64 {
    tp_cc_alloc();
    if tp_cc == 0 { rt_fatal(99); return 0; }
    return tp_cc;
}

@span(return, 32) fn tp_cc_ptr(i: u64) -> u64 {
    if i >= SX_MAXA {
        rt_fatal(99);
    }
    return mem_sl(tp_ccb(), TP_CCB, 32 * (i & 65535), 32);   // SX_MAXA is 65536
}

// The lazily allocated per-slot tables (32 * SX_MAXA bytes each, kept
// below 2^47 by arena_alloc): each allocates on first use.
fn tp_cc_alloc() -> u64 {
    if tp_cc == 0 {
        tp_cc = rt_alloc(32 * 65536);
    }
    return 0;
}
fn tp_chh_alloc() -> u64 {
    if tp_chh == 0 {
        tp_chh = rt_alloc(32 * 65536);
    }
    return 0;
}
// Slot i's entry in tp_cmiss_h.
@total @pre(i < SX_MAXA) @span(return, 32) fn tp_cmiss_at(i: u64) -> u64 {
    return mem_sl(bufaddr(tp_cmiss_h), 2097152, 32 * i, 32);
}
fn tp_wbb_alloc() -> u64 {
    if tp_wbb == 0 {
        tp_wbb = rt_alloc(32 * 65536);
    }
    return 0;
}

// The node's state interface (node/iface.tl), as the embedder links it:
// tempo_iface_stub.tl in exec builds, the node's state in node builds.
// It is outside this build's checked code; these are its only callers
// in the lazy-load hooks.
// The pipelined builder's executor with deferred sealing (node/import.tl
// imp_b_defer) builds a block before its parent's real hash is known: while
// tp_bh_guard is 1, a load of the EIP-2935 history contract's account
// (0x0000F90827F1C53a10cb7A02335B175320002935, whose newest slot holds
// the provisional parent hash) sets tp_bh_hit, and the node treats the
// block as unavailable (built again once the hash is known).
var tp_bh_guard: u64;
var tp_bh_hit: u64;

@trusted("raw loads of the caller's 20-byte address") fn tp_bh_acct(a20: u64) -> u64 {
    if load64(a20) == 0x3ac5f12708f90000 && load64(a20 + 8) == 0x53175b33027acb10 && load64(a20 + 12) == 0x3529002053175b33 {
        tp_bh_hit = 1;
    }
    return 0;
}

@span(addr20, 20, bal32, 32, codehash32, 32) fn tp_if_account(addr20: u64, bal32: u64, codehash32: CodeHash) -> u64 {
    if tp_bh_guard == 1 {
        tp_bh_acct(addr20);
    }
    return state_account(addr20, bal32, codehash32);
}
@span(addr20, 20, slot32, 32, out32, 32) fn tp_if_sload(addr20: u64, slot32: u64, out32: u64) -> u64 {
    return state_sload(addr20, slot32, out32);
}
@span(codehash32, 32) fn tp_if_code(codehash32: CodeHash) -> u64 {
    return state_code(codehash32);
}
@span(addr20, 20, out32, 32) fn tp_if_cc(addr20: u64, out32: u64) -> u64 {
    return state_config_commitment(addr20, out32);
}
@span(addr20, 20) fn tp_if_exists(addr20: u64) -> u64 {
    return state_exists(addr20);
}
@span(addr20, 20) fn tp_if_has_storage(addr20: u64) -> u64 {
    return state_has_storage(addr20);
}
@span(addr20, 20) fn tp_if_destroy(addr20: u64) -> u64 {
    return state_destroy(addr20);
}
@span(addr20, 20, code, n) fn tp_if_set_code(addr20: u64, code: u64, n: u64) -> u64 {
    return state_set_code(addr20, code, n);
}
@span(addr20, 20, bal32, 32, ch32, 32) fn tp_if_set_account(addr20: u64, nonce: Nonce, bal32: u64, ch32: CodeHash) -> u64 {
    return state_set_account(addr20, nonce, bal32, ch32);
}
@span(addr20, 20, h32, 32) fn tp_if_set_cc(addr20: u64, h32: u64) -> u64 {
    return state_set_config_commitment(addr20, h32);
}
@span(addr20, 20, k32, 32, v32, 32) fn tp_if_sstore(addr20: u64, k32: u64, v32: u64) -> u64 {
    return state_sstore(addr20, k32, v32);
}
@trusted("node seam: the embedder's tempo_precompile_call") fn tp_if_precompile_call(a20: u64, c20: u64, v32: u64, inp: u64, n: u64, gas: Gas, env: u64) -> u64 {
    return tempo_precompile_call(a20, c20, v32, inp, n, gas, env);
}
@total fn tp_if_precompile_set(a: u64) -> u64 {
    return tempo_precompile_set(a);
}
@trusted("node seam: the embedder's tempo_account_call") fn tp_if_account_call(a20: u64, inp: u64, n: u64, gas: Gas, env: u64) -> u64 {
    return tempo_account_call(a20, inp, n, gas, env);
}

// A slot state.tl first sees without the node's lazy loads: no commitment.
@halts("unreviewed") fn tp_cc_fresh(i: u64) -> u64 {
    if i >= SX_MAXA {
        rt_fatal(99); return 0;
    }
    tp_ccd[i] = 0;
    if tp_cc != 0 {
        w_store4(tp_cc + 32 * i, 0, 0, 0, 0);
    }
    return 0;
}

// Journaled commitment write (storage/evm.rs set_config_commitment's
// set_extension): slot i's commitment := h32 (32 bytes), its registration
// follows; a revert restores both (state.tl JrKind.Cc). tp_write_back gives it
// to the node (state_set_config_commitment).
fn tp_cc_set(i: u64, h32: u64) -> u64 {
    let c = tp_cc_ptr(i);
    if i >= SX_MAXA {
        rt_fatal(99); return 0;
    }
    let jw = jr_push(JrKind.Cc, i, tp_reg[i]);
    ev_move(jw, c, 32);
    ev_move(c, h32, 32);
    let on = 0;
    if w_is_zero(c) == 0 {
        on = 1;
    }
    tp_reg[i] = on;
    tp_ccd[i] = 1;
    return 0;
}

@halts("unreviewed") fn tp_cc_undo(i: u64, reg: u64, w: u64) -> u64 {
    if i >= SX_MAXA || reg > 1 {
        rt_fatal(99); return 0;
    }
    tp_cc_alloc();
    w_copy(tp_cc + 32 * i, w);
    tp_reg[i] = reg;
    return 0;
}

// Slot i's registration from the node's config commitment (addr20, the
// account's 20 bytes): before T14 no account has one, so the node is not
// asked. The commitment is the account extension of Tempo's state
// (node/iface.tl state_config_commitment); a status other than IfRes.Ok
// leaves the account unregistered and sets tp_cc_bad.
@span(addr20, 20) @halts("unreviewed") fn tp_cc_load(i: u64, addr20: u64) -> u64 {
    if i >= SX_MAXA {
        rt_fatal(99); return 0;
    }
    tp_reg[i] = 0;
    tp_ccd[i] = 0;
    if fork_before(tz_tempo, Fork.T14) {
        return 0;
    }
    let c = tp_cc_ptr(i);
    let st = tp_if_cc(addr20, c);
    if px_rec == 1 {
        px_r_cc(addr20, st, c);
    }
    if st != IfRes.Ok {
        if tp_cc_bad == 0 {
            tp_cc_bad = st;
        }
        w_store4(c, 0, 0, 0, 0);
        return 0;
    }
    if w_is_zero(c) == 0 {
        tp_reg[i] = 1;
    }
    return 0;
}

// ---- 0x4f MILLIS_TIMESTAMP (T0..T1B; gas.tl gates op_valid) -------------
// crates/evm/src/instructions.rs:24 millis_timestamp: gas 2 (op_gas), push
// timestamp * 1000 + timestamp_millis_part, saturating
// (crates/primitives/src/block.rs:35).
fn tp_op_millis() -> u64 {
    let d = tp_tw(0);
    let m = tp_tw(1);
    let ovf = tz_mul64(d, tp_evenv() + 32 * ENV_TIMESTAMP, 1000);
    w_set64(m, tp_millis);
    if ovf == 0 {
        ovf = tz_addc(d, d, m);
    }
    if ovf != 0 {
        w_store4(d, TP_MAX, TP_MAX, TP_MAX, TP_MAX);
    }
    return ev_pushw(d) + EvStatus.Cont;
}

// ---- TIP-1060 storage credits (T7+) --------------------------------------
// crates/precompiles/src/storage_credits/accounting.rs:110
// sstore_storage_credits, run by the SSTORE override
// (crates/evm/src/instructions.rs:84) after the slot write is journaled.
// owner is the storage account slot, cur/val the slot's present and new
// values (read before the write). Returns 1, or 0 when out of gas (the
// frame halts; the journal undoes the credit writes).
@grant(rawstate) fn tp_sstore_credits(owner: u64, cur: u64, val: u64) -> u64 {
    let pz = w_is_zero(cur);
    let nz = w_is_zero(val);
    if pz == nz {
        return 1;
    }
    if owner >= SX_MAXA {
        rt_fatal(99); return 0;
    }
    if w_eq(acct_addr(owner), tp_cred) {
        return 1;
    }
    if ev_use(gp(GP_WARM)) == 0 {
        return 0;
    }
    let ci = sx_slot(tp_cred);
    // The balance read loads the credits account and warms it (EIP-2929),
    // as the reference's backends do: the opcode hook's load_account
    // (crates/evm/src/instructions.rs:59, evm2 account.warm()) and the
    // precompile provider's sload_journal (storage/evm.rs:144). A later CALL
    // to 0x1060 in the transaction then pays the warm 100, not 2600.
    sx_warm_acct(ci);
    let key = tp_tw(2);
    w_copy(key, acct_addr(owner));   // StorageCredits::slot(owner) = left-padded address
    let e1 = sx_sfind(0, ci, key, 1);
    if e1 == 0 || e1 > SX_MAXS {
        rt_fatal(99); return 0;
    }
    let e = e1 - 1;
    if sx_warm_slot(e) {
        if ev_use(tp_sub(gp(GP_COLD_SLOAD), gp(GP_WARM))) == 0 {
            return 0;
        }
    }
    let cw = sx_ent(e) + 40;
    if w_fits64(cw) == 0 {
        evm_unsupported = 30;        // invalid storage credits state: fatal in the reference
        return 0;
    }
    let credit = w_low64(cw);
    let changed = 0;
    if pz == 0 {
        // x -> 0 mints a credit (opcode path: minting on, no non-creditable key).
        if credit != TP_MAX {
            credit = credit + 1;
        }
        changed = 1;
    } else {
        let te1 = sx_sfind(1, ci, key, 1);
        if te1 == 0 || te1 > SX_MAXT {
            rt_fatal(99); return 0;
        }
        let te = te1 - 1;
        let mode = sx_tf(te, 5) & 255;       // the word at sx_tent(te) + 40
        let budget = sx_tf(te, 6);
        let pend = sx_tf(te, 8);
        if mode > 2 {
            evm_unsupported = 31;
            return 0;
        }
        if mode == 2 && credit > 0 && budget > 0 {
            credit = credit - 1;     // Direct: spend a credit for the 245k portion
            changed = 1;
            if budget != TP_MAX {
                tp_tstate(te, mode, budget - 1, pend);
            }
        } else if mode == 0 {
            if ev_use(TP_CREDIT_VALUE) == 0 {   // Refund: pay now, settle at the end
                return 0;
            }
            if pend != TP_MAX {
                pend = pend + 1;
            }
            tp_tstate(te, mode, budget, pend);
        } else {
            if ev_use(TP_CREDIT_VALUE) == 0 {   // Preserve, or Direct without credits
                return 0;
            }
        }
    }
    if changed {
        let nw = tp_tw(3);
        w_set64(nw, credit);
        let orig = sx_ent(e) + 72;
        let clean = w_eq(cw, nw) == 0 && w_eq(orig, cw);
        if w_eq(cw, nw) == 0 {
            sx_sto_write(e, nw);
        }
        if clean {
            // SstoreResetWithoutColdLoadCost = WARM_SSTORE_RESET - WARM_STORAGE_READ
            // = 2800 (evm2 version/mod.rs:740): SstoreStatic's 100 is not paid here.
            if ev_use(tp_sub(gp(GP_SSTORE_RESET), gp(GP_WARM))) == 0 {
                return 0;
            }
        }
    }
    return 1;
}

// TransientState word: limbs [mode, budget, 0, pending_refunds]
// (storage_credits/mod.rs:103).
@pre(te < SX_MAXT) fn tp_tstate(te: u64, mode: u64, budget: u64, pend: u64) -> u64 {
    let w = tp_tw(4);
    w_store4(w, mode, budget, 0, pend);
    sx_t_write(te, w);
    return 0;
}

// End-of-transaction settlement of Refund-mode creations
// (crates/evm/src/handler/config.rs:445 settle_storage_credit_refunds): on
// success, for every transient credit state of the credits account with
// pending refunds, burn min(pending, balance) credits and refund 245k gas
// each. Returns the gas refunded (already added to sx_refund).
@grant(rawstate) fn tp_settle_credits(success: u64) -> u64 {
    if tempo_before(Fork.T7) || success == 0 {
        return 0;
    }
    let f = sx_lookup(tp_cred);
    if f == 0 {
        return 0;
    }
    let ci = f - 1;
    let settled = 0;
    let e = 0;
    while e < sx_tn fuel SX_MAXT {   // sx_tn <= SX_MAXT (state.tl)
        let a = sx_tent(e);
        if sx_tf(e, 0) == ci {
            let pend = sx_tf(e, 8);          // the word at a + 40, limb 3
            if pend != 0 {
                let se1 = sx_sfind(0, ci, a + 8, 1);
                if se1 == 0 || se1 > SX_MAXS {
                    rt_fatal(99); return 0;
                }
                let se = se1 - 1;
                let bw = sx_ent(se) + 40;
                if w_fits64(bw) == 0 {
                    evm_unsupported = 32;
                    return settled;
                }
                let bal = w_low64(bw);
                let c = pend;
                let left = 0;                // bal - c
                if bal < c {
                    c = bal;
                } else {
                    left = bal - c;
                }
                if c != 0 {
                    let nw = tp_tw(5);
                    w_set64(nw, left);
                    sx_sto_write(se, nw);
                    settled = tp_add(settled, c);
                }
            }
        }
        e = e + 1;
    }
    let g = tp_mul(settled, TP_CREDIT_VALUE);
    if settled != 0 {
        sx_refund_add(g);
    }
    return g;
}

// The running frame's code (cf_code, cf_clen bytes: the interpreter's copy)
// and account s's code (sx_code[s], sx_clen[s] bytes), as n-byte regions.
@trusted("cf_code maps cf_clen bytes (the frame's code copy); halts unless n == cf_clen") @span(return, n) fn tp_cfcode(n: u64) -> u64 {
    if n != cf_clen {
        rt_fatal(99); return 0;
    }
    return cf_code;
}

@trusted("sx_code[s] maps sx_clen[s] bytes (account s's code); halts unless n == sx_clen[s]") @span(return, n) fn tp_sxcode(s: u64, n: u64) -> u64 {
    if s >= SX_MAXA || n != sx_clen[s] {
        rt_fatal(99); return 0;
    }
    return sx_code[s];
}

// ---- 0xef configurable account (T14+; TIP-1114) --------------------------
// crates/evm/src/instructions.rs:140 configurable_account: only when the
// running code is exactly [0xef] and its code address is registered; else
// OpcodeNotFound. Runs the account shim on the frame's input; its output is
// the frame's return (or revert) data. tl has no separate code address, so
// the registered check uses the frame's own account (CALL / STATICCALL).
fn tp_op_ef() -> u64 {
    let cl = cf_clen;
    if tempo_before(Fork.T14) || cl != 1 {
        return EvStatus.Err;
    }
    if span_ld8(tp_cfcode(cl), cl, 0) != 0xef {
        return EvStatus.Err;
    }
    // cf_code is the interpreter's padded copy (perf lane), so match on the
    // frame's account: registered with code exactly [0xef]. A DELEGATECALL
    // into a configurable account (code address != destination) is refused.
    let s = cf_self;
    if s >= SX_MAXA {
        rt_fatal(99); return 0;
    }
    let sl = sx_clen[s];
    if tp_reg[s] == 0 || sl != 1 {
        return EvStatus.Err;
    }
    if span_ld8(tp_sxcode(s, sl), sl, 0) != 0xef {
        return EvStatus.Err;
    }
    let a20 = tp_addr20(acct_addr(s), 0);
    let r = tp_if_account_call(a20, cf_data, cf_dlen, cf_gas, tp_env_rec());
    if r != IfRes.Ok {
        tp_unsup = wadd(tp_unsup, 1);
        evm_unsupported = 33;
        return EvStatus.Err;
    }
    if if_pc_gas > cf_gas {
        return EvStatus.Err;
    }
    cf_gas = cf_gas - if_pc_gas;
    if if_pc_success == 2 {
        return EvStatus.Err;               // halt (PrecompileError)
    }
    cf_oaddr = if_pc_out;
    cf_olen = if_pc_out_len;
    if if_pc_success == 1 {
        return EvStatus.Ok;
    }
    return EvStatus.Revert;
}

// ---- Tempo precompile addresses ------------------------------------------
// crates/primitives/src/address.rs:141 is_precompile: the TIP-20 prefix
// 0x20C0 0000 0000 0000 0000 0000 (address.rs:6), or a SYSTEM_PRECOMPILES
// entry active at the fork (crates/contracts/src/precompiles/mod.rs:71).
// a is an address word: limb 2 holds bytes 0..3, limb 1 bytes 4..11, limb 0
// bytes 12..19.
@span(a, 32) fn tp_is_precompile(a: u64) -> u64 {
    let t = gas_tempo;
    if fork_is(t, Fork.None) || w_ld(a, 3) != 0 {
        return 0;
    }
    let ext = tp_if_precompile_set(a);   // seam: 0 / 1 decided by the build (zone EVM), 2 the L1 list below
    if ext != 2 {
        return ext;
    }
    return tp_l1_precompile(a, t);
}

// Tempo L1's is_precompile(spec) for address word a at Tempo fork t,
// whatever the build's precompile set (zones use it for account namespaces).
@total fn tp_l1_precompile(a: u64, t: Fork) -> u64 {
    if w_ld(a, 3) != 0 {
        return 0;
    }
    let hi = w_ld(a, 2);
    let mid = w_ld(a, 1);
    let lo = w_ld(a, 0);
    if hi == 0x20C00000 && mid == 0 {
        return 1;                    // TIP-20 token
    }
    if hi == 0x4E4F4E43 && mid == 0x4500000000000000 && lo == 0 {
        return 1;                    // nonce 0x4E4F4E4345
    }
    if mid != 0 {
        return 0;
    }
    if lo == 1 {
        return hi == 0xCCCCCCCC;     // validator config v2
    }
    if lo != 0 {
        return 0;
    }
    if hi == 0x403C0000 || hi == 0xFEEC0000 || hi == 0xDEC00000 || hi == 0xAAAAAAAA || hi == 0xCCCCCCCC || hi == 0x20FC0000 {
        return 1;                    // Genesis
    }
    if fork_at(t, Fork.T3) && (hi == 0xFDC00000 || hi == 0x51653000) {
        return 1;
    }
    if fork_at(t, Fork.T5) && hi == 0x4D505000 {
        return 1;
    }
    if fork_at(t, Fork.T6) && hi == 0xB10C0000 {
        return 1;
    }
    if fork_at(t, Fork.T7) && hi == 0x10600000 {
        return 1;
    }
    if fork_at(t, Fork.T8) && hi == 0xC077E000 {
        return 1;
    }
    if fork_at(t, Fork.T10) && hi == 0x5AF20000 {
        return 1;
    }
    if fork_at(t, Fork.T13) && hi == 0x5A560000 {
        return 1;
    }
    if fork_at(t, Fork.T14) && hi == 0xAACC0000 {
        return 1;
    }
    return 0;
}

// chainspec native_account.rs is_valid_native_account(a, t): not zero, not
// a TIP-1022 virtual address (bytes 4..13 = 0xFD), not a Tempo precompile,
// not an Ethereum base precompile (Osaka's set: Tempo forks map to Osaka),
// not a zone portal id (0x5AD0 0000 0000 0000 0000 0000 prefix, id != 0).
@span(a, 32) fn tp_valid_native_account(a: u64, t: Fork) -> u64 {
    if w_ld(a, 3) != 0 {
        return 1;
    }
    let hi = w_ld(a, 2);
    let mid = w_ld(a, 1);
    let lo = w_ld(a, 0);
    if hi == 0 && mid == 0 && lo == 0 {
        return 0;
    }
    if mid == 0xFDFDFDFDFDFDFDFD && (lo >> 48) == 0xFDFD {
        return 0;
    }
    if tp_l1_precompile(a, t) {
        return 0;
    }
    if hi == 0 && mid == 0 {
        let pf = pc_fork;
        let base = pc_is_precompile(lo, FORK_OSAKA);
        pc_fork = pf;
        if base {
            return 0;
        }
    }
    if hi == 0x5AD00000 && mid == 0 && lo != 0 {
        return 0;
    }
    return 1;
}

// TIP-1154 zone_commitment_reads_gas (configurable_account/mod.rs:268), part
// of every zone tx's intrinsic gas from T14 (validate_state, for 0x76 and
// the other types alike): a full cold account access for the sender, plus
// L1_COMMITMENT_READ_GAS for the first call's target unless it is the
// sender, not a valid native account, or one of the build's precompiles.
// 0 on Tempo L1 (gas_zone 0) and before T14. Opt-in helper for a zone
// build's intrinsic seam; tx.tl does not call it.
@span(to_w, 32) fn tp_zone_reads_gas(sender_w: u64, to_w: u64, has_to: u64) -> Gas {
    if gas_zone == 0 || tempo_before(Fork.T14) {
        return 0;
    }
    let g = gp(GP_COLD_ACCOUNT);
    if has_to == 0 || w_eq(to_w, sender_w) {
        return g;
    }
    if tp_valid_native_account(to_w, gas_tempo) && tp_is_precompile(to_w) == 0 {
        g = tp_add(g, L1_COMMITMENT_READ_GAS);
    }
    return g;
}

// 20 big-endian bytes of address word w in tp scratch k (0 or 1).
@span(return, 20) @total @pre(k <= 1) fn tp_addr20(w: u64, k: u64) -> u64 {
    let b = tp_tg() + 32 * (8 + 2 * k);
    w_store_be32(b, w);
    return b + 12;
}

fn tp_env_rec() -> u64 {
    if tp_env_ext != 0 {
        return tp_env_ext;
    }
    let e = tp_envg();                // TPE_SIZE bytes: TPE_WORDS words
    span_st64(e, TPE_WORDS, TPE_NUMBER / 8, w_low64(ev_env + 32 * ENV_NUMBER));
    span_st64(e, TPE_WORDS, TPE_TIMESTAMP / 8, w_low64(ev_env + 32 * ENV_TIMESTAMP));
    span_st64(e, TPE_WORDS, TPE_MILLIS / 8, tp_millis);
    span_st64(e, TPE_WORDS, TPE_GAS_LIMIT / 8, w_low64(ev_env + 32 * ENV_GASLIMIT));
    span_st64(e, TPE_WORDS, TPE_BASE_FEE / 8, w_low64(ev_env + 32 * ENV_BASEFEE));
    span_st64(e, TPE_WORDS, TPE_CHAIN_ID / 8, w_low64(ev_env + 32 * ENV_CHAINID));
    span_st64(e, TPE_WORDS, TPE_HARDFORK / 8, gas_tempo);
    w_to_be(e, TPE_COINBASE - 12, ev_env + 32 * ENV_COINBASE);
    return e;
}

// A call to Tempo precompile account i with in[0..n) and gas: a frame status
// with ev_r_* set, like ev_precompile. The caller is the running frame's
// account (tp_caller for a top-level call); native value is always zero on
// Tempo (no native balances), so value32 is zero. A DELEGATECALL/CALLCODE
// into a precompile reverts in the reference (precompiles/src/lib.rs:288):
// the seam sees caller = the delegating frame.
// Call context for the node's tempo_precompile_call (globals, so the seam's
// signature stays): tp_pc_is_static() is 1 inside STATICCALL (the
// reference's mutate() rejects TIP-20 writes there), tp_pc_is_delegate() is
// 1 for DELEGATECALL / CALLCODE into a precompile (DelegateCallNotAllowed).
// A top-level tx call has both 0.
@total fn tp_pc_is_static() -> u64 {
    return ev_pc_static;
}

@total fn tp_pc_is_delegate() -> u64 {
    return ev_pc_delegate;
}

fn tp_precompile(i: u64, inp: u64, n: u64, gas: Gas) -> EvStatus {
    let caller = cf_self;
    if tp_caller != 0 {
        caller = tp_caller - 1;
    }
    if i >= SX_MAXA || caller >= SX_MAXA {
        rt_fatal(99); return EvStatus(0);
    }
    let a20 = tp_addr20(acct_addr(i), 0);
    let c20 = tp_addr20(acct_addr(caller), 1);
    let v = tp_tw(12);
    w_zero(v);
    let r = tp_if_precompile_call(a20, c20, v, inp, n, gas, tp_env_rec());
    ev_r_out = 0;
    ev_r_len = 0;
    ev_r_gas = 0;
    if r != IfRes.Ok {
        tp_unsup = wadd(tp_unsup, 1);
        evm_unsupported = 34;
        return EvStatus.Err;
    }
    if if_pc_gas > gas || if_pc_success == 2 {
        return EvStatus.Err;
    }
    ev_r_gas = gas - if_pc_gas;
    ev_r_len = if_pc_out_len;
    ev_r_out = ev_alloc_nz(if_pc_out_len);
    ev_move(ev_r_out, if_pc_out, if_pc_out_len);
    if if_pc_success == 1 {
        return EvStatus.Ok;
    }
    return EvStatus.Revert;
}

// ---- Ethereum built-in precompiles under Tempo ---------------------------
// crates/precompiles/src/lib.rs:186 TempoPrecompiles::new: "Tempo used
// Prague's built-ins before T1C and follows its configured EVM fork after
// it" (Osaka: adds 0x100 P256VERIFY, EIP-7883 MODEXP pricing / EIP-7823
// limits). The same set is the tx's precompile warm set (evm2
// ethereum/mod.rs:478 warm_base_accounts -> warm_precompiles ->
// TempoPrecompiles::warm_addresses = base only, lib.rs:260): Tempo
// precompile addresses (TIP-20, fee manager, ...) are NOT prewarmed.
// Returns the fork whose built-in precompile set and pricing apply.
@total fn tp_pc_fork(fork: u64) -> u64 {
    if tempo_on() && tempo_before(Fork.T1C) && fork > FORK_PRAGUE {
        return FORK_PRAGUE;
    }
    return fork;
}

// Warms the built-in precompiles of the tx (fork = the EVM fork, Osaka on
// Tempo): 1..pc_count, plus 0x100 when the base set has it. For the node
// handler's 0x76 path (warm_aa_accounts, handler.rs:1644) too.
// A TL_PAR worker (px_rec 1) warms the precompiles without loading them:
// each is marked warm the first time the transaction loads it
// (tp_miss_acct, tp_pcw_*), and the ones already loaded are marked here.
// Loading all of them recorded as many account reads a transaction (a
// third of a transfer's record) and cost a worker as much again as the
// transfer, since every recorded transaction starts on emptied caches.
var tp_pcw_on: u64;
var tp_pcw_n: u64;                   // precompiles 1 ..= n
var tp_pcw_hi: u64;                  // and 0x100

@trusted("passes state.tl's 32-byte address cell i (i < SX_MAXA)") @pre(i < SX_MAXA) fn tp_pcw_is(i: u64) -> u64 {
    return tp_pcw_is_s(sx_addr + 32 * i);
}

@span(w, 32) fn tp_pcw_is_s(w: u64) -> u64 {
    if load64(w + 8) != 0 || load64(w + 16) != 0 || load64(w + 24) != 0 {
        return 0;
    }
    let a = load64(w);
    if a >= 1 && a <= tp_pcw_n {
        return 1;
    }
    if a == 256 && tp_pcw_hi == 1 {
        return 1;
    }
    return 0;
}

fn tp_warm_precompiles(fork: u64) -> u64 {
    let f = tp_pc_fork(fork);
    let pw = tp_tw(14);
    let p = 1;
    let pn = pc_count(f);            // pc_count sets pc_fork: the same each call
    if px_rec == 1 {
        tp_pcw_n = pn;
        tp_pcw_hi = 0;
        if pc_is_precompile(256, f) {
            tp_pcw_hi = 1;
        }
        tp_pcw_on = 1;
        // the precompiles the cache already holds (tp_pcw_is's addresses
        // 1..pn and 256), each looked up rather than every cached account
        // visited per transaction (#214's class)
        let q = 1;
        while q <= pn + 1 && q <= 65 fuel 65 {
            let a = q;
            if q == pn + 1 {
                a = 256;
            }
            if q <= pn || tp_pcw_hi == 1 {
                w_set64(pw, a);
                let s1 = sx_lookup(pw);
                if s1 != 0 && s1 <= SX_MAXA {
                    sx_warm_acct(s1 - 1);
                }
            }
            q = q + 1;
        }
        pc_count(f);
        return 0;
    }
    if tp_pwc_gen == sx_gen && tp_pwc_f == wadd(f, 1) && tp_pwc_n <= 65 {
        // the same set as the last transaction's in this cache generation:
        // its account slots again, each as sx_slot finds one (the hit's
        // soft-load retry), without the address lookups
        let q = 0;
        while q < tp_pwc_n fuel 65 {
            let i = tp_pwc[q];
            if i >= SX_MAXA {
                rt_fatal(96); return 0;
            }
            tp_hit_acct(i);
            sx_warm_acct(i);
            q = q + 1;
        }
        pc_count(f);
        return 0;
    }
    let n = 0;
    while p <= pn fuel 64 {
        w_set64(pw, p);
        let i = sx_slot(pw);
        sx_warm_acct(i);
        if n < 65 {
            tp_pwc[n] = i;
            n = n + 1;
        }
        p = p + 1;
    }
    if pc_is_precompile(256, f) {
        w_set64(pw, 256);
        let i = sx_slot(pw);
        sx_warm_acct(i);
        if n < 65 {
            tp_pwc[n] = i;
            n = n + 1;
        }
    }
    tp_pwc_n = n;
    tp_pwc_f = wadd(f, 1);
    tp_pwc_gen = sx_gen;
    pc_count(f);                     // leave pc_fork at the base fork
    return 0;
}

// tp_warm_precompiles' account slots (sx_slot of 1..pc_count(f), then 256
// when it is one) for fork tp_pwc_f - 1 (0: none yet), valid while
// state.tl's cache generation is tp_pwc_gen: sx_reset bumps it, and within
// one an address keeps its slot.
var tp_pwc: [u64; 65];
@range(65) var tp_pwc_n: u64;
var tp_pwc_f: u64;
var tp_pwc_gen: u64;

// ---- T14 root-key retirement (TIP-1113) ----------------------------------
// handler/configurable_account/mod.rs:414 validate_root_keys, run from
// validate_state (mod.rs:171) by adjust_intrinsic_gas (config.rs:198) for
// non-AA txs and by the 0x76 handler: at T14+, an account with a nonzero
// config commitment (tempo_set_registered) can no longer sign with its bare
// primitive key -> RootKeyRetired (tx invalid). The sender's check charges
// no gas; on Tempo L1 zone_commitment_reads_gas is 0, and non-AA txs have no
// configurable roles, so a non-AA tx's validation gas is always 0 and only
// the validity check is observable.
@total @pre(i < SX_MAXA) fn tp_root_key_retired(i: u64) -> u64 {
    if tempo_before(Fork.T14) {
        return 0;
    }
    return tp_reg[i] != 0;
}

// 0x76 role check for a non-caller account slot i (key-authorization signer,
// fee payer, access key; mod.rs:426): loads and warms it, and charges one
// account access (100 warm / 2600 cold) unless it is the caller or
// already charged (the caller dedups; pass charged = 1). Returns the gas, or
// TP_MAX when the account's root key is retired (tx invalid).
fn tp_root_key_gas(i: u64, caller: u64, charged: u64) -> Gas {
    if tempo_before(Fork.T14) {
        return 0;
    }
    if i >= SX_MAXA {
        rt_fatal(99); return 0;
    }
    let cold = sx_warm_acct(i);
    if tp_reg[i] != 0 {
        return TP_MAX;
    }
    if i == caller || charged != 0 {
        return 0;
    }
    if cold {
        return gp(GP_COLD_ACCOUNT);
    }
    return gp(GP_WARM);
}

// ---- T14 AA prewarm set (handler.rs warm_aa_accounts) --------------------
// From T14 intrinsic_gas reads evm2's prewarm set (state().prewarm_set()),
// not the journal: the caller, the first call's target, the base
// precompiles (tp_warm_precompiles' set) and the access-list addresses.
// Accounts validate_state loads (fee payer, keys) are warm in the journal
// but not in that set, and the beneficiary is warmed only after intrinsic
// gas. tp_pw_reset arms an explicit list for the next tp_aa_access_gas
// call (one-shot), so a caller can compute intrinsic gas before it builds
// the journal's warm set; unarmed, tp_aa_access_gas reads sx_warm.
const TP_PW_MAX = 8194;          // caller, first target, access list (TZ_MAXAL)
@range(140737488355328) var tp_pw: u64;                  // TP_PW_MAX words
@capacity(TP_PW_MAX, drop) var tp_pw_n: u64;
var tp_pw_on: u64;

// The list, on first use or at startup (node/handler.tl hd_static_init).
fn tp_pw_alloc() -> u64 {
    if tp_pw == 0 {
        tp_pw = rt_alloc(32 * TP_PW_MAX);
    }
    return 0;
}

fn tp_pw_reset() -> u64 {
    tp_pw_alloc();
    tp_pw_n = 0;
    tp_pw_on = 1;
    return 0;
}

// Adds the 20-byte big-endian address at a20.
fn tp_pw_add20(a20: u64) -> u64 {
    if tp_pw_n < TP_PW_MAX {
        w_from_be(tp_pw + 32 * tp_pw_n, a20, 0, 20);
        tp_pw_n = tp_pw_n + 1;
    }
    return 0;
}

// Adds the address word w.
fn tp_pw_addw(w: u64) -> u64 {
    if tp_pw_n < TP_PW_MAX {
        w_copy(tp_pw + 32 * tp_pw_n, w);
        tp_pw_n = tp_pw_n + 1;
    }
    return 0;
}

// 1 when address word t is in the armed prewarm set.
fn tp_pw_has(t: u64) -> u64 {
    let f = tp_pc_fork(FORK_OSAKA);
    let pw = tp_tw(14);
    let p = 1;
    let pn = pc_count(f);            // pc_count sets pc_fork: the same each call
    while p <= pn fuel 64 {
        w_set64(pw, p);
        if w_eq(t, pw) {
            return 1;
        }
        p = p + 1;
    }
    if pc_is_precompile(256, f) {
        w_set64(pw, 256);
        if w_eq(t, pw) {
            return 1;
        }
    }
    let k = 0;
    while k < tp_pw_n fuel TP_PW_MAX {
        if w_eq(t, tp_pw + 32 * k) {
            return 1;
        }
        k = k + 1;
    }
    return 0;
}

// ---- Tempo 0x76 (AA) intrinsic gas: per-call account access --------------
// crates/evm/src/handler.rs:304 intrinsic_gas step 3. The 21k base covers
// the first call's target. Pre-T14: COLD_ACCOUNT_ACCESS (2600) per further
// call. T14+: per further call, WARM (100) when its target is the first
// call's, in the tx prewarm set (armed tp_pw_* list, else sx_warm) or
// already counted, else cold once. targets: ncalls address words;
// creates[k] = 1 for a CREATE call (no target, no access charge).
// targets is an arena array (below 2^47), creates holds ncalls bytes.
@span(creates, ncalls) @pre(targets < TP_PTR_MAX && ncalls <= TP_MAXCALLS) fn tp_aa_access_gas(targets: u64, creates: u64, ncalls: u64) -> Gas {
    let armed = tp_pw_on;
    tp_pw_on = 0;
    if ncalls <= 1 {
        return 0;
    }
    let cold = gp(GP_COLD_ACCOUNT);
    let warm = gp(GP_WARM);
    if tempo_before(Fork.T14) {
        return tp_mul(cold, ncalls - 1);
    }
    let g = 0;
    let k = 1;
    while k < ncalls fuel 65536 {
        if load8(creates + k) == 0 {
            let t = targets + 32 * k;
            let same = 0;
            if load8(creates) == 0 && w_eq(t, targets) {
                same = 1;
            }
            let j = 1;
            while same == 0 && j < k fuel 65536 {
                if j < ncalls && load8(creates + j) == 0 && w_eq(t, targets + 32 * j) {   // j < k < ncalls
                    same = 1;
                }
                j = j + 1;
            }
            if same == 0 {
                if armed == 1 {
                    same = tp_pw_has(t);
                } else {
                    same = sx_warm[sx_slot(t)] == 1;
                }
            }
            if same == 1 {
                g = tp_add(g, warm);
            } else {
                g = tp_add(g, cold);
            }
        }
        k = k + 1;
    }
    return g;
}

// The AA tx's calldata slices, call k's at tp_cdp[k] (tp_cdl[k] bytes).
// tp_cd_set is their only writer, and its @span(p, n) makes every checked
// caller prove the n bytes at p; node/handler.tl sets them per call before
// tp_aa_intrinsic reads them.
const TP_CDMAX = 1024;               // node/handler.tl's HD_MAXC
var tp_cdp: [u64; TP_CDMAX];
var tp_cdl: [u64; TP_CDMAX];

@span(p, n) fn tp_cd_set(k: u64, p: u64, n: u64) -> u64 {
    if k >= TP_CDMAX {
        rt_fatal(99); return 0;
    }
    tp_cdp[k] = p;
    tp_cdl[k] = n;
    return 0;
}

fn tp_cd_len(k: u64) -> Len {
    if k >= TP_CDMAX {
        rt_fatal(99); return 0;
    }
    return tp_cdl[k];
}

// Call k's calldata as the n-byte span tp_cd_set proved.
@trusted("tp_cdp[k] and tp_cdl[k] are stored together only by tp_cd_set, whose @span(p, n) proved the n bytes (arena memory stays mapped); halts unless n is tp_cdl[k]") @span(return, n) fn tp_cd_get(k: u64, n: u64) -> u64 {
    if k >= TP_CDMAX || tp_cdl[k] != n {
        rt_fatal(99); return 0;
    }
    return tp_cdp[k];
}

// Remaining AA intrinsic terms (handler.rs:304 steps 1, 2, 4, 6, 5-6):
// base + signature gas + access + calldata tokens * 4 + creates (CREATE +
// initcode words) + access list + EIP-7702 per-auth (+ NEW_ACCOUNT for
// nonce 0 from T1). Calldata of call k is tp_cd_get(k, tp_cd_len(k)).
// Value must be zero (caller checks). Returns the regular gas.
@span(creates, ncalls) @pre(targets < TP_PTR_MAX && ncalls <= TP_MAXCALLS) fn tp_aa_intrinsic(sig_gas: Gas, targets: u64, creates: u64, ncalls: u64, nal: u64, nkeys: u64, nauth_gas: Gas) -> u64 {
    let tokens = 0;
    let k = 0;
    while k < ncalls fuel 65536 {
        let n = tp_cd_len(k);
        let d = tp_cd_get(k, n);
        if n > 16777216 {
            rt_fatal(99); return 0;      // as the loop below runs out of fuel
        }
        let i = 0;
        while i < n fuel 16777216 {
            if span_ld8(d, n, i) == 0 {
                tokens = wadd(tokens, 1);    // no wrap: at most 4 * 2^24 * 2^16
            } else {
                tokens = wadd(tokens, 4);
            }
            i = i + 1;
        }
        k = k + 1;
    }
    return tp_aa_intrinsic_t(sig_gas, targets, creates, ncalls, nal, nkeys, nauth_gas, tokens);
}

// tp_aa_intrinsic with the calldata tokens counted by the caller (the
// count its loop makes).
@span(creates, ncalls) @pre(targets < TP_PTR_MAX && ncalls <= TP_MAXCALLS) fn tp_aa_intrinsic_t(sig_gas: Gas, targets: u64, creates: u64, ncalls: u64, nal: u64, nkeys: u64, nauth_gas: Gas, tokens: u64) -> u64 {
    let g = tp_add(tp_add(gp(GP_TX), sig_gas), tp_aa_access_gas(targets, creates, ncalls));
    let k = 0;
    while k < ncalls fuel 65536 {
        if load8(creates + k) == 1 {
            let n = tp_cd_len(k);
            if n > 16777216 {
                rt_fatal(99); return 0;  // as tp_aa_intrinsic's loop
            }
            g = tp_add(g, tp_add(gp(GP_CREATE), tp_mul(gp(GP_INITCODE_WORD), ev_words(n))));
        }
        k = k + 1;
    }
    g = tp_add(g, tp_mul(tokens, gp(GP_TX_DATA_ZERO)));
    g = tp_add(g, tp_add(tp_mul(gp(GP_TX_ACCESS_ADDR), nal), tp_mul(gp(GP_TX_ACCESS_KEY), nkeys)));
    return tp_add(g, nauth_gas);
}

// ---- in-block parallel execution: a tx's state record ---------------------
// node/import.tl runs a block's txs speculatively in worker processes forked
// from the block's state before its first tx. A worker runs each tx with
// px_rec on and exec's caches emptied first (node/handler.tl exec_par_run),
// so every node read the tx makes is a miss: each read (with its answer) and
// each write its write-back makes are appended to the record at px_buf, and
// with px_div the writes stop there (the worker's node state stays the
// block's state before its txs). The committer replays a record whose reads
// still match its own node state, in tx order (exec_par_commit).
//
// Fee windows (px_fee, node/handler.tl): the fee manager's balance of the
// fee token and its collected fees are added to by every tx. A storage
// entry touched only inside fee windows is marked additive: the committer
// writes its final value plus what the entry gained since the worker read
// it, instead of rejecting the record. The windows add and subtract only
// (the subtraction is a refund of an earlier add in the same tx), so with
// both values and every amount below 2^192 no sum wraps and the outcome
// is the same as running the tx on the committer's value.
enum PxKind {
    None,          // no entry: a kind cleared (node/handler_par_tail.tl, a read taken as seen)
    RAcct,         // a20(24) status nonce balance(32) codehash(32) load_failed live_empty hint
    RSlot,         // entry a20(24) slot(32) status value(32) additive need(32); additive 3: packed, need = least high half, most low half; 5: capped, need = most; then hint
    RExists,       // a20(24) answer
    RHasst,        // a20(24) answer
    RCc,           // a20(24) status commitment(32)
    WDestroy = 10, // a20(24)
    WCode,         // a20(24) length code (padded to 8)
    WAcct,         // a20(24) nonce balance(32) codehash(32) hint
    WCc,           // a20(24) commitment(32)
    WSlot,         // a20(24) slot(32) value(32) hint
    End,
}

var px_rec: u64;          // recording this tx (worker)
var px_div: u64;          // writes are recorded, not passed to the node
var px_keep: u64;         // worker under sender affinity: passed on as well
@range(140737488355328) var px_buf: u64;
var px_cap: u64;
var px_pos: u64;
var px_bad: u64;          // the record cannot be replayed (full, soft load, read after a write)
var px_nw: u64;           // writes recorded in this tx
var px_fee: u64;          // inside a fee window
var px_famt: u64;         // a fee window amount was 2^192 or more
var px_ser: u64;          // this tx's serial for px_ef
@range(140737488355328) var px_ef: u64;   // SX_MAXS words: per storage entry: px_ser << 3 | 1 touched in a fee or delta window | 2 outside | 4 in a delta window
@range(140737488355328) var px_dt: u64;   // delta-window slots (px_drow), then two scratch words
@capacity(PX_DMAX, drop) var px_nd: u64;   // full: no gains replayed in the tx (px_famt)
@range(140737488355328) var px_pt: u64;   // packed delta-window slots (px_prow), then scratch
@capacity(PX_PMAX, drop) var px_np: u64;   // full: no gains replayed in the tx (px_famt)
@range(140737488355328) var px_ut: u64;   // capped delta-window slots (px_urow), then scratch
@capacity(PX_UMAX, drop) var px_nu: u64;   // full: no gains replayed in the tx (px_famt)

const TP_SXSB = 4194304;    // 8 * SX_MAXS
const TP_SXAB = 524288;     // 8 * SX_MAXA

@span(return, TP_SXSB) fn px_efg() -> u64 {
    if px_ef == 0 { rt_fatal(93); return 0; }
    return px_ef;
}

fn px_room(n: u64) -> u64 {
    if tp_add(px_pos, n) > px_cap {
        px_bad = 1;
        return 0;
    }
    return 1;
}

// The record's writes and reads, at px_buf + offset: every write follows a
// px_room that kept px_pos plus its bytes within px_cap, every read is of a
// record entry px_u / px_b wrote (px_end).
@trusted("parallel-execution record: px_buf maps px_cap bytes (px_begin's @span); halts unless px_pos + 8 <= px_cap") fn px_u(v: u64) -> u64 {
    if px_buf == 0 || px_pos > px_cap || px_cap - px_pos < 8 {
        rt_fatal(99); return 0;
    }
    store64(px_buf + px_pos, v);
    px_pos = px_pos + 8;
    return 0;
}
// The sz bytes of the record at off, written below px_pos.
@trusted("parallel-execution record: px_buf maps px_cap bytes (px_begin's @span) and px_u/px_b keep px_pos <= px_cap; halts unless off + sz <= px_pos <= px_cap") @span(return, sz) fn px_ent(off: Off, sz: u64) -> u64 {
    if px_buf == 0 || px_pos > px_cap || sz > px_pos || off > px_pos - sz {
        rt_fatal(99); return 0;
    }
    return px_buf + off;
}

// n bytes at p, zero-padded to a multiple of 8
@trusted("parallel-execution record: px_buf maps px_cap bytes (px_begin's @span); halts unless px_pos + m <= px_cap; p maps n bytes (its @span)") @span(p, n) fn px_b(p: u64, n: u64) -> u64 {
    if n > TP_PTR_MAX {
        rt_fatal(99); return 0;
    }
    let m = (n + 7) & 18446744073709551608;
    if px_buf == 0 || px_pos > px_cap || px_cap - px_pos < m {
        rt_fatal(99); return 0;
    }
    if m > 0 {
        store64(px_buf + px_pos + m - 8, 0);
        ev_move(px_buf + px_pos, p, n);
    }
    px_pos = px_pos + m;
    return 0;
}

// px_begin's entry flags and window tables, on first use or at startup
// (node/handler.tl hd_static_init).
fn px_ef_alloc() -> u64 {
    if px_ef == 0 {
        px_ef = rt_alloc(8 * SX_MAXS);
    }
    return 0;
}

fn px_dt_alloc() -> u64 {
    if px_dt == 0 {
        px_dt = rt_alloc(PX_DROW * PX_DMAX + 64);
        px_pt = rt_alloc(PX_PROW * PX_PMAX + 96);
        px_ut = rt_alloc(PX_UROW * PX_UMAX + 32);
    }
    return 0;
}

@span(buf, cap) fn px_begin(buf: u64, cap: u64) -> u64 {
    px_ef_alloc();
    if buf >= TP_PTR_MAX {
        rt_fatal(99); return 0;
    }
    px_buf = buf;
    px_cap = cap;
    px_pos = 0;
    px_bad = 0;
    px_nw = 0;
    px_fee = 0;
    px_famt = 0;
    px_ser = wadd(px_ser, 1);
    px_nd = 0;
    px_np = 0;
    px_nu = 0;
    px_dt_alloc();
    tp_wbb_alloc();
    tp_pcw_on = 0;
    px_rec = 1;
    if px_keep > 1 {
        rt_fatal(99); return 0;
    }
    px_div = 1 - px_keep;
    return 0;
}

// Ends the record: its length, or 0 when it cannot be replayed. Marks the
// additive storage reads.
fn px_end() -> u64 {
    px_rec = 0;
    tp_pcw_on = 0;
    px_div = 0;
    if px_room(8) == 0 {
        return 0;
    }
    px_u(PxKind.End);
    if px_bad == 1 {
        return 0;
    }
    let p = 0;
    let j = 0;
    while p < px_pos && j < PX_SCAN fuel PX_SCAN {
        let k = PxKind(span_ld64(px_ent(p, 8), 1, 0));
        if k == PxKind.End {
            return px_pos;
        }
        if k == PxKind.RSlot {
            // a PxKind.RSlot entry: words a + 8k, k < 19 (a + 112 is limb 2 of the word at a + 96)
            let a = px_ent(p, 152);
            let se = span_ld64(a, 19, 1);
            if se >= SX_MAXS {
                rt_fatal(99); return 0;
            }
            let f = span_ld64(px_efg(), SX_MAXS, se);
            @ignore("a stored status word compared with Ok, not a call's failure") if (f >> 3) == px_ser && (f & 3) == 1 && px_famt == 0 && span_ld64(a, 19, 9) == IfRes.Ok {
                if px_np != 0 && px_prow(a + 16, a + 40) != 0 {
                    if (f & 4) != 0 && px_pneed(a + 16, a + 40, a + 80, a + 120) == 1 {
                        span_st64(a, 19, 14, 3);
                    }
                } else if px_nu != 0 && px_urow(a + 16, a + 40) != 0 {
                    if (f & 4) != 0 && px_drow(a + 16, a + 40) == 0 && px_uneed(a + 16, a + 40, a + 80, a + 120) == 1 {
                        span_st64(a, 19, 14, 5);
                    }
                } else if span_ld64(a, 19, 10) == 0 && ((f & 4) == 0 || px_need(a + 16, a + 40, a + 80, a + 120) == 1) {
                    span_st64(a, 19, 14, 1);
                }
            }
        }
        p = tp_add(p, px_oplen_at(p));
        j = j + 1;
    }
    if p < px_pos {
        rt_fatal(99); return 0;      // out of fuel, as the scan's loop traps
    }
    return 0;
}
const PX_SCAN = 1048576;     // entries a record scan visits at most

// The length of a record entry of kind k; c is its code length (PxKind.WCode).
fn px_klen(k: PxKind, c: u64) -> u64 {
    if k == PxKind.RSlot { return 160; }     // the most common kinds first
    if k == PxKind.WSlot { return 104; }
    if k == PxKind.RAcct { return 136; }
    if k == PxKind.WAcct { return 112; }
    if k == PxKind.RExists || k == PxKind.RHasst { return 40; }
    if k == PxKind.RCc { return 72; }
    if k == PxKind.WDestroy { return 32; }
    if k == PxKind.WCode { return tp_add(40, tp_add(c, 7) & 18446744073709551608); }
    if k == PxKind.WCc { return 64; }
    return 8;
}

// The length of the record entry at address a (a copy of the record): an
// entry other than PxKind.End, followed by at least PxKind.End's 8 bytes, so 40
// bytes (the shortest entry, PxKind.WDestroy, has 32).
@span(a, 40) @pre(a < TP_ADDR_MAX) fn px_oplen(a: u64) -> u64 {
    let k = PxKind(load64(a));
    if k == PxKind.WCode { return px_klen(k, load64(a + 32)); }
    return px_klen(k, 0);
}

// The length of the record entry at off of px_buf.
fn px_oplen_at(off: Off) -> u64 {
    let k = PxKind(span_ld64(px_ent(off, 8), 1, 0));
    if k == PxKind.WCode { return px_klen(k, span_ld64(px_ent(off, 40), 5, 4)); }
    return px_klen(k, 0);
}

// storage entry e is touched (state.tl found or made it)
@pre(e < SX_MAXS) fn px_touch(e: u64) -> u64 {
    let v = span_ld64(px_efg(), SX_MAXS, e);
    if (v >> 3) != px_ser {
        v = px_ser << 3;
    }
    if px_fee == 0 {
        v = v | 2;
    } else {
        v = v | 1;
        if px_fee == 2 {
            v = v | 4;
        }
    }
    span_st64(px_efg(), SX_MAXS, e, v);
    return 0;
}

// Delta windows (px_fee 2): a balance read, checked against an amount and
// written back plus or minus that amount, and nothing else (node/handler.tl
// hd_bal_add, node/pc_tip20.tl np_lg_bld and np_lg_bst). The window
// names its slot: px_dval(a20, k32, x) when the slot holds word x (with the
// value read, then with the value written), and px_dt keeps the lowest value
// each such slot took in this tx. Replayed on a value c in place of the
// value r the worker read, every value the tx gives the slot is c - r
// higher, so each check passes the same way when c - r plus the lowest value
// is still positive, and keeping every value nonzero keeps the storage gas
// of each write the same (zero to nonzero and nonzero to zero are the only
// writes priced on the values, beside original equals current, which
// compares values the same distance apart in both runs). A failed check
// (px_dfail) leaves the slot to the exact comparison: its lowest value
// becomes 0.
const PX_DROW = 88;       // a20(24) k32(32) lowest(32)
const PX_DMAX = 16;

@trusted("raw byte compare: callers pass n-byte buffers (record and row fields)") @pre(n <= 32) fn px_eqb(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 32 {
        if n - i >= 8 && load64(a + i) == load64(b + i) { i = i + 8; continue; }   // a word at a time while they agree
        if load8(a + i) != load8(b + i) { return 0; }
        i = i + 1;
    }
    return 1;
}

fn px_drow(a20: u64, k32: u64) -> u64 {
    let i = 0;
    while i < px_nd fuel PX_DMAX {
        let r = px_dt + PX_DROW * i;
        if px_eqb(r, a20, 20) == 1 && px_eqb(r + 24, k32, 32) == 1 {
            return r;
        }
        i = i + 1;
    }
    return 0;
}

fn px_dval(a20: u64, k32: u64, x: u64) -> u64 {
    if px_rec == 0 {
        return 0;
    }
    let r = px_drow(a20, k32);
    if r == 0 {
        if px_nd == PX_DMAX {
            px_famt = 1;          // no room: no gains replayed in this tx
            return 0;
        }
        r = px_dt + PX_DROW * px_nd;
        ev_move(r, a20, 20);
        ev_move(r + 24, k32, 32);
        w_copy(r + 56, x);
        px_nd = px_nd + 1;
    }
    if w_lt(x, r + 56) {
        w_copy(r + 56, x);
    }
    return 0;
}

// A check that the slot's word v is at least word m, writing nothing: the
// slot took the value v - m as far as the check is concerned.
fn px_dcheck(a20: u64, k32: u64, v: u64, m: u64) -> u64 {
    if px_rec == 0 {
        return 0;
    }
    if w_lt(v, m) {
        return px_dfail(a20, k32);
    }
    let s = px_dt + PX_DROW * PX_DMAX;
    w_sub(s, v, m);
    return px_dval(a20, k32, s);
}

fn px_dfail(a20: u64, k32: u64) -> u64 {
    if px_rec == 0 {
        return 0;
    }
    let z = px_dt + PX_DROW * PX_DMAX;
    w_store4(z, 0, 0, 0, 0);
    return px_dval(a20, k32, z);
}

// The record's slot (a20 and k32 as recorded), read as the big-endian value
// at v32, took only delta-window values: 1 with need32 (big-endian) the
// least value the committer's slot must hold for the same outcome,
// r - lowest + 1; 0 when the lowest value was 0 or no window named it.
fn px_need(a20: u64, k32: u64, v32: u64, need32: u64) -> u64 {
    let r = px_drow(a20, k32);
    if r == 0 || w_is_zero(r + 56) {
        return 0;
    }
    let s = px_dt + PX_DROW * PX_DMAX;
    let one = s + 32;
    w_from_be(s, v32, 0, 32);
    w_sub(s, s, r + 56);
    w_store4(one, 1, 0, 0, 0);
    w_add(s, s, one);
    w_to_be(need32, 0, s);
    return 1;
}

// Packed delta windows (node/handler.tl's fee AMM pool, execute_fee_swap
// and has_enough_reserve_validator_token): a slot of two u128 halves whose
// high half is only checked against amounts and subtracted from, and whose
// low half is only added to under its u128 bound. px_pval(a20, k32, hi,
// lo) when the slot holds the halves hi and lo (words), px_pcheck(a20, k32,
// hi, m) for a check that hi is at least m; px_pt keeps the lowest high half
// (less the amounts checked) and the highest low half each slot took in this
// tx. Replayed on a value c in place of the value r the worker read, while
// no half wraps every value the tx gives the slot is c - r higher as a word
// and each half moves by its own difference: each check passes the same way
// and no value is zero (storage gas) when c's high half is at least r's less
// the lowest plus 1, and the low half's bound check passes the same way when
// c's low half is at most 2^128 - 1 less what the tx added to it
// (px_pneed). A failed check (px_pfail) leaves the slot to the exact
// comparison.
const PX_PROW = 120;      // a20(24) k32(32) lowest high(32) highest low(32)
const PX_PMAX = 8;

const PX_PTB = 1056;        // PX_PROW * PX_PMAX + 96

@span(return, PX_PTB) fn px_ptg() -> u64 {
    if px_pt == 0 { rt_fatal(93); return 0; }
    return px_pt;
}

fn px_prow(a20: u64, k32: u64) -> u64 {
    let i = 0;
    while i < px_np fuel PX_PMAX {
        let r = px_pt + PX_PROW * i;
        if px_eqb(r, a20, 20) == 1 && px_eqb(r + 24, k32, 32) == 1 {
            return r;
        }
        i = i + 1;
    }
    return 0;
}

fn px_pval(a20: u64, k32: u64, hi: u64, lo: u64) -> u64 {
    if px_rec == 0 {
        return 0;
    }
    let r = px_prow(a20, k32);
    if r == 0 {
        if px_np == PX_PMAX {
            px_famt = 1;          // no room: no gains replayed in this tx
            return 0;
        }
        r = px_pt + PX_PROW * px_np;
        ev_move(r, a20, 20);
        ev_move(r + 24, k32, 32);
        w_copy(r + 56, hi);
        w_copy(r + 88, lo);
        px_np = px_np + 1;
    }
    if w_lt(hi, r + 56) {
        w_copy(r + 56, hi);
    }
    if w_lt(r + 88, lo) {
        w_copy(r + 88, lo);
    }
    return 0;
}

// A check that the slot's high half hi is at least word m, writing nothing.
fn px_pcheck(a20: u64, k32: u64, hi: u64, m: u64) -> u64 {
    if px_rec == 0 {
        return 0;
    }
    let r = px_prow(a20, k32);
    if r == 0 || w_lt(hi, m) {
        return px_pfail(a20, k32);
    }
    let s = px_pt + PX_PROW * PX_PMAX;
    w_sub(s, hi, m);
    if w_lt(s, r + 56) {
        w_copy(r + 56, s);
    }
    return 0;
}

fn px_pfail(a20: u64, k32: u64) -> u64 {
    if px_rec == 0 {
        return 0;
    }
    let z = px_pt + PX_PROW * PX_PMAX;
    w_set64(z, 0);
    px_pval(a20, k32, z, z);
    let r = px_prow(a20, k32);
    if r != 0 {
        w_set64(r + 56, 0);
    }
    return 0;
}

// The record's packed slot read as the big-endian value at v32: 1 with
// need32 the least high half (r's - lowest + 1) and the most low half
// (2^128 - 1 - (highest - r's)) the committer's slot may hold for the same
// outcome, 16 big-endian bytes each; 0 when the lowest high half was 0.
fn px_pneed(a20: u64, k32: u64, v32: u64, need32: u64) -> u64 {
    let r = px_prow(a20, k32);
    if r == 0 || w_is_zero(r + 56) {
        return 0;
    }
    let s = px_ptg() + PX_PROW * PX_PMAX;
    let one = s + 32;
    let b = s + 64;
    w_from_be(s, v32, 0, 16);
    if w_lt(s, r + 56) {
        return 0;
    }
    w_sub(s, s, r + 56);
    w_set64(one, 1);
    w_add(s, s, one);
    w_to_be(b, 0, s);
    ev_move(need32, b + 16, 16);
    w_from_be(s, v32, 16, 16);
    if w_lt(r + 88, s) {
        return 0;
    }
    w_sub(s, r + 88, s);
    w_to_be(b, 0, s);
    let i = 0;
    while i < 16 fuel 16 {
        if span_ld8(b, 32, i) != 0 {
            return 0;
        }
        span_st8(need32, 32, 16 + i, 255 - (span_ld8(b, 32, 16 + i) & 255));
        i = i + 1;
    }
    return 1;
}

// Capped delta windows (node/pc_tip20.tl's mint from T8: total_supply +=
// amount while the sum stays within supply_cap, which is read exactly): a
// slot only added to, each add checked against a bound. px_ucheck(a20, k32,
// old, amount, cap) after an add of amount to the value old passed its
// check against cap; px_ut keeps the least room (cap - (old + amount)) each
// slot left in this tx. Replayed on a value c in place of the value r the
// worker read, every value the tx gives the slot is c - r higher, so every
// check passes the same way when c is at most r plus the least room, and no
// value is zero (storage gas) when neither c nor r is (px_uneed). A check
// that failed, or one the tx never got to (px_ufail), leaves the slot to the
// exact comparison.
const PX_UROW = 96;       // a20(24) k32(32) room(32) failed(8)
const PX_UMAX = 8;

// Row i of the table.
@span(return, PX_UROW) fn px_urp(i: u64) -> u64 {
    if px_ut == 0 || i >= PX_UMAX { rt_fatal(93); return 0; }
    return px_ut + PX_UROW * i;
}

// 1 + the index of the slot's row, 0 when it has none.
fn px_ui(a20: u64, k32: u64) -> u64 {
    let i = 0;
    while i < px_nu fuel PX_UMAX {
        let r = px_ut + PX_UROW * i;
        if px_eqb(r, a20, 20) == 1 && px_eqb(r + 24, k32, 32) == 1 {
            return i + 1;
        }
        i = i + 1;
    }
    return 0;
}

fn px_urow(a20: u64, k32: u64) -> u64 {
    let j = px_ui(a20, k32);
    if j == 0 {
        return 0;
    }
    return px_ut + PX_UROW * (j - 1);
}

// 1 + the index of the slot's row, made with the most room when new; 0 when
// the table is full.
fn px_unew(a20: u64, k32: u64) -> u64 {
    let j = px_ui(a20, k32);
    if j == 0 {
        if px_nu == PX_UMAX {
            px_famt = 1;          // no room: no gains replayed in this tx
            return 0;
        }
        let r = px_ut + PX_UROW * px_nu;
        ev_move(r, a20, 20);
        ev_move(r + 24, k32, 32);
        w_store4(r + 56, PX_ONES64, PX_ONES64, PX_ONES64, PX_ONES64);
        w_st(px_urp(px_nu) + 64, 3, 0);   // the failed flag at r + 88
        px_nu = px_nu + 1;
        j = px_nu;
    }
    return j;
}
const PX_ONES64 = 18446744073709551615;

fn px_ucheck(a20: u64, k32: u64, old: u64, amount: u64, cap: u64) -> u64 {
    if px_rec == 0 {
        return 0;
    }
    let j = px_unew(a20, k32);
    if j == 0 {
        return 0;
    }
    let r = px_ut + PX_UROW * (j - 1);
    let s = px_ut + PX_UROW * PX_UMAX;
    w_add(s, old, amount);
    if w_lt(s, old) || w_lt(cap, s) {
        w_st(px_urp(j - 1) + 64, 3, 1);
        return 0;
    }
    w_sub(s, cap, s);
    if w_lt(s, r + 56) {
        w_copy(r + 56, s);
    }
    return 0;
}

fn px_ufail(a20: u64, k32: u64) -> u64 {
    if px_rec == 0 {
        return 0;
    }
    let j = px_unew(a20, k32);
    if j != 0 {
        w_st(px_urp(j - 1) + 64, 3, 1);
    }
    return 0;
}

// The record's capped slot read as the big-endian value at v32: 1 with
// need32 (big-endian) the most the committer's slot may hold for the same
// outcome, r + least room; 0 when a check failed, r is 0 or the sum wraps.
fn px_uneed(a20: u64, k32: u64, v32: u64, need32: u64) -> u64 {
    let j = px_ui(a20, k32);
    if j == 0 {
        return 0;
    }
    if w_ld(px_urp(j - 1) + 64, 3) != 0 {
        return 0;
    }
    let r = px_ut + PX_UROW * (j - 1);
    let s = px_ut + PX_UROW * PX_UMAX;
    w_from_be(s, v32, 0, 32);
    if w_is_zero(s) {
        return 0;
    }
    w_add(s, s, r + 56);
    if w_lt(s, r + 56) {
        return 0;
    }
    w_to_be(need32, 0, s);
    return 1;
}

// a fee window adds or subtracts the word w
@span(w, 32) fn px_fee_amt(w: u64) -> u64 {
    if px_rec == 1 && w_ld(w, 3) != 0 {
        px_famt = 1;
    }
    return 0;
}

@span(a20, 20) @total fn px_exists(a20: u64) -> u64 {
    let x = tp_if_exists(a20);
    if px_rec == 1 {
        px_r_ans(PxKind.RExists, a20, x);
    }
    return x;
}

@span(a20, 20) fn px_rhead(k: PxKind, a20: u64, n: u64) -> u64 {
    if px_nw != 0 {
        px_bad = 1;
    }
    if px_room(n) == 0 {
        return 0;
    }
    px_u(k);
    px_b(a20, 20);
    return 1;
}

@span(a20, 20, bal32, 32, ch32, 32) fn px_r_acct(a20: u64, st: u64, bal32: u64, ch32: u64) -> u64 {
    if px_rhead(PxKind.RAcct, a20, 136) == 1 {
        px_u(st);
        px_u(if_nonce);
        px_b(bal32, 32);
        px_b(ch32, 32);
        px_u(tp_load_failed);
        px_u(tp_live_empty);
        px_u(0);                 // hint (node/handler.tl px_hints)
    }
    return 0;
}

@span(a20, 20, k32, 32, v32, 32) fn px_r_slot(e: u64, a20: u64, k32: u64, st: u64, v32: u64) -> u64 {
    px_touch(e);
    if px_nw != 0 {
        px_bad = 1;
    }
    if px_room(160) == 1 {
        px_u(PxKind.RSlot);
        px_u(e);
        px_b(a20, 20);
        px_b(k32, 32);
        px_u(st);
        px_b(v32, 32);
        px_u(0);
        px_u(0); px_u(0); px_u(0); px_u(0);
        px_u(0);                 // hint (node/handler.tl px_hints)
    }
    return 0;
}

@span(a20, 20) fn px_r_ans(k: PxKind, a20: u64, ans: u64) -> u64 {
    if px_rhead(k, a20, 40) == 1 {
        px_u(ans);
    }
    return 0;
}

@span(a20, 20, h32, 32) fn px_r_cc(a20: u64, st: u64, h32: u64) -> u64 {
    if px_rhead(PxKind.RCc, a20, 72) == 1 {
        px_u(st);
        px_b(h32, 32);
    }
    return 0;
}

@span(a20, 20) fn px_whead(k: PxKind, a20: u64, n: u64) -> u64 {
    px_nw = wadd(px_nw, 1);
    if px_room(n) == 0 {
        return 0;
    }
    px_u(k);
    px_b(a20, 20);
    return 1;
}

// tp_write_back's node writes, through the record when px_rec is on
@span(a20, 20) @pre(a20 < TP_ADDR_MAX) fn px_destroy(a20: u64) -> u64 {
    if px_rec == 1 {
        px_whead(PxKind.WDestroy, a20, 32);
    }
    if px_div == 1 {
        return IfRes.Ok;
    }
    px_wnote(a20, 1);
    return tp_if_destroy(a20);
}

@span(a20, 20, code, n) @pre(a20 < TP_ADDR_MAX) fn px_set_code(a20: u64, code: u64, n: u64) -> u64 {
    if px_rec == 1 && px_whead(PxKind.WCode, a20, tp_add(48, n)) == 1 {
        px_u(n);
        px_b(code, n);
    }
    if px_div == 1 {
        return IfRes.Ok;
    }
    px_wnote(a20, 0);
    return tp_if_set_code(a20, code, n);
}

@span(a20, 20, bal32, 32, ch32, 32) @pre(a20 < TP_ADDR_MAX) fn px_set_account(a20: u64, nonce: Nonce, bal32: u64, ch32: CodeHash) -> u64 {
    if px_rec == 1 && px_whead(PxKind.WAcct, a20, 112) == 1 {
        px_u(nonce);
        px_b(bal32, 32);
        px_b(ch32, 32);
        px_u(0);                 // hint (node/handler.tl px_hints)
    }
    if px_div == 1 {
        return IfRes.Ok;
    }
    px_wnote(a20, 0);
    return tp_if_set_account(a20, nonce, bal32, ch32);
}

@span(a20, 20, h32, 32) @pre(a20 < TP_ADDR_MAX) fn px_set_cc(a20: u64, h32: u64) -> u64 {
    if px_rec == 1 && px_whead(PxKind.WCc, a20, 64) == 1 {
        px_b(h32, 32);
    }
    if px_div == 1 {
        return IfRes.Ok;
    }
    px_wnote(a20, 2);
    return tp_if_set_cc(a20, h32);
}

@span(a20, 20, k32, 32, v32, 32) @pre(a20 < TP_ADDR_MAX) fn px_sstore(a20: u64, k32: u64, v32: u64) -> u64 {
    if px_rec == 1 && px_whead(PxKind.WSlot, a20, 104) == 1 {
        px_b(k32, 32);
        px_b(v32, 32);
        px_u(0);                 // hint (node/handler.tl px_hints)
    }
    if px_div == 1 {
        return IfRes.Ok;
    }
    px_wnotek(a20, k32);
    return tp_if_sstore(a20, k32, v32);
}

// ---- committer written-key table (node build) ------------------------------
// While a block runs in parallel (node/import.tl imp_px_*) the committer
// notes every node write it makes (replayed records, its own reruns, system
// txs) by key hash: an account (tag 1: any account field, code, commitment
// or storage slot), a destroyed account (tag 2) or a storage slot (tag 3).
// Workers read the state as it was when they forked, so a record's read of
// a key no note covers still answers the same and its check is skipped
// (node/handler.tl exec_par_commit). A hash collision only adds a check; a
// full table answers "written" for every key.
const PX_WSN = 131072;        // entries (a power of 2), 8 bytes each
const PX_WSMAX = 98304;       // 3/4: then every key counts as written
@range(140737488355328) var px_ws: u64;    // the table (0: empty)
@range(140737488355328) var px_wsl: u64;   // used entries' indices, to clear them
@capacity(PX_WSMAX, drop) var px_wsu: u64;
var px_wson: u64;             // 1: the committer notes its node writes

const PX_WSB = 1048576;     // 8 * PX_WSN
const PX_WSLB = 786432;     // 8 * PX_WSMAX

@span(return, PX_WSB) fn px_wsg() -> u64 {
    if px_ws == 0 { rt_fatal(93); return 0; }
    return px_ws;
}

@span(return, PX_WSLB) fn px_wslg() -> u64 {
    if px_wsl == 0 { rt_fatal(93); return 0; }
    return px_wsl;
}


// The note key of account a20 with tag (px_wha) and of its slot k32 (px_whk).
@span(a20, 20) fn px_wh0(a20: u64, tag: u64) -> u64 {
    // a20's 20 bytes as three 8-byte loads (bytes 0..8, 8..16, 12..20)
    return load64(a20) ^ wmul(load64(a20 + 8), SX_K3) ^ wmul(load64(a20 + 12) ^ tag, SX_K2);
}
@span(a20, 20) @pre(a20 < TP_ADDR_MAX) fn px_wha(a20: u64, tag: u64) -> u64 {
    let h = sx_mix(px_wh0(a20, tag));
    if h == 0 {
        return 1;
    }
    return h;
}
// px_whk's account half of the last account and tag it hashed: most slot
// notes and lookups are one token's balances.
var px_wk0: u64;
var px_wk1: u64;
var px_wk2: u64;
var px_wkt: u64;
var px_wkh: u64;
var px_wkv: u64;              // 1: px_wkh holds the account half
@span(a20, 20, k32, 32) @pre(a20 < TP_ADDR_MAX) fn px_whk(a20: u64, k32: u64, tag: u64) -> u64 {
    let a0 = load64(a20);
    let a1 = load64(a20 + 8);
    let a2 = load64(a20 + 12);
    let ha = px_wkh;
    if px_wkv == 0 || a0 != px_wk0 || a1 != px_wk1 || a2 != px_wk2 || tag != px_wkt {
        ha = sx_mix(a0 ^ wmul(a1, SX_K3) ^ wmul(a2 ^ tag, SX_K2));   // px_wh0's
        px_wk0 = a0;
        px_wk1 = a1;
        px_wk2 = a2;
        px_wkt = tag;
        px_wkh = ha;
        px_wkv = 1;
    }
    let h = ha ^ wmul(w_ld(k32, 0), SX_K1) ^ wmul(w_ld(k32, 1), SX_K3) ^ wmul(w_ld(k32, 2), SX_K2) ^ wmul(w_ld(k32, 3), 0x2545F4914F6CDD1D);
    h = sx_mix(h);
    if h == 0 {
        return 1;
    }
    return h;
}

fn px_wput(h: u64) -> u64 {
    if px_wsu >= PX_WSMAX {
        return 0;
    }
    let ws = px_wsg();
    let i = h & (PX_WSN - 1);
    let n = 0;
    while span_ld64(ws, PX_WSN, i) != 0 && n < PX_WSN fuel PX_WSN {
        if span_ld64(ws, PX_WSN, i) == h {
            return 0;
        }
        i = (i + 1) & (PX_WSN - 1);
        n = n + 1;
    }
    if n == PX_WSN && span_ld64(ws, PX_WSN, i) != 0 {
        rt_fatal(99); return 0;      // out of fuel, as the probe loop traps
    }
    span_st64(ws, PX_WSN, i, h);
    span_st64(px_wslg(), PX_WSMAX, px_wsu, i);
    px_wsu = px_wsu + 1;
    return 0;
}

// 1 when a note covers the key hash h
fn px_whas(h: u64) -> u64 {
    if px_wsu >= PX_WSMAX {
        return 1;
    }
    let ws = px_wsg();
    let i = h & (PX_WSN - 1);
    let n = 0;
    while span_ld64(ws, PX_WSN, i) != 0 && n < PX_WSN fuel PX_WSN {
        if span_ld64(ws, PX_WSN, i) == h {
            return 1;
        }
        i = (i + 1) & (PX_WSN - 1);
        n = n + 1;
    }
    if n == PX_WSN && span_ld64(ws, PX_WSN, i) != 0 {
        rt_fatal(99); return 0;      // out of fuel, as the probe loop traps
    }
    return 0;
}

// Starts (on 1) or ends (0) the committer's notes for one block.
// The table and its used list, on first use or at startup (node/handler.tl
// hd_static_init). arena_alloc's bytes are zeroed, so the table starts empty
// without a pass over its 1 MiB.
fn px_ws_alloc() -> u64 {
    if px_ws == 0 {
        px_ws = rt_alloc(8 * PX_WSN);
        px_wsl = rt_alloc(8 * PX_WSMAX);
    }
    return 0;
}

fn px_wbegin(on: u64) -> u64 {
    px_ws_alloc();
    let j = 0;
    while j < px_wsu fuel PX_WSMAX {
        let x = span_ld64(px_wslg(), PX_WSMAX, j);
        if x >= PX_WSN {
            rt_fatal(99); return 0;
        }
        span_st64(px_wsg(), PX_WSN, x, 0);
        j = j + 1;
    }
    px_wsu = 0;
    px_wson = on;
    return 0;
}

// The committer's node write: a storage slot (k32 nonzero), else what 0
// the account's nonce, balance or code, 1 its destruction, 2 its config
// commitment. Tags: 1 account fields, 2 destroyed, 3 the slot, 4 some slot
// of the account, 5 the commitment.
@span(a20, 20) @pre(a20 < TP_ADDR_MAX) fn px_wnote(a20: u64, what: u64) -> u64 {
    if px_wson == 0 {
        return 0;
    }
    if what == 2 {
        px_wput(px_wha(a20, 5));
        return 0;
    }
    let h1 = px_wha(a20, 1);
    px_wput(h1);
    if what == 1 {
        px_wput(px_wha(a20, 2));
        px_wput(px_wha(a20, 4));
        px_wput(px_wha(a20, 5));
    } else {
        px_hm_aa = a20;
        px_hm_h1 = h1;
    }
    return 0;
}
// The same for a write of slot k32.
@span(a20, 20, k32, 32) @pre(a20 < TP_ADDR_MAX) fn px_wnotek(a20: u64, k32: u64) -> u64 {
    if px_wson == 0 {
        return 0;
    }
    let hk = px_whk(a20, k32, 3);
    let h4 = px_wha(a20, 4);
    px_wput(hk);
    px_wput(h4);
    px_hm_a = a20;
    px_hm_k = k32;
    px_hm_hk = hk;
    px_hm_h4 = h4;
    return 0;
}

// The key hashes of the write px_wnotek (px_wnote) noted last, by its
// address and slot pointers: the window owners' note of the same write
// (node/handler_par_tail.tl exec_par_onote, px_onote_a, as the node write
// goes through) takes them instead of hashing the key again. One use: the
// owners' note clears them (0: none; a hash is never 0).
var px_hm_a: u64;
var px_hm_k: u64;
var px_hm_hk: u64;
var px_hm_h4: u64;
var px_hm_aa: u64;
var px_hm_h1: u64;

// 1 when a record's read must be checked: kind PxKind.RAcct, PxKind.RExists,
// PxKind.RHasst, PxKind.RCc of the account; px_wreadk: PxKind.RSlot of slot k32.
@span(a20, 20) @pre(a20 < TP_ADDR_MAX) fn px_wread(kind: PxKind, a20: u64) -> u64 {
    if px_wson == 0 {
        return 1;
    }
    if kind == PxKind.RCc {
        return px_whas(px_wha(a20, 5));
    }
    if kind == PxKind.RHasst {
        return px_whas(px_wha(a20, 4));
    }
    if kind == PxKind.RExists {
        return px_whas(px_wha(a20, 1)) | px_whas(px_wha(a20, 4));
    }
    return px_whas(px_wha(a20, 1));
}
@span(a20, 20, k32, 32) @pre(a20 < TP_ADDR_MAX) fn px_wreadk(a20: u64, k32: u64) -> u64 {
    if px_wson == 0 {
        return 1;
    }
    return px_whas(px_whk(a20, k32, 3)) | px_whas(px_wha(a20, 2));
}

// ---- lazy state (node build) ---------------------------------------------
// state.tl calls these when it first sees an account slot or a storage
// entry. With tp_miss on (node_adapter.tl), they fill it from the node's
// state_account / state_code / state_sload, unjournaled, as pre-tx state.
// An account with nonce 0, balance 0 and no code stays not live (EIP-161).
// Code longer than the initcode limit (evm.tl EV_PAC_CODEMAX: only a
// genesis allocation holds it) copied to the state heap for this
// transaction, outside the lazy load's budget.
@event("code past the initcode limit: genesis allocations only") @span(d, n, s, n) fn tp_code_far(d: u64, s: u64, n: u64) -> u64 {
    return sx_bytes_copy(d, s, n);
}

@unspecced("fills sx_nonce[i] from if_nonce, the store value: no g[x] clause yet (its index or value is no parameter, or a call or loop ends the cell fact)") @halts("unreviewed") fn tp_miss_acct(i: u64) -> u64 {
    if i >= SX_MAXA {
        rt_fatal(99); return 0;
    }
    tp_chv[i] = 0;
    tp_wbv[i] = 0;
    if tp_pcw_on == 1 && tp_pcw_is(i) == 1 {
        sx_warm[i] = 1;              // a precompile, warm since the tx began (tp_warm_precompiles)
    }
    if tp_miss == 0 {
        tp_cc_fresh(i);
        return 0;
    }
    let b = tp_mbb();
    w_store_be32(b, sx_addr + 32 * i);
    tp_cc_load(i, b + 12);
    tp_load_failed = 0;
    tp_live_empty = 0;
    tp_cur = i;
    let st = tp_if_account(b + 12, b + 32, b + 64);
    if px_rec == 1 {
        px_r_acct(b + 12, st, b + 32, b + 64);
    }
    tp_apend[i] = tp_load_failed;
    if st != IfRes.Ok {
        return 0;
    }
    let bw = sx_bal + 32 * i;
    w_load_be32(bw, b + 32);
    sx_nonce[i] = if_nonce;
    let empty = tp_empty_hash_at(b + 64);
    tp_cmiss[i] = 0;
    tp_load_failed = 0;
    @ignore("code that cannot be read is treated as no code: the analysed-copy path is skipped") if empty == 0 && tp_if_code(b + 64) == IfRes.Ok && if_code_len != 0 {
        // the analysed copy kept by code hash (evm.tl ev_pac_get), else a
        // copy on the state heap for this transaction
        let h32 = mem_sl(tp_mbb(), 128, 64, 32);
        let cl = if_code_len;
        let code = tp_ifcode(cl);
        let c = ev_pac_get(h32, code, cl);
        if c == 0 {
            let d = sx_halloc(cl);
            if cl <= EV_PAC_CODEMAX {
                sx_bytes_copy(d, code, cl);
            } else {
                tp_code_far(d, code, cl);
            }
            c = d;
        }
        sx_code[i] = c;
        sx_clen[i] = if_code_len;
    }
    if tp_load_failed == 0 && tp_apend[i] == 0 && (empty == 1 || sx_clen[i] != 0) {
        tp_chh_alloc();
        w_copy(tp_chh + 32 * i, b + 64);
        tp_chp[i] = sx_code[i];
        tp_chl[i] = sx_clen[i];
        tp_chv[i] = 1;
        if tp_wbb != 0 {
            // the node holds these fields, so write-back skips the account
            // unless the tx changes it: a committer that reloads after a
            // record replay (px_dirty) writes no unchanged account, which
            // would note it as its own for the window (exec_par_onote) and
            // make every later record check its read; a worker's record
            // leaves it out (the committer checks the read, so the node
            // still holds these fields when the record replays)
            w_copy(tp_wbb + 32 * i, bw);
            tp_wbn[i] = sx_nonce[i];
            tp_wbc[i] = sx_code[i];
            tp_wbl[i] = sx_clen[i];
            tp_wbv[i] = 1;
        }
    }
    if tp_load_failed == 1 {
        tp_cmiss[i] = 1;
        w_copy(tp_cmiss_at(i), b + 64);
    }
    if if_nonce != 0 || w_is_zero(bw) == 0 || sx_clen[i] != 0 || tp_live_empty == 1 {
        sx_live[i] = 1;
    } else if px_exists(b + 12) == 1 {
        // An existing empty account (EIP-161): live, so EXTCODEHASH answers
        // keccak("") and a touch deletes it (state_destroy at write-back).
        sx_live[i] = 1;
    }
    return 0;
}

// The EVM loads account i's code (CALL family, EXTCODESIZE, EXTCODECOPY):
// code a lazy witness lacked is reported by the iface (revm code_by_hash).
@pre(i < SX_MAXA) fn tp_code_load(i: u64) -> u64 {
    if tp_cmiss[i] == 0 || tp_miss == 0 {
        return 0;
    }
    if px_rec == 1 {
        px_bad = 1;
    }
    tp_code_retry = 1;
    tp_cur = i;
    tp_if_code(tp_cmiss_at(i));
    tp_code_retry = 0;
    return 0;
}

// EXTCODEHASH of account i when its code was missing: the account's code
// hash (revm reads no code for it). Returns 1 with d set, else 0.
@pre(i < SX_MAXA) fn tp_code_hash(i: u64, d: u64) -> u64 {
    if tp_cmiss[i] == 0 {
        return 0;
    }
    w_from_be(d, tp_cmiss_at(i), 0, 32);
    return 1;
}

// state.tl: account slot i was found already there. A soft load of it that
// failed is retried (the iface reports the database error unless soft).
@halts("unreviewed") fn tp_hit_acct(i: u64) -> u64 {
    if i >= SX_MAXA {
        rt_fatal(99); return 0;
    }
    if tp_apend[i] == 0 || tp_warming == 1 || tp_miss == 0 {
        return 0;
    }
    if px_rec == 1 {
        px_bad = 1;
    }
    let b = tp_mbb();
    w_store_be32(b, sx_addr + 32 * i);
    tp_load_failed = 0;
    tp_cur = i;
    tp_if_account(b + 12, b + 32, b + 64);
    tp_apend[i] = tp_load_failed;
    return 0;
}

// The slot hooks' node read (state_sload) can re-enter them: in SPF zone
// builds the iface's state_sload loads through zx_sfind_tempo, which calls
// tp_miss_slot / tp_hit_slot. Each hook is a trusted three-step shell on
// that cycle; its steps before and after the read are checked.
@total fn tp_hit_slot(e: u64) -> u64 {
    if tp_hit_slot_pre(e) == 0 {
        return 0;
    }
    let b = tp_mbb();
    if_shint = 0;
    tp_if_sload(b + 12, b + 32, b + 64);
    tp_shint_keep(e);
    return tp_slot_spend(e);
}
@total fn tp_miss_slot(e: u64) -> u64 {
    if tp_miss_slot_pre(e) == 0 {
        return 0;
    }
    let b = tp_mbb();
    if_shint = 0;
    let st = tp_if_sload(b + 12, b + 32, b + 64);
    tp_shint_keep(e);
    return tp_miss_slot_post(e, st);
}

// The backend's handle of slot entry e's read (node/iface.tl if_shint),
// kept for the write-back (tp_wb_run).
@halts("unreviewed") fn tp_shint_keep(e: u64) -> u64 {
    if e >= SX_MAXS {
        rt_fatal(99); return 0;
    }
    // stamped with the cache's generation (state.tl sx_gen, bumped by
    // every sx_reset, so at every block's begin): a hint lives one block
    let h = if_shint & TP_SH_IDX;
    if h != 0 {
        h = h | ((sx_gen & 16777215) << 40);
    }
    tp_shint[e] = h;
    if_shint = 0;
    return 0;
}

// Slot entry e's hint when it was kept in this cache generation, else 0.
@halts("unreviewed") fn tp_shint_get(e: u64) -> u64 {
    if e >= SX_MAXS {
        rt_fatal(99); return 0;
    }
    let h = tp_shint[e];
    if h == 0 || (h >> 40) != (sx_gen & 16777215) {
        return 0;
    }
    return h & TP_SH_IDX;
}

// Slot entry e's soft-load mark from the read just made.
fn tp_slot_spend(e: u64) -> u64 {
    if e >= SX_MAXS {
        rt_fatal(99); return 0;
    }
    tp_spend[e] = tp_load_failed;
    return 0;
}

// state.tl: storage entry e was found already there (same retry rule):
// 1 when the node is to be read again (tp_mb set up for it).
fn tp_hit_slot_pre(e: u64) -> u64 {
    if e >= SX_MAXS {
        rt_fatal(99); return 0;
    }
    if px_rec == 1 {
        px_touch(e);
    }
    if tp_spend[e] == 0 || tp_warming == 1 || tp_miss == 0 {
        return 0;
    }
    if px_rec == 1 {
        px_bad = 1;
    }
    let a = sx_sto + SX_SE * e;
    let ai = sx_ef(e, 0);
    if ai >= SX_MAXA {
        rt_fatal(99); return 0;
    }
    let b = tp_mbb();
    w_store_be32(b, sx_addr + 32 * ai);
    w_store_be32(b + 32, a + 8);
    tp_load_failed = 0;
    tp_cur = e;
    return 1;
}

// keccak256("") = c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470
// 1 when the 32 bytes at p are keccak256(""): its words as load64 reads them.
@trusted("raw limb access: its argument is a 32-byte cell") fn tp_empty_hash_at(p: u64) -> u64 {
    if load64(p) != 0x3c23f7860146d2c5 || load64(p + 8) != 0xc003c7dcb27d7e92 {
        return 0;
    }
    if load64(p + 16) != 0x3b2782ca53b600e5 || load64(p + 24) != 0x70a4855d04d8fa7b {
        return 0;
    }
    return 1;
}

fn tp_empty_hash_byte(k: u64) -> u64 {
    if k >= 32 {
        rt_fatal(99); return 0;
    }
    let w = tp_tw(13);
    w_store4(w, 0x7bfad8045d85a470, 0xe500b653ca82273b, 0x927e7db2dcc703c0, 0xc5d2460186f7233c);
    return (w_ld(w, 3 - k / 8) >> (8 * (7 - k % 8))) & 255;
}

// state.tl made storage entry e: 1 when the node is to be read for it.
fn tp_miss_slot_pre(e: u64) -> u64 {
    if tp_miss == 0 {
        return 0;
    }
    if e >= SX_MAXS {
        rt_fatal(99); return 0;
    }
    let a = sx_sto + SX_SE * e;
    let ai = sx_ef(e, 0);
    if ai >= SX_MAXA {
        rt_fatal(99); return 0;
    }
    let b = tp_mbb();
    w_store_be32(b, sx_addr + 32 * ai);
    w_store_be32(b + 32, a + 8);
    tp_load_failed = 0;
    tp_cur = e;
    return 1;
}

// Entry e's value from the node's answer st (tp_mb as the read left it).
fn tp_miss_slot_post(e: u64, st: u64) -> u64 {
    if e >= SX_MAXS {
        rt_fatal(99); return 0;
    }
    let a = sx_sto + SX_SE * e;
    let b = tp_mbb();
    if px_rec == 1 {
        px_r_slot(e, b + 12, b + 32, st, b + 64);
    }
    tp_spend[e] = tp_load_failed;
    if st != IfRes.Ok {
        return 0;
    }
    w_load_be32(a + 40, b + 64);
    w_copy(a + 72, a + 40);
    return 0;
}

// EIP-7610 collision check for account i once state.tl's cached slots show
// no non-zero storage: with tp_miss on, slots never loaded are in the node
// state (state_has_storage: storage root != empty). An account deleted
// earlier in the block was already destroyed there. Known gap: slots the
// running tx zeroed that the node still holds read as storage (the node is
// written back only after the tx).
@halts("unreviewed") fn tp_miss_has_storage(i: u64) -> u64 {
    if tp_miss == 0 {
        return 0;
    }
    if i >= SX_MAXA {
        rt_fatal(99); return 0;
    }
    let a20 = tp_addr20(sx_addr + 32 * i, 0);
    let h = tp_if_has_storage(a20);
    if px_rec == 1 {
        px_r_ans(PxKind.RHasst, a20, h);
    }
    if h == 1 {
        return 1;
    }
    return 0;
}

// After a tx (node build: node_adapter.tl na_write_back; tempotest with the
// stub's node state): accounts the tx deleted (EIP-6780 selfdestruct,
// EIP-161 touched empty) are destroyed in the node state first (account and
// all its storage, loaded or not), then every live account (balance, nonce,
// code) and every storage slot whose value changed in the tx are written.
@range(140737488355328) var tp_wl: u64;   // tp_write_back's sorted account list (sx_lists), TP_WLN words
var tp_wln: u64;
@range(140737488355328) var tp_el: u64;   // its sorted storage entries, SX_MAXS words
const TP_WLN = 131072;       // the dirty and loaded lists' accounts, 2 * SX_MAXA

// The accounts and slots tp_write_back visits: with the dirty lists
// (state.tl sx_dl_on) the accounts the tx changed or loaded since the last
// write-back and the entries it wrote, sorted (the order of a full scan);
// else every one. Returns the entry count (tp_el), tp_wl/tp_wln set.
// Batched (tp_bat, no TL_PAR records) the lists stay unsorted, accounts
// made distinct by marks: tp_bat_add takes them in any order and the
// flush sorts the block's lists; tp_wb_sort sorts them for a tx that
// falls back to writing at once (tp_wb_unsorted is 1 until it does).
@range(140737488355328) var tp_wlm: u64;  // SX_MAXA words: tp_wlser when listed
var tp_wlser: u64;
var tp_wb_unsorted: u64;
var tp_eln: u64;

const TP_WLB = 1048576;     // 8 * TP_WLN

@span(return, TP_WLB) fn tp_wlg() -> u64 {
    if tp_wl == 0 { rt_fatal(93); return 0; }
    return tp_wl;
}

@span(return, TP_SXSB) fn tp_elg() -> u64 {
    if tp_el == 0 { rt_fatal(93); return 0; }
    return tp_el;
}

@span(return, TP_SXAB) fn tp_wlmg() -> u64 {
    if tp_wlm == 0 { rt_fatal(93); return 0; }
    return tp_wlm;
}


// The write-back lists, allocated on first use.
fn tp_wb_alloc() -> u64 {
    if tp_wl == 0 {
        tp_wl = rt_alloc(8 * TP_WLN);
        tp_el = rt_alloc(8 * SX_MAXS);
        tp_wlm = rt_alloc(8 * SX_MAXA);
    }
    return 0;
}

fn tp_wb_lists() -> u64 {
    tp_wb_alloc();
    if tp_bat == 1 && px_rec == 0 && px_div == 0 {
        return tp_wb_lists_marked();
    }
    tp_wb_unsorted = 0;
    let n = 0;
    let q = 0;
    while q < sx_dln fuel SX_MAXA {
        if n >= TP_WLN {
            rt_fatal(99); return 0;
        }
        span_st64(tp_wlg(), TP_WLN, n, sx_lw(sx_dla, SX_MAXA, q));
        n = n + 1;
        q = q + 1;
    }
    q = 0;
    while q < sx_nln fuel SX_MAXA {
        if n >= TP_WLN {
            rt_fatal(99); return 0;
        }
        span_st64(tp_wlg(), TP_WLN, n, sx_lw(sx_nl, SX_MAXA, q));
        n = n + 1;
        q = q + 1;
    }
    sx_sort(tp_wlg(), n);
    let m = 0;
    q = 0;
    while q < n fuel 131072 {
        if m >= TP_WLN {
            rt_fatal(99); return 0;
        }
        let x = span_ld64(tp_wlg(), TP_WLN, q);
        if m == 0 || span_ld64(tp_wlg(), TP_WLN, m - 1) != x {
            span_st64(tp_wlg(), TP_WLN, m, x);
            m = m + 1;
        }
        q = q + 1;
    }
    tp_wln = m;
    q = 0;
    while q < sx_dlen fuel SX_MAXS {
        span_st64(tp_elg(), SX_MAXS, q, sx_lw(sx_dle, SX_MAXS, q));
        q = q + 1;
    }
    sx_sort(tp_elg(), sx_dlen);
    tp_eln = sx_dlen;
    return sx_dlen;
}

// tp_wb_lists unsorted: each account once (marks), the entries as listed
// (sx_dle holds each once).
fn tp_wb_lists_marked() -> u64 {
    tp_wlser = wadd(tp_wlser, 1);
    let n = 0;
    let q = 0;
    while q < sx_dln fuel SX_MAXA {
        let i = sx_lw(sx_dla, SX_MAXA, q);
        if i >= SX_MAXA || n >= TP_WLN {
            rt_fatal(99); return 0;
        }
        if span_ld64(tp_wlmg(), SX_MAXA, i) != tp_wlser {
            span_st64(tp_wlmg(), SX_MAXA, i, tp_wlser);
            span_st64(tp_wlg(), TP_WLN, n, i);
            n = n + 1;
        }
        q = q + 1;
    }
    q = 0;
    while q < sx_nln fuel SX_MAXA {
        let i = sx_lw(sx_nl, SX_MAXA, q);
        if i >= SX_MAXA || n >= TP_WLN {
            rt_fatal(99); return 0;
        }
        if span_ld64(tp_wlmg(), SX_MAXA, i) != tp_wlser {
            span_st64(tp_wlmg(), SX_MAXA, i, tp_wlser);
            span_st64(tp_wlg(), TP_WLN, n, i);
            n = n + 1;
        }
        q = q + 1;
    }
    tp_wln = n;
    q = 0;
    while q < sx_dlen fuel SX_MAXS {
        span_st64(tp_elg(), SX_MAXS, q, sx_lw(sx_dle, SX_MAXS, q));
        q = q + 1;
    }
    tp_eln = sx_dlen;
    tp_wb_unsorted = 1;
    return sx_dlen;
}

// Sorts tp_wb_lists_marked's lists (distinct already) as tp_wb_lists would
// have left them.
fn tp_wb_sort() -> u64 {
    if tp_wb_unsorted == 1 {
        tp_wb_unsorted = 0;
        if tp_wln > TP_WLN || tp_eln > SX_MAXS {
            rt_fatal(99); return 0;
        }
        sx_sort(tp_wlg(), tp_wln);
        sx_sort(tp_elg(), tp_eln);
    }
    return 0;
}

// The whole cache's accounts and storage entries, the write-back's visit
// for a transaction whose dirty lists are off (builds without sx_dl_on) or
// overflowed (sx_dfull: a CREATE over existing storage, or the first
// transaction after sx_dl_on): the one whole-cache visit on the
// per-transaction path (#214); a transaction with its lists halts here.
@grant(cachescan) fn tp_wb_full_na() -> u64 {
    if sx_lists == 1 && sx_dfull == 0 {
        rt_fatal(99); return 0;
    }
    return acct_count();
}

@grant(cachescan) fn tp_wb_full_ns() -> u64 {
    if sx_lists == 1 && sx_dfull == 0 {
        rt_fatal(99); return 0;
    }
    return sto_count();
}

fn tp_write_back() -> u64 {
    if tp_bat == 1 && sx_lists == 1 && sx_dfull == 0 && px_rec == 0 && px_div == 0 && tp_wb_bat_direct() == 1 {
        sx_nl_clear();
        return tp_bat_bound();
    }
    let lists = 0;
    let ne = 0;
    if sx_lists == 1 && sx_dfull == 0 {
        lists = 1;
        ne = tp_wb_lists();
    }
    if sx_lists == 1 {
        sx_nl_clear();
    }
    let na = tp_wln;
    if lists == 0 {
        na = tp_wb_full_na();
    }
    if na > SX_MAXA || ne > SX_MAXS {
        rt_fatal(99); return 0;      // never: the lists hold distinct accounts and entries
    }
    if tp_bat == 1 {
        if lists == 1 && px_rec == 0 && px_div == 0 && tp_wb_gone(na) == 0 {
            tp_bat_add(na, ne);
            return tp_bat_bound();
        }
        // a tx that deleted an account (or a full scan): the block's
        // earlier writes go first, then this tx's as without batching
        tp_wb_sort();
        if tp_bat_flush() == IfRes.Unavailable {
            return IfRes.Unavailable;
        }
    }
    let nsto = ne;
    if lists == 0 {
        nsto = tp_wb_full_ns();
    }
    tp_wb_alloc();      // a full scan (lists 0) reads neither list, but passes them
    if tp_wb_run(lists, na, tp_wlg(), nsto, tp_elg(), 0, 1) == IfRes.Unavailable {
        return IfRes.Unavailable;
    }
    tp_cache_bound();
    return IfRes.Ok;
}

// tp_write_back's batched case (tp_bat with the dirty lists, nothing
// recorded) straight from state.tl's lists: when no listed account was
// deleted, the accounts (the dirty list, then the loaded one) and the dirty
// entries join the block's batch as tp_wb_lists_marked's copies of them
// then tp_bat_add would put them (each once per serial, in the order first
// listed; tp_bat_add's own marks drop the repeats tp_wb_lists_marked's
// would), and 1; else 0 with nothing changed, and tp_write_back runs as
// before. The copies are read only within tp_write_back, so skipping them
// changes nothing else.
fn tp_wb_bat_direct() -> u64 {
    tp_wb_alloc();
    let dn = sx_dln;
    let nn = sx_nln;
    let q = 0;
    while q < dn fuel SX_MAXA {
        let i = sx_lw(sx_dla, SX_MAXA, q);
        if i >= SX_MAXA {
            rt_fatal(99); return 0;
        }
        if acct_gone(i) == 1 {
            return 0;
        }
        q = q + 1;
    }
    q = 0;
    while q < nn fuel SX_MAXA {
        let i = sx_lw(sx_nl, SX_MAXA, q);
        if i >= SX_MAXA {
            rt_fatal(99); return 0;
        }
        if acct_gone(i) == 1 {
            return 0;
        }
        q = q + 1;
    }
    q = 0;
    while q < dn fuel SX_MAXA {
        tp_bat_acct(sx_lw(sx_dla, SX_MAXA, q));
        q = q + 1;
    }
    q = 0;
    while q < nn fuel SX_MAXA {
        tp_bat_acct(sx_lw(sx_nl, SX_MAXA, q));
        q = q + 1;
    }
    let en = sx_dlen;
    q = 0;
    while q < en fuel SX_MAXS {
        tp_bat_ent(sx_lw(sx_dle, SX_MAXS, q));
        q = q + 1;
    }
    return 1;
}

// tp_bat_add's step for account i and for entry e.
fn tp_bat_acct(i: u64) -> u64 {
    if i >= SX_MAXA {
        rt_fatal(99); return 0;
    }
    if span_ld64(tp_bamg(), SX_MAXA, i) != tp_bser {
        if tp_ban == SX_MAXA {
            rt_fatal(99); return 0;      // never: each account is listed once per serial
        }
        span_st64(tp_bamg(), SX_MAXA, i, tp_bser);
        span_st64(tp_bag(), SX_MAXA, tp_ban, i);
        tp_ban = tp_ban + 1;
    }
    return 0;
}

fn tp_bat_ent(e: u64) -> u64 {
    if e >= SX_MAXS {
        rt_fatal(99); return 0;
    }
    if span_ld64(tp_bemg(), SX_MAXS, e) != tp_bser {
        if tp_ben == SX_MAXS {
            rt_fatal(99); return 0;      // never: each entry is listed once per serial
        }
        span_st64(tp_bemg(), SX_MAXS, e, tp_bser);
        span_st64(tp_beg(), SX_MAXS, tp_ben, e);
        tp_ben = tp_ben + 1;
        w_copy(tp_beo + 32 * e, sx_ent(e) + 72);
    }
    return 0;
}

// Whether an account of the tx's list (tp_wl, n) was deleted.
@pre(n <= SX_MAXA) fn tp_wb_gone(n: u64) -> u64 {
    let q = 0;
    while q < n fuel 65536 {
        let i = span_ld64(tp_wlg(), TP_WLN, q);
        if i >= SX_MAXA {
            rt_fatal(99); return 0;
        }
        if acct_gone(i) == 1 {
            return 1;
        }
        q = q + 1;
    }
    return 0;
}

// The writes: with lists, the na accounts at al and nsto entries at el
// (else every account and entry); destroys first when destroys is 1. An
// entry is written when its value differs from its original: state.tl's
// (+72, the tx's start) when origp is 0, else origp + 32 * entry.
// al holds na words, el nsto words (a list's account slots and entries).
@pre(na <= SX_MAXA && nsto <= SX_MAXS && origp <= TP_PTR_MAX) fn tp_wb_run(lists: u64, na: u64, al: u64, nsto: u64, el: u64, origp: u64, destroys: u64) -> u64 {
    let q = 0;
    let i = 0;
    while destroys == 1 && q < na fuel SX_MAXA {
        i = q;
        if lists == 1 {
            i = span_ld64(al, na, q);
        }
        q = q + 1;
        if i >= SX_MAXA {
            rt_fatal(99); return 0;
        }
        if acct_gone(i) == 1 {
            if px_destroy(tp_addr20(acct_addr(i), 0)) == IfRes.Unavailable {
                return IfRes.Unavailable;
            }
            acct_clear_gone(i);
            tp_chv[i] = 0;
            tp_wbv[i] = 0;
        }
    }
    let bal = tp_mbb();
    let ch = tp_mbb() + 32;
    tp_wbb_alloc();
    q = 0;
    while q < na fuel SX_MAXA {
        i = q;
        if lists == 1 {
            i = span_ld64(al, na, q);
        }
        q = q + 1;
        if i >= SX_MAXA {
            rt_fatal(99); return 0;
        }
        if acct_live(i) == 0 {
            tp_wbv[i] = 0;
        } else if tp_wbv[i] == 1 && tp_wbn[i] == acct_nonce(i) && tp_wbc[i] == acct_code(i) && tp_wbl[i] == acct_code_len(i) && w_eq(tp_wbb + 32 * i, acct_balance(i)) == 1 {
            tp_n_wb_skip = wadd(tp_n_wb_skip, 1);
        } else {
            let a20 = tp_addr20(acct_addr(i), 0);
            w_to_be(bal, 0, acct_balance(i));
            if tp_chv[i] == 1 && tp_chp[i] == acct_code(i) && tp_chl[i] == acct_code_len(i) {
                // the code the node gave for this hash, or the one this
                // block already wrote: the node has it, and the account's
                // hash is all that is written
                ev_move(ch, tp_chh + 32 * i, 32);
            } else {
                keccak256(acct_code(i), acct_code_len(i), ch);
                let cl = acct_code_len(i);
                if px_set_code(a20, tp_sxcode(i, cl), cl) == IfRes.Unavailable {
                    return IfRes.Unavailable;
                }
                tp_chh_alloc();
                ev_move(tp_chh + 32 * i, ch, 32);
                tp_chp[i] = acct_code(i);
                tp_chl[i] = acct_code_len(i);
                tp_chv[i] = 1;
            }
            px_set_account(a20, acct_nonce(i), bal, ch);
            tp_wbv[i] = 1;
            tp_wbn[i] = acct_nonce(i);
            tp_wbc[i] = acct_code(i);
            tp_wbl[i] = acct_code_len(i);
            w_copy(tp_wbb + 32 * i, acct_balance(i));
        }
    }
    // TIP-1108 commitments the tx wrote, after the accounts (so each exists
    // first); a write the journal undid back to the node's value is not
    // written again.
    q = 0;
    while q < na fuel SX_MAXA {
        i = q;
        if lists == 1 {
            i = span_ld64(al, na, q);
        }
        q = q + 1;
        if i >= SX_MAXA {
            rt_fatal(99); return 0;
        }
        if tp_ccd[i] == 1 {
            tp_ccd[i] = 0;
            let ac20 = tp_addr20(acct_addr(i), 0);
            let cur = tp_mbb() + 64;
            let st = tp_if_cc(ac20, cur);
            if px_rec == 1 {
                px_r_cc(ac20, st, cur);
            }
            if st != IfRes.Ok || w_eq(cur, tp_cc_ptr(i)) == 0 {
                if px_set_cc(ac20, tp_cc_ptr(i)) == IfRes.Unavailable {
                    return IfRes.Unavailable;
                }
            }
        }
    }
    let k32 = tp_mbb() + 64;
    let v32 = tp_mbb() + 96;
    let hk = 0;
    if tp_hk_off == 0 && px_rec == 0 && px_div == 0 {
        hk = 1;
    }
    q = 0;
    while q < nsto fuel SX_MAXS {
        if hk == 1 && q % TP_HK_W == 0 {
            tp_hk_fill(lists, nsto, el, origp, q);
        }
        let e = q;
        if lists == 1 {
            e = span_ld64(el, nsto, q);
        }
        let qi = q;
        q = q + 1;
        if e >= SX_MAXS {
            rt_fatal(99); return 0;
        }
        let a = sx_ent(e);
        let o = a + 72;
        if origp != 0 {
            o = origp + 32 * e;
        }
        if w_eq(a + 40, o) == 0 {
            w_to_be(k32, 0, a + 8);
            w_to_be(v32, 0, a + 40);
            let ai = sx_ef(e, 0);
            if ai >= SX_MAXA {
                rt_fatal(99); return 0;
            }
            if hk == 1 {
                tp_hk_offer(qi);
            }
            // the entry its read found, for the backend to check and reuse
            if_shint = tp_shint_get(e);
            px_sstore(tp_addr20(acct_addr(ai), 0), k32, v32);
            if_shint = 0;
        }
    }
    return IfRes.Ok;
}

// ---- new slots' trie keys, hashed ahead (tp_hk) ---------------------------
// A store that keeps a record per slot hashes a new slot's key for its trie
// when it makes the record (store/state.tl st_smk: keccak256 of the 32-byte
// key), one at a time as tp_wb_run writes the slots. tp_wb_run instead
// hashes, TP_HK_W entries ahead, the keys of the slots it will write whose
// starting value is zero (the ones the node most likely holds no record of
// yet), eight at once (crypto/keccak.tl keccak256_many: the same digests as
// keccak256), and offers each key with its hash right before writing it
// (state_hslot_offer). The store takes the hash only for the key it was
// offered with, so a slot it already holds, or one never offered, costs at
// most a hash nobody uses, never a different result. Off while recording or
// replaying a TL_PAR block (px_rec, px_div), and for the process once a
// backend answers an offer with 0 (it takes none).
const TP_HK_W = 256;
const TP_HK_BB = 16384;          // TP_HK_W * 64: entry j's key (64j ..), its hash (64j + 32 ..)
var tp_hk_kb: [u8; 16384];
var tp_hk_f: [u8; 256];          // 1: the window's entry j was hashed
var tp_hk_s: [u8; 2048];         // keccak256_many's arrays: TP_HK_W words each
var tp_hk_l: [u8; 2048];
var tp_hk_d: [u8; 2048];
var tp_hk_q0: u64;               // the window's first entry (an index into tp_wb_run's list)
var tp_hk_off: u64;              // 1: the backend takes no offer
var tp_hk_n: u64;                // stats: hashes offered

// The window of tp_wb_run's entries q0 .. q0 + TP_HK_W (its arguments as it
// got them): each new slot's key and hash.
@pre(nsto <= SX_MAXS && origp <= TP_PTR_MAX) fn tp_hk_fill(lists: u64, nsto: u64, el: u64, origp: u64, q0: u64) -> u64 {
    tp_hk_q0 = q0;
    let kb = bufaddr(tp_hk_kb);
    let m = 0;
    let j = 0;
    while j < TP_HK_W fuel TP_HK_W {
        tp_hk_f[j] = 0;
        let q = wadd(q0, j);
        if q < nsto {
            let e = q;
            if lists == 1 {
                e = span_ld64(el, nsto, q);
            }
            if e < SX_MAXS && m < TP_HK_W {
                let a = sx_ent(e);
                let o = a + 72;
                if origp != 0 {
                    o = origp + 32 * e;
                }
                if w_eq(a + 40, o) == 0 && w_is_zero(o) == 1 {
                    let k = mem_sl(kb, TP_HK_BB, 64 * j, 64);
                    w_to_be(k, 0, a + 8);
                    span_st64(bufaddr(tp_hk_s), TP_HK_W, m, k);
                    span_st64(bufaddr(tp_hk_l), TP_HK_W, m, 32);
                    span_st64(bufaddr(tp_hk_d), TP_HK_W, m, k + 32);
                    tp_hk_f[j] = 1;
                    m = m + 1;
                }
            }
        }
        j = j + 1;
    }
    if m > 0 {
        keccak256_many(m, bufaddr(tp_hk_s), bufaddr(tp_hk_l), bufaddr(tp_hk_d));
    }
    return 0;
}

// Right before tp_wb_run writes the slot of its entry q: the key and hash
// tp_hk_fill made for it, offered to the store.
fn tp_hk_offer(q: u64) -> u64 {
    if q < tp_hk_q0 {
        return 0;
    }
    let j = q - tp_hk_q0;
    if j >= TP_HK_W {
        return 0;
    }
    if tp_hk_f[j] != 1 {
        return 0;
    }
    let k = mem_sl(bufaddr(tp_hk_kb), TP_HK_BB, 64 * j, 64);
    if state_hslot_offer(mem_sl(k, 64, 0, 32), mem_sl(k, 64, 32, 32)) == 0 {
        tp_hk_off = 1;
    }
    tp_hk_n = wadd(tp_hk_n, 1);
    return 0;
}

// ---- per-block write-back (import.tl, a follower's sequential import) ----
// With tp_bat on, tp_write_back only adds the tx's accounts and written
// entries to block lists (each once; an entry with its value at the
// block's start, state.tl's +72 when it first joins, since every earlier
// change in the block put it on a list), and tp_bat_flush writes them once:
// each live account as the per-tx path would, each entry whose value
// differs from the block's start, so a slot k txs write costs one node
// write. The node state stays at the block's start until a flush, which
// runs before anything reads it past state.tl's cache: a system tx
// (import.tl imp_exec_system_tx) and the block's end (node_adapter.tl
// exec_block_end), state.tl's cache reset (tp_bat_bound), and a
// tx that deleted an account (its destroy must follow the earlier txs'
// writes). Reads of keys the block wrote hit the cache; EIP-7610's storage
// check (tp_miss_has_storage) asks the node only for an account whose
// cached slots are all zero, and only code at that address changes its
// storage, so it has code (a collision either way) unless it was deleted,
// which flushed. Off under TL_PAR (px_rec, px_div: the committer checks
// records against the node state), deferred or sub-block building, and
// TL_WBTX=1 (the per-tx path, for A/B runs).
// TL_WBCANARY=1 skips one changed entry in the first flush that has one, so
// the state root must break (tests/node/par).
var tp_bat: u64;
var tp_bser: u64;        // the lists' serial: marks equal to it are listed
@range(140737488355328) var tp_ba: u64;    // accounts (SX_MAXA words)
@range(140737488355328) var tp_bam: u64;   // SX_MAXA words
@capacity(SX_MAXA, fatal) var tp_ban: u64;
@range(140737488355328) var tp_be: u64;    // entries (SX_MAXS words)
@range(140737488355328) var tp_bem: u64;   // SX_MAXS words
@capacity(SX_MAXS, fatal) var tp_ben: u64;
@range(140737488355328) var tp_beo: u64;   // 32 per entry: its value at the block's start
var tp_n_flush: u64;     // flushes (a count)

const TP_BEOB = 16777216;   // 32 * SX_MAXS

@span(return, TP_SXAB) fn tp_bag() -> u64 {
    if tp_ba == 0 { rt_fatal(93); return 0; }
    return tp_ba;
}

@span(return, TP_SXAB) fn tp_bamg() -> u64 {
    if tp_bam == 0 { rt_fatal(93); return 0; }
    return tp_bam;
}

@span(return, TP_SXSB) fn tp_beg() -> u64 {
    if tp_be == 0 { rt_fatal(93); return 0; }
    return tp_be;
}

@span(return, TP_SXSB) fn tp_bemg() -> u64 {
    if tp_bem == 0 { rt_fatal(93); return 0; }
    return tp_bem;
}

@span(return, TP_BEOB) fn tp_beog() -> u64 {
    if tp_beo == 0 { rt_fatal(93); return 0; }
    return tp_beo;
}


// The batch's lists, on first use or at startup (node/handler.tl hd_static_init).
fn tp_bat_alloc() -> u64 {
    if tp_ba == 0 {
        tp_ba = rt_alloc(8 * SX_MAXA);
        tp_bam = rt_alloc(8 * SX_MAXA);
        tp_be = rt_alloc(8 * SX_MAXS);
        tp_bem = rt_alloc(8 * SX_MAXS);
        tp_beo = rt_alloc(32 * SX_MAXS);
    }
    return 0;
}

@bound(64) fn tp_bat_begin(on: u64) -> u64 {
    tp_bat_reset();
    tp_bat = 0;
    if on == 0 {
        return 0;
    }
    tp_bat_alloc();
    tp_bat = 1;
    return 0;
}

// Drops the lists (a new serial).
fn tp_bat_reset() -> u64 {
    tp_bser = wadd(tp_bser, 1);
    tp_ban = 0;
    tp_ben = 0;
    return 0;
}

// The block's last flush; later write-backs (exec_block_end's) run per tx.
fn tp_bat_end() -> u64 {
    if tp_bat == 0 {
        return IfRes.Ok;
    }
    let r = tp_bat_flush();
    tp_bat = 0;
    return r;
}

@pre(na <= SX_MAXA && ne <= SX_MAXS) fn tp_bat_add(na: u64, ne: u64) -> u64 {
    let q = 0;
    while q < na fuel 65536 {
        let i = span_ld64(tp_wlg(), TP_WLN, q);
        if i >= SX_MAXA {
            rt_fatal(99); return 0;
        }
        if span_ld64(tp_bamg(), SX_MAXA, i) != tp_bser {
            if tp_ban == SX_MAXA {
                rt_fatal(99); return 0;      // never: each account is listed once per serial
            }
            span_st64(tp_bamg(), SX_MAXA, i, tp_bser);
            span_st64(tp_bag(), SX_MAXA, tp_ban, i);
            tp_ban = tp_ban + 1;
        }
        q = q + 1;
    }
    q = 0;
    while q < ne fuel 524288 {
        let e = span_ld64(tp_elg(), SX_MAXS, q);
        if e >= SX_MAXS {
            rt_fatal(99); return 0;
        }
        if span_ld64(tp_bemg(), SX_MAXS, e) != tp_bser {
            if tp_ben == SX_MAXS {
                rt_fatal(99); return 0;      // never: each entry is listed once per serial
            }
            span_st64(tp_bemg(), SX_MAXS, e, tp_bser);
            span_st64(tp_beg(), SX_MAXS, tp_ben, e);
            tp_ben = tp_ben + 1;
            w_copy(tp_beo + 32 * e, sx_ent(e) + 72);
        }
        q = q + 1;
    }
    return 0;
}

fn tp_bat_flush() -> u64 {
    if tp_bat == 0 || (tp_ban == 0 && tp_ben == 0) {
        return IfRes.Ok;
    }
    sx_sort(tp_bag(), tp_ban);
    sx_sort(tp_beg(), tp_ben);
    tct_wb_flush();
    tp_n_flush = wadd(tp_n_flush, 1);
    let r = tp_wb_run(1, tp_ban, tp_bag(), tp_ben, tp_beg(), tp_beog(), 0);
    tp_bat_reset();
    return r;
}

// tp_cache_bound, with the block's writes flushed before a cache reset.
fn tp_bat_bound() -> u64 {
    if sx_over_half() == 1 {
        if tp_bat_flush() == IfRes.Unavailable {
            return IfRes.Unavailable;
        }
    }
    tp_cache_bound();
    return IfRes.Ok;
}

// state.tl's cache lives for a block (node_adapter exec_block_begin resets
// it) and only grows, while a 500M-gas block can touch far more accounts
// (2400 gas each through access lists) than its tables hold, which ended
// the process (exit 96/97) on a valid block. Once the tx is written back
// the node state holds everything the cache does, so over half of any
// table the cache starts over and later txs load from the node state again.
// A tx alone stays far below half: the tx gas cap bounds it.
@total fn tp_cache_bound() -> u64 {
    if sx_over_half() == 0 {
        return 0;
    }
    let m = tp_miss;
    tp_miss = 0;
    sx_reset();
    tp_miss = m;
    return 0;
}
unitless tp_hk_off "a 0/1 flag (the backend takes no hash offers), not an offset";
