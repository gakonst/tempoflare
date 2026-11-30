// node handler.tl: Tempo transaction semantics around tl-exec (lane node2,
// child "handler"). Defines exec_tx (node/iface.tl's execution seam); the
// EVM part of non-0x76 transactions is tl-exec's na_exec_tx
// (exec/node_adapter.tl). Reference: tempoxyz/tempo 123d4f7
// crates/evm/src/handler.rs, handler/config.rs, fee_manager.rs,
// crates/precompiles/src/tip_fee_manager, tip20.
//
// Per transaction:
//   1. resolve the fee payer and fee token (fee_manager.rs resolve_fee_token)
//   2. execute (na_exec_tx; 0x76 batches in hd_aa, handler_aa.tl)
//   3. settle the fee (config.rs settle_transaction -> TipFeeManager
//      collect_fee_post_tx -> TIP20 transfer_fee_post_tx): the fee payer
//      pays ceil(gas_used * price / 1e12) of the fee token to the fee
//      manager, which logs Transfer(fee_payer, 0xfeec.., actual) after the
//      transaction's own logs; collected_fees[beneficiary][validator token]
//      grows by the amount (same-token route only so far).
//   4. if_logs = the receipt's RLP log list (logs.tl records + the fee log).
//
// Storage goes through state.tl (sx_*), so reads see this block's writes;
// na_write_back() pushes the fee writes to the node state.

@deterministic;

const HD_OUTCAP = 268435456;     // receipt log list bytes (mmap'd)
const HD_SCALE = 1000000000000;  // TEMPO_GAS_PRICE_SCALING_FACTOR (1e12)
// Byte sizes of the fixed scratch allocations (constants, so the checker
// gives the globals that hold them their spans: span globals).
const HD_W_BYTES = 32 * 24;      // hd_w, hd_x: 24 words
const HD_FP_BYTES = 32 * 20;     // hd_fp: 20 words
const HD_RK_BYTES = 32 * 8;      // hd_rk_w: 8 words
const HD_RW_BYTES = 32 * 16;     // hd_rw: 16 words
const HD_KAB_BYTES = 32 * 40;    // hd_kab: 40 words
const HD_KAW_BYTES = 32 * 4;     // hd_kaw: 4 words
const HD_SB_BYTES = 32 * 12;     // hd_sb: 12 words

var hd_inited: u64;
@range(140737488355328) var hd_w: u64;          // scratch words hd_w + 32k, k < 24
var hd_b: u64;          // 512 scratch bytes
var hd_out: u64;        // receipt log list
var hd_out_len: Len;
var hd_a_fm: u64;       // 20-byte constants
var hd_a_path: u64;
var hd_a_ousd: u64;
var hd_a_dex: u64;
var hd_topic: u64;      // Transfer(address,address,uint256) topic, 32 bytes
var hd_fee_token: Addr20;  // 20 bytes: resolved fee token of the current tx
var hd_fee_payer: Addr20;  // 20 bytes
var hd_fee_amt: u64;    // 32 bytes big-endian: actual spending
var hd_fee_log: u64;    // 1: append the fee Transfer log
var hd_val_tok: Addr20;    // 20 bytes: validator token of the beneficiary
var hd_k: u64;          // 32-byte key scratch
var hd_v: u64;          // 32-byte value scratch
var hd_v2: u64;
var hd_nunsup: u64;     // fee routes not modelled in state (cross-token swap)
var hd_chctx: u64;      // 32: channel open context hash of the current tx
var hd_ctx_tx: u64;     // its tx slot and sender, hashed on first use
var hd_ctx_ok: u64;
@capacity(HD_FR_MAX, drop) var hd_fr_n: u64;       // resolve_fee_context reads of the current tx (hd_fsload)
var hd_fr_a: u64;       // their accounts, 20 bytes each (HD_FR_MAX)
var hd_fr_k: u64;       // their slots, 32 bytes each
var hd_uk: u64;         // 96 scratch bytes of hd_usd

@once fn hd_init() -> u64 {
    if hd_inited == 1 {
        return 0;
    }
    hd_inited = 1;
    hd_w = nd_alloc(HD_W_BYTES);
    hd_b = nd_alloc(512);
    hd_mc = nd_mmap(HD_MC_BYTES);
    hd_out = nd_mmap(HD_OUTCAP);
    nd_pool_note(hd_out, HD_OUTCAP, ND_P_HD_OUT);
    hd_a_fm = nd_alloc(32);
    hd_a_path = nd_alloc(32);
    hd_a_ousd = nd_alloc(32);
    hd_a_dex = nd_alloc(32);
    hd_topic = nd_alloc(32);
    hd_fee_token = nd_alloc(32);
    hd_fee_payer = nd_alloc(32);
    hd_fee_amt = nd_alloc(32);
    hd_val_tok = nd_alloc(32);
    hd_k = nd_alloc(32);
    hd_v = nd_alloc(32);
    hd_v2 = nd_alloc(32);
    hd_chctx = nd_alloc(32);
    hd_fr_a = nd_alloc(HD_FR_A_BYTES);
    hd_fr_k = nd_alloc(HD_FR_K_BYTES);
    hd_uk = nd_alloc(96);
    hd_sender = nd_alloc(32);
    if hd_a_fm == 0 || hd_a_path == 0 || hd_a_dex == 0 || hd_a_ousd == 0 || hd_topic == 0 {
        exit(99);                       // nd_alloc halts rather than return 0
    }
    hd_zero(hd_a_fm, 20);
    store8(hd_a_fm, 0xfe);
    store8(hd_a_fm + 1, 0xec);
    hd_zero(hd_a_path, 20);
    store8(hd_a_path, 0x20);
    store8(hd_a_path + 1, 0xc0);
    hd_zero(hd_a_dex, 20);
    store8(hd_a_dex, 0xde);
    store8(hd_a_dex + 1, 0xc0);
    // OUSD 0x20c0000000000000000000006a37da5c996874be (hardfork constants.rs:12)
    hd_zero(hd_a_ousd, 20);
    store8(hd_a_ousd, 0x20);
    store8(hd_a_ousd + 1, 0xc0);
    hd_put64be(hd_a_ousd + 12, 0x6a37da5c996874be);
    hd_put64be(hd_topic, 0xddf252ad1be2c89b);
    hd_put64be(hd_topic + 8, 0x69c2b068fc378daa);
    hd_put64be(hd_topic + 16, 0x952ba7f163c4a116);
    hd_put64be(hd_topic + 24, 0x28f55a4df523b3ef);
    return 0;
}

// Getters of hd_init's fixed allocations for checked callers (node/handler_fee.tl).
@span(return, 32) fn hd_afm() -> u64 {
    if hd_a_fm == 0 { exit(99); }
    return hd_a_fm;
}

@span(return, 32) fn hd_ftok() -> Addr20 {
    if hd_fee_token == 0 { exit(99); }
    return hd_fee_token;
}

@span(return, 32) fn hd_vtok() -> Addr20 {
    if hd_val_tok == 0 { exit(99); }
    return hd_val_tok;
}

@span(return, 32) fn hd_fpay() -> Addr20 {
    if hd_fee_payer == 0 { exit(99); }
    return hd_fee_payer;
}

@span(return, 32) fn hd_apath() -> u64 {
    if hd_a_path == 0 { exit(99); }
    return hd_a_path;
}

@span(return, 32) fn hd_aousd() -> u64 {
    if hd_a_ousd == 0 { exit(99); }
    return hd_a_ousd;
}

@span(return, 32) fn hd_adex() -> u64 {
    if hd_a_dex == 0 { exit(99); }
    return hd_a_dex;
}

@span(return, 32) @pre(k < 24) fn hd_tw(k: u64) -> u64 {
    if hd_w == 0 { exit(99); }
    return hd_w + 32 * k;
}

// A constant n of 32 or 64 (an inlined call's argument) folds to vzero's
// ymm stores, 12, 20 and 24 to word stores (12 and 20: the last
// overlapping by four bytes).
@total @span(a, n) @pre(n <= 1048576) fn hd_zero(a: u64, n: u64) -> u64 {
    if n == 32 {
        vzero(a, 32);
        return 0;
    }
    if n == 12 {
        store64(a, 0);
        store64(a + 4, 0);
        return 0;
    }
    if n == 20 {
        store64(a, 0);
        store64(a + 8, 0);
        store64(a + 12, 0);
        return 0;
    }
    if n == 24 {
        store64(a, 0);
        store64(a + 8, 0);
        store64(a + 16, 0);
        return 0;
    }
    if n == 64 {
        vzero(a, 64);
        return 0;
    }
    return hd_zero_n(a, n);
}

@total @span(a, n) @pre(n <= 1048576) fn hd_zero_n(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && n - i >= 32 fuel 32768 {   // 32 bytes a step
        vzero(a + i, 32);
        i = i + 32;
    }
    while i < n fuel 1048576 {
        if n - i < 8 {
            break;
        }
        store64(a + i, 0);
        i = i + 8;
    }
    while i < n fuel 1048576 {
        store8(a + i, 0);
        i = i + 1;
    }
    return 0;
}

// A word at a time, then the tail (under 8 bytes) a byte at a time: two
// loops with one step each, so the instruction bound sees their trips (n
// up to 1 MiB).
@trusted("raw byte compare: callers pass two n-byte buffers; halts past 1 MiB") fn hd_eq(a: u64, b: u64, n: u64) -> u64 {
    if n > 1048576 { exit(99); }
    let i = 0;
    while i < n && n - i >= 8 fuel 131072 { if load64(a + i) != load64(b + i) { return 0; } i = i + 8; }
    let k = 0;
    while k < 8 && i + k < n fuel 8 { if load8(a + i + k) != load8(b + i + k) { return 0; } k = k + 1; }
    return 1;
}

// A constant n of 32, 20 or 64 (an inlined call's argument) compares in
// veq's chunks: one vptest and one branch.
@total @span(a, n, b, n) fn hd_eqs(a: u64, b: u64, n: u64) -> u64 {
    if n == 32 {
        return veq(a, b, 32);
    }
    if n == 20 {
        return veq(a, b, 20);
    }
    if n == 64 {
        return veq(a, b, 64);
    }
    return hd_eq(a, b, n);
}

// A constant n of 32, 28, 24, 20 or 64 (an inlined call's argument) folds
// to viszero's chunks (one vptest), 16 to two word loads.
@total @span(a, n) @pre(n <= 1048576) fn hd_iszero(a: u64, n: u64) -> u64 {
    if n == 32 {
        return viszero(a, 32);
    }
    if n == 28 {
        return viszero(a, 28);
    }
    if n == 24 {
        return viszero(a, 24);
    }
    if n == 20 {
        return viszero(a, 20);
    }
    if n == 64 {
        return viszero(a, 64);
    }
    if n == 16 {
        return (load64(a) | load64(a + 8)) == 0;
    }
    return hd_iszero_n(a, n);
}

@total @span(a, n) @pre(n <= 1048576) fn hd_iszero_n(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && n - i >= 32 fuel 32768 {   // 32 bytes a step
        if !viszero(a + i, 32) {
            return 0;
        }
        i = i + 32;
    }
    while i < n && n - i >= 8 fuel 131072 {   // a word at a time
        if load64(a + i) != 0 {
            return 0;
        }
        i = i + 8;
    }
    while i < n fuel 1048576 {
        if load8(a + i) != 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@total @span(p, 8) fn hd_put64be(p: u64, v: u64) -> u64 {
    store64(p, bswap(v));
    return 0;
}

@total @span(p, 4) fn hd_get32be(p: u64) -> u64 {
    return (load8(p) << 24) | (load8(p + 1) << 16) | (load8(p + 2) << 8) | load8(p + 3);
}

// ---- storage through state.tl ---------------------------------------------

// The account index sx_slot gives a20, through HD_AC_N direct-mapped
// entries of 8 words: a20's three raw loads, its word's three low limbs,
// the index and 1 once filled. A hit stands only while state.tl's account
// i still holds that word (sx_reset empties the table; an address is in
// it once), and then does what sx_slot's lookup does on finding it.
const HD_AC_N = 64;
var hd_ac: [u64; 512];

@span(a20, 20) fn hd_acct(a20: u64) -> u64 {
    let r0 = load64(a20);
    let r1 = load64(a20 + 8);
    let r2 = load64(a20 + 12);
    let c = 8 * (wmul(r0 ^ wmul(r1, 0x9E3779B97F4A7C15) ^ r2, 0xC2B2AE3D27D4EB4F) >> 58);
    if c + 7 < 512 && hd_ac[c + 7] == 1 && hd_ac[c] == r0 && hd_ac[c + 1] == r1 && hd_ac[c + 2] == r2 {
        let i = hd_ac[c + 6];
        if acct_known(i) && i < SX_MAXA {
            let p = acct_addr(i);
            if load64(p) == hd_ac[c + 3] && load64(p + 8) == hd_ac[c + 4] && load64(p + 16) == hd_ac[c + 5] && load64(p + 24) == 0 {
                tp_hit_acct(i);
                return i;
            }
        }
    }
    let aw = hd_tw(20);
    w_from_be(aw, a20, 0, 20);
    let ai = sx_slot(aw);
    if c + 7 < 512 {
        hd_ac[c] = r0;
        hd_ac[c + 1] = r1;
        hd_ac[c + 2] = r2;
        hd_ac[c + 3] = load64(aw);
        hd_ac[c + 4] = load64(aw + 8);
        hd_ac[c + 5] = load64(aw + 16);
        hd_ac[c + 6] = ai;
        hd_ac[c + 7] = 1;
    }
    return ai;
}

// state.tl entry of slot k32 (32 bytes) of account a20, loaded on first sight.
@effect(rawstate) @halts("unreviewed") @span(a20, 20, k32, 32) fn hd_ent(a20: u64, k32: u64) -> u64 {
    let ai = hd_acct(a20);
    let kw = hd_tw(21);
    w_from_be(kw, k32, 0, 32);
    let e = sx_sfind(0, ai, kw, 1);
    if e == 0 {
        rt_fatal(95); return 0;
    }
    if e > SX_MAXS {
        rt_fatal(95); return 0;
    }
    return e - 1;
}

@effect(rawstate) @total @span(a20, 20, k32, 32, out32, 32) fn hd_sload(a20: u64, k32: u64, out32: u64) -> u64 {
    let e = hd_ent(a20, k32);
    hd_warm(a20, e);
    w_to_be(out32, 0, sx_ent(e) + 40);
    return 0;
}

// Storage reads and writes through the EVM storage provider warm the slot
// and its account (storage/evm.rs sload_journal: account.warm()). e is
// hd_ent's entry for a20, which holds a20's account index (field 0).
@halts("unreviewed") fn hd_warm(a20: u64, e: u64) -> u64 {
    if e >= SX_MAXS {
        rt_fatal(95); return 0;
    }
    let ai = sx_ef(e, 0);
    if ai >= SX_MAXA {
        rt_fatal(96); return 0;
    }
    sx_warm_acct(ai);
    sx_warm_slot(e);
    return 0;
}

@effect(rawstate) @total @span(a20, 20, k32, 32, v32, 32) fn hd_sstore(a20: u64, k32: u64, v32: u64) -> u64 {
    let e = hd_ent(a20, k32);
    hd_warm(a20, e);
    let vw = hd_tw(22);
    w_from_be(vw, v32, 0, 32);
    if w_eq(vw, sx_ent(e) + 40) == 0 {
        sx_sto_write(e, vw);
    }
    return 0;
}

// The mapping-slot digests by preimage: HD_MC_N direct-mapped entries for
// hd_map, then HD_MC_N for hd_map2, 128 bytes each: the padded key's four
// words, the slot (hd_map; three zero words after it) or base32's four
// words (hd_map2), the digest, and 1 once filled. A hit compares all of it,
// so the result is always the hash's; keys of 20 or 32 bytes only. 2^18
// entries a half (32 MB each, mmap'd: untouched pages cost nothing): a
// block's senders, recipients and their nonce keys come back blocks later,
// past what 4,096 entries kept.
const HD_MC_N = 262144;
const HD_MC_BYTES = 2 * HD_MC_N * 128;  // hd_mc
const HD_MC_SH = 46;     // 64 - log2(HD_MC_N)
var hd_mc: u64;
var hd_mc_hit: u64;     // lookups that found their digest (stats)
var hd_mc_miss: u64;

@span(return, 512) fn hd_bp() -> u64 {
    if hd_b == 0 { exit(99); }
    return hd_b;
}

@span(return, 67108864) fn hd_mcp() -> u64 {
    if hd_mc == 0 { exit(99); }
    return hd_mc;
}

// b[0..32] = pad32(key[0..klen]) for klen 20 or 32 (returns 1), else 0.
@total @span(b, 32, key, klen) fn hd_mkey(b: u64, key: u64, klen: u64) -> u64 {
    if klen == 20 {
        store64(b, 0);
        store64(b + 8, load64(key) << 32);
        store64(b + 16, load64(key + 4));
        store64(b + 24, load64(key + 12));
        return 1;
    }
    if klen == 32 {
        hd_cp32(b, key);
        return 1;
    }
    return 0;
}

// out32 = keccak256 of the n <= 135 bytes at src: one keccak-f[1600]
// permutation. Its static bound is computed (keccak256's @jit form at n <=
// 135), the larger of the JIT's and the generic sponge's paths: ~55k
// instructions, against ~8.8k measured on the generic path and ~2.9k on the
// JIT's.
@total @span(src, n, out32, 32) @pre(n <= 135) fn hd_kc(src: u64, n: u64, out32: u64) -> u64 {
    return keccak256(src, n, out32);
}

// out32 = keccak256(b[0..32] || second half) through the cache half at c:
// s0..s3 are the entry's second four words, and the second half is
// pad32(s0) when m is 1 (hd_map), else s0..s3 as they are; it is written to
// b[32..64] only on a miss.
@total @span(out32, 32, b, 64, c, 33554408) fn hd_mc_get(out32: u64, b: u64, c: u64, m: u64, s0: u64, s1: u64, s2: u64, s3: u64) -> u64 {
    let w0 = load64(b);
    let w1 = load64(b + 8);
    let w2 = load64(b + 16);
    let w3 = load64(b + 24);
    let x = wmul(w0 ^ w1 ^ wmul(w2, 31) ^ w3, 0x9e3779b97f4a7c15);
    x = wmul(x ^ s0 ^ wmul(s1 ^ s2 ^ s3, 0xff51afd7ed558ccd), 0x9e3779b97f4a7c15);
    let e = c + 128 * (x >> HD_MC_SH);
    // the entry's first half against b's words in one veq
    if load64(e + 96) == 1 && veq(e, b, 32) && load64(e + 32) == s0
        && load64(e + 40) == s1 && load64(e + 48) == s2 && load64(e + 56) == s3 {
        hd_cp32(out32, e + 64);
        hd_mc_hit = wadd(hd_mc_hit, 1);
        return 0;
    }
    if m == 1 {
        store64(b + 32, 0);
        store64(b + 40, 0);
        store64(b + 48, 0);
        hd_put64be(b + 56, s0);
    } else {
        store64(b + 32, s0);
        store64(b + 40, s1);
        store64(b + 48, s2);
        store64(b + 56, s3);
    }
    hd_kc(b, 64, out32);
    store64(e, w0);
    store64(e + 8, w1);
    store64(e + 16, w2);
    store64(e + 24, w3);
    store64(e + 32, s0);
    store64(e + 40, s1);
    store64(e + 48, s2);
    store64(e + 56, s3);
    hd_cp32(e + 64, out32);
    store64(e + 96, 1);
    hd_mc_miss = wadd(hd_mc_miss, 1);
    return 0;
}

// out32 = keccak256(pad32(key[0..klen]) || pad32(slot)): Solidity mapping slot.
@span(out32, 32, key, klen) @pre(klen <= 32) @total fn hd_map(out32: u64, key: u64, klen: u64, slot: u64) -> u64 {
    let b = hd_bp();
    if hd_mkey(b, key, klen) == 1 {
        return hd_mc_get(out32, b, hd_mcp(), 1, slot, 0, 0, 0);
    }
    hd_zero(b, 64);
    hd_copy(b + 32 - klen, key, klen);
    hd_put64be(b + 56, slot);
    keccak256(b, 64, out32);
    return 0;
}

// The seen slot keys hashed, noted: NonceManager's expiring_nonce_seen[h]
// slot keccak256(h || pad32(HD_SEEN)) of each replay hash h selection
// (node/propose.tl pr_seen) and the fast lane's mark (node/handler_ft.tl
// hd_ftn_seen_slot) read, one 32-byte entry of 65,536 by its bytes 24..26
// (a little-endian u16), a later key overwriting. Only such keys go in, so
// STATE_FILES=disk3's miss answer (node/state_disk3_hot.tl d3h_noted) takes
// a slot equal to its entry as some seen[h]: absent from the resident seen
// set, zero. Other builds only write it.
var hd_snk: [u8; 2097152];

@span(k32, 32) fn hd_seen_note(k32: u64) -> u64 {
    hd_copy(mem_sl(bufaddr(hd_snk), 2097152, 32 * (load64(k32 + 24) & 65535), 32), k32, 32);
    return 0;
}

// out32 = seen[h32]'s slot (keccak256(h32 || pad32(HD_SEEN))), noted.
@span(out32, 32, h32, 32) fn hd_seen_map(out32: u64, h32: u64) -> u64 {
    hd_map(out32, h32, 32, HD_SEEN);
    return hd_seen_note(out32);
}

// A recovery worker's (node/propose.tl rcw_cls), off the validator's
// thread: out64[0..32] = seen[h32]'s slot keccak256(h32 || pad32(HD_SEEN)),
// as hd_map derives it (without its memo or the note: the worker's
// copies), and out64[32..64] = keccak256 of those 32 bytes, the slot's
// hashed key. b: 64 bytes of scratch.
@span(out64, 64, h32, 32, b, 64) fn hd_seen_pair(out64: u64, h32: u64, b: u64) -> u64 {
    w_copy(b, h32);
    hd_u64_32(b + 32, HD_SEEN);
    hd_kc(b, 64, out64);
    hd_kc(out64, 32, out64 + 32);
    return 0;
}

// Selection's (node/propose.tl pr_seen): out32 = seen[h32]'s slot, noted,
// as hd_seen_map. When ok, e holds a recovery worker's (rcw_take_cls) seen
// slot (hd_seen_pair), its hashed key, the replay hash and the mempool hash
// they were derived for: when those are h32 and mh32 (the entry's now),
// the slot is e's instead of hashed again, and its hashed key is left for
// the store's next lookup of exactly the bytes at out32 (store/mpt.tl
// st_hk_hint; STATE_FILES=disk3's d3h_answer1 takes it).
@span(out32, 32, h32, 32, e, 128, mh32, 32) fn hd_seen_at(out32: u64, h32: u64, e: u64, mh32: u64, ok: u64) -> u64 {
    if ok == 0 {
        return hd_seen_map(out32, h32);
    }
    if hd_eqs(e + 64, h32, 32) == 0 || hd_eqs(e + 96, mh32, 32) == 0 {
        return hd_seen_map(out32, h32);
    }
    hd_mkey(hd_bp(), h32, 32);    // h32 in hd_map's scratch, as hd_map leaves it (node/state_disk2_hot.tl sd2h_hdkey)
    hd_copy(out32, e, 32);
    st_hk_hint(out32, e + 32);
    return hd_seen_note(out32);
}

// out32 = keccak256(pad32(key[0..klen]) || base32): nested mapping slot.
@span(out32, 32, key, klen, base32, 32) @pre(klen <= 32) @total fn hd_map2(out32: u64, key: u64, klen: u64, base32: u64) -> u64 {
    let b = hd_bp();
    if hd_mkey(b, key, klen) == 1 {
        let s0 = load64(base32);
        let s1 = load64(base32 + 8);
        let s2 = load64(base32 + 16);
        let s3 = load64(base32 + 24);
        return hd_mc_get(out32, b, hd_mcp() + 128 * HD_MC_N, 2, s0, s1, s2, s3);
    }
    hd_zero(b, 32);
    hd_copy(b + 32 - klen, key, klen);
    hd_copy(b + 32, base32, 32);
    keccak256(b, 64, out32);
    return 0;
}

// TIP-20 layout (precompiles/src/tip20/mod.rs:77, #[contract] packing:
// next_quote_token and transfer_policy_id share slot 7): currency 4,
// total_supply 8, balances 9, allowances 10, permit_nonces 11, paused 12.
const HD_T20_CURRENCY = 4;
const HD_T20_BALANCES = 9;
// TipFeeManager (tip_fee_manager/mod.rs:31): validator_tokens 0,
// user_tokens 1, collected_fees 2, pools 3.
const HD_FM_VALIDATOR = 0;
const HD_FM_USER = 1;
const HD_FM_COLLECTED = 2;

@total @span(a20, 12) fn hd_is_tip20(a20: u64) -> u64 {
    return load8(a20) == 0x20 && load8(a20 + 1) == 0xc0 && hd_iszero(a20 + 2, 10);
}

// is_valid_fee_token (evm/src/common.rs:222): TIP-20 prefix and currency
// "USD" (hd_usd as is_tip20_usd): 1 yes, 0 no, 2 Fatal (the tx is invalid).
@span(a20, 20) fn hd_valid_fee_token(a20: u64) -> u64 {
    if hd_is_tip20(a20) == 0 {
        return 0;
    }
    return hd_usd(a20, 0);
}

// ---- the transaction handler's own state accesses (txstate) ---------------
// The handler's big phase functions (hd_aa, tempo_tx_pre, hd_fee_pre,
// hd_fee_post, hd_ka_apply) touch state whose gas is the transaction's
// (intrinsic, key-authorization or fee gas), not a precompile's. They hold
// @grant(txstate), not @grant(rawstate): each access goes through one of
// these accessors (or hd_balance, hd_validator_token, hd_paused_peek,
// hd_ka_store_u64), which hold the rawstate grant and carry @effect(txstate),
// so a precompile (no txstate grant) cannot call them, and a new raw
// accessor call inside a phase function is error 90.
@grant(rawstate) @effect(txstate) @span(a20, 20, k32, 32, out32, 32) fn hd_tx_sload(a20: u64, k32: u64, out32: u64) -> u64 {
    return hd_sload(a20, k32, out32);
}

@grant(rawstate) @effect(txstate) @span(a20, 20, k32, 32, v32, 32) fn hd_tx_sstore(a20: u64, k32: u64, v32: u64) -> u64 {
    return hd_sstore(a20, k32, v32);
}

// The fee token's currency (when cur) and the payer's balance, read for
// resolve_fee_context's warm set (k32 and out32: the caller's scratch).
@grant(rawstate) @effect(txstate) @span(k32, 32, out32, 32) fn hd_tx_fee_warm(cur: u64, k32: u64, out32: u64) -> u64 {
    if cur {
        hd_zero(k32, 32);
        store8(k32 + 31, HD_T20_CURRENCY);
        hd_sload(hd_ftok(), k32, out32);
    }
    return hd_balance(hd_ftok(), hd_fpay(), out32);
}

// Warm slot kw of account slot ai (an access list entry: intrinsic gas).
@grant(rawstate) @effect(txstate) @halts("unreviewed") fn hd_tx_warm_slot(ai: u64, kw: u64) -> u64 {
    let e = sx_sfind(0, ai, kw, 1);
    if e == 0 {
        rt_fatal(95); return 0;
    }
    if e > SX_MAXS {
        rt_fatal(95); return 0;
    }
    sx_warm_slot(e - 1);
    return 0;
}

// Transient slot kk of account slot ai := kv.
@grant(rawstate) @effect(txstate) @halts("unreviewed") fn hd_tx_tset(ai: u64, kk: u64, kv: u64) -> u64 {
    let ke = sx_sfind(1, ai, kk, 1);
    if ke == 0 {
        rt_fatal(95); return 0;
    }
    if ke > SX_MAXT {
        rt_fatal(95); return 0;
    }
    sx_t_write(ke - 1, kv);
    return 0;
}

// out32 := slot k32 of a20 as it stands, unwarmed (HD_KADEBUG's trace).
@grant(rawstate) @effect(txstate) @span(a20, 20, k32, 32, out32, 32) fn hd_tx_peek(a20: u64, k32: u64, out32: u64) -> u64 {
    w_to_be(out32, 0, sx_ent(hd_ent(a20, k32)) + 40);
    return 0;
}

// ---- resolve_fee_context's reads -------------------------------------------
// The resolution functions (hd_resolve_token, hd_usd, hd_fee_cover,
// hd_fee_check) hold no rawstate grant: hd_fsload is their only storage
// read, so a cold read that skips the warm log (#141) is error 90. The thin
// raw wrappers (hd_balance, hd_validator_token, hd_paused_peek, hd_kload,
// hd_ka_store_*) carry the effect rather than a grant, so they cannot
// launder one either.
// resolve_fee_token and resolve_fee_context (fee_manager.rs, handler/config.rs)
// read through the transaction's journal: every slot they read, and its
// account, stays warm for the transaction (common.rs TempoStateAccess for
// Evm: account.warm(), slot.warm()), whether or not the token it looked at
// pays. hd_fsload reads warm and logs the read; a non-0x76 tx resolves
// before sx_tx_begin, so tempo_tx_pre replays the log in the journal. At
// most 8 reads: user token, a call's token currency (and its long-form
// data), pathUSD and OUSD balances (T13), the fee token's currency (and
// data) and balance.
const HD_FR_MAX = 16;
const HD_FR_A_BYTES = 20 * HD_FR_MAX;   // hd_fr_a
const HD_FR_K_BYTES = 32 * HD_FR_MAX;   // hd_fr_k

@grant(rawstate) @span(a20, 20, k32, 32, out32, 32) fn hd_fsload(a20: u64, k32: u64, out32: u64) -> u64 {
    hd_sload(a20, k32, out32);
    let n = hd_fr_n;
    if n < HD_FR_MAX {
        if hd_fr_a == 0 || hd_fr_k == 0 { exit(99); }
        hd_copy(hd_fr_a + 20 * n, a20, 20);
        hd_copy(hd_fr_k + 32 * n, k32, 32);
        hd_fr_n = n + 1;
    }
    return 0;
}

// The values are not used: a delta window (exec/tempo.tl px_dval) that
// names no slot.
@grant(rawstate) fn hd_fr_replay() -> u64 {
    let pf = px_fee;
    px_fee = 2;
    let i = 0;
    let n = hd_fr_n;
    while i < n && i < HD_FR_MAX fuel HD_FR_MAX {
        if hd_fr_a == 0 || hd_fr_k == 0 || hd_uk == 0 { exit(99); }
        hd_sload(hd_fr_a + 20 * i, hd_fr_k + 32 * i, hd_uk);
        i = i + 1;
    }
    px_fee = pf;
    return 0;
}

// 1 when the n bytes at p are UTF-8 (String::from_utf8, which the stored
// string's read() uses).
@span(p, n) @pre(n <= 64) fn hd_utf8_ok(p: u64, n: u64) -> u64 {
    // one byte per step: need continuation bytes still owed by the current
    // sequence, the next of which must lie in [lo, hi]
    let need = 0;
    let lo = 0x80;
    let hi = 0xbf;
    let i = 0;
    while i < n fuel 64 {
        let c = load8(p + i);
        if need != 0 {
            if c < lo || c > hi {
                return 0;
            }
            lo = 0x80;
            hi = 0xbf;
            need = need - 1;
        } else if c < 0x80 {
            need = 0;
        } else if c >= 0xc2 && c <= 0xdf {
            need = 1;
        } else if c >= 0xe0 && c <= 0xef {
            need = 2;
            if c == 0xe0 { lo = 0xa0; }
            if c == 0xed { hi = 0x9f; }
        } else if c >= 0xf0 && c <= 0xf4 {
            need = 3;
            if c == 0xf0 { lo = 0x90; }
            if c == 0xf4 { hi = 0x8f; }
        } else {
            return 0;
        }
        i = i + 1;
    }
    if need != 0 {
        return 0;
    }
    return 1;
}

// The TIP-20 currency of a20 is "USD", read warm through hd_fsload
// (common.rs is_tip20_usd, ens = 0: len() == 3 && read() == "USD";
// ensure_tip20_usd, ens = 1: read() when len() <= 31): 1 yes, 0 no, 2 Fatal.
// The stored string (storage/types/bytes_like.rs): an even slot is the short
// form, its bytes then 2 * len in the last byte, bytes past len ignored, and
// len > 31 Fatal; an odd slot is the long form, 2 * len + 1, its bytes from
// keccak(slot). read() is Fatal on bytes that are not UTF-8.
fn hd_usd(a20: u64, ens: u64) -> u64 {
    if hd_uk == 0 { exit(99); }
    let k = hd_uk;
    hd_zero(k, 32);
    store8(k + 31, HD_T20_CURRENCY);
    let v = k + 32;
    let h = k + 64;
    hd_fsload(a20, k, v);
    let b = load8(v + 31);
    let n = b / 2;
    if (b & 1) == 0 {
        if n > 31 {
            return 2;
        }
    } else {
        if hd_iszero(v, 31) == 0 || n > 31 || (n != 3 && ens == 0) {
            return 0;                // long form, len() != 3 (or > 31)
        }
        hd_zero(v, 32);
        if n > 0 {
            keccak256(k, 32, h);
            hd_fsload(a20, h, v);
        }
    }
    if n != 3 && ens == 0 {
        return 0;
    }
    if n > 31 {
        return 0;                    // unreachable: both forms returned above
    }
    if hd_utf8_ok(v, n) == 0 {
        return 2;
    }
    if n == 3 && load8(v) == 0x55 && load8(v + 1) == 0x53 && load8(v + 2) == 0x44 {
        return 1;
    }
    return 0;
}

// Balance of holder20 in token20 into out32.
@grant(rawstate) @effect(txstate) @span(token20, 20, holder20, 20, out32, 32) fn hd_balance(token20: u64, holder20: u64, out32: u64) -> u64 {
    if hd_k == 0 { exit(99); }
    let k = hd_k;
    hd_map(k, holder20, 20, HD_T20_BALANCES);
    return hd_sload(token20, k, out32);
}

// balances[holder] += d (add = 1) or -= d, d a word; returns 1 on underflow.
// A delta window (exec/tempo.tl px_dval) unless the caller opened a fee window.
@grant(rawstate) fn hd_bal_add(token20: u64, holder20: u64, d: u64, add: u64) -> u64 {
    let pf = px_fee;
    if pf == 0 {
        px_fee = 2;
        px_fee_amt(d);
    }
    let k = hd_tw(10);
    hd_map(k, holder20, 20, HD_T20_BALANCES);
    let v = hd_tw(11);
    hd_sload(token20, k, v);
    let w = hd_tw(12);
    w_from_be(w, v, 0, 32);
    px_dval(token20, k, w);
    if add == 1 {
        w_add(w, w, d);
    } else {
        if w_lt(w, d) {
            px_dfail(token20, k);
            px_fee = pf;
            return 1;
        }
        w_sub(w, w, d);
    }
    px_dval(token20, k, w);
    w_to_be(v, 0, w);
    hd_sstore(token20, k, v);
    px_fee = pf;
    return 0;
}

// ---- fee token resolution (fee_manager.rs resolve_fee_token) --------------

// The calls of tx as (to20 or 0 for create, data, len) through hd_call_*.
var hd_ncalls: u64;
var hd_cto: [u64; 1024];
var hd_cdata: [u64; 1024];
var hd_clen: [u64; 1024];
var hd_ctol: [u64; 1024];     // byte length of hd_cto[k] (pl of the decoded to)
@trusted("hd_cto[k] is 0 (a create) or po[tf], the decoded to of call k, and hd_ctol[k] its length pl[tf] (hd_calls_of, their only stores); halts unless k < hd_ncalls, the pointer is nonzero and its length is 20") @span(return, 20) @pre(k < 1024) fn hd_cto_at(k: u64) -> u64 {
    if k >= hd_ncalls { exit(95); }
    let p = hd_cto[k];
    if p == 0 || hd_ctol[k] != 20 { exit(95); }
    return p;
}

@trusted("hd_cdata[k] is po[df], the decoded data of call k, hd_clen[k] bytes (hd_calls_of stores both); halts unless k < hd_ncalls and n <= hd_clen[k]") @span(return, n) @pre(k < 1024) fn hd_cdata_at(k: u64, n: u64) -> u64 {
    if k >= hd_ncalls { exit(95); }
    if n > hd_clen[k] { exit(95); }
    return hd_cdata[k];
}

fn hd_calls_of(tx: u64) -> u64 {
    let ty = TxType(pool_o(tx));
    let s = pool_v(tx);
    hd_ncalls = 0;
    if ty == TxType.Tempo {
        let cs = fld(s, 4);
        let k = 0;
        while k < pool_l(cs) && k < 1024 fuel 1024 {
            hd_call_at(cs, k);
            k = k + 1;
        }
        hd_ncalls = k;
        return 0;
    }
    return hd_call_one(ty, s);
}

// Call k of a 0x76 tx's calls list cs into hd_cto, hd_ctol, hd_cdata and
// hd_clen (hd_calls_of; node/enc_bnd.tl eb_calls_of).
@pre(k < 1024) fn hd_call_at(cs: u64, k: u64) -> u64 {
    let c = fld(cs, k);
    let tf = fld(c, 0);
    hd_cto[k] = 0;
    hd_ctol[k] = 0;
    if pool_p(tf) != 0 {
        hd_cto[k] = pool_o(tf);
        hd_ctol[k] = pool_l(tf);
    }
    let df = fld(c, 2);
    hd_cdata[k] = pool_o(df);
    hd_clen[k] = pool_l(df);
    return 0;
}

// The one call of a tx of type ty other than 0x76 (body s): hd_calls_of's.
fn hd_call_one(ty: TxType, s: u64) -> u64 {
    let fto = 3;
    let fd = 5;
    if ty == TxType.Eip2930 {
        fto = 4; fd = 6;
    } else if ty == TxType.Eip1559 || ty == TxType.Eip7702 {
        fto = 5; fd = 7;
    }
    let tf = fld(s, fto);
    hd_cto[0] = 0;
    hd_ctol[0] = 0;
    if pool_p(tf) != 0 {
        hd_cto[0] = pool_o(tf);
        hd_ctol[0] = pool_l(tf);
    }
    let df = fld(s, fd);
    hd_cdata[0] = pool_o(df);
    hd_clen[0] = pool_l(df);
    hd_ncalls = 1;
    return 0;
}

@pre(k < 1024) fn hd_sel(k: u64) -> u64 {
    if hd_clen[k] < 4 {
        return 0;
    }
    return hd_get32be(hd_cdata_at(k, 4));
}


// swapExactAmountIn / swapExactAmountOut(tokenIn, tokenOut, uint128,
// uint128) to the DEX with a valid fee token tokenIn: into hd_fee_token, 1;
// 2 when tokenIn's currency check is Fatal (the tx is invalid).
@span(data, n) fn hd_fee_dex_in(to20: u64, data: u64, n: u64) -> u64 {
    if to20 == 0 || hd_eq(to20, hd_adex(), 20) == 0 || n < 4 + 128 {
        return 0;
    }
    let s = hd_get32be(data);
    if s != 0xf8856c0f && s != 0xf0122b75 {
        return 0;
    }
    let ok = hd_valid_fee_token(data + 16);
    if ok == 1 {
        hd_copy(hd_ftok(), data + 16, 20);
    }
    return ok;
}

// Resolves hd_fee_token for tx paid by hd_fee_payer (sender20 the signer),
// max_fee32 = gas_limit * max_fee_per_gas scaled (32 bytes BE, word in
// maxw). Returns IfRes.Ok or IfRes.Invalid (no fallback token covers max_fee).
fn hd_resolve_token(tx: u64, sender20: u64, maxw: u64) -> u64 {
    hd_fr_n = 0;
    let ty = TxType(pool_o(tx));
    let aa = ty == TxType.Tempo;
    hd_calls_of(tx);
    if aa {
        let ft = fld(pool_v(tx), T_FEE_TOKEN);
        if pool_p(ft) != 0 {
            hd_copy(hd_ftok(), pool_span(ft, 20), 20);
            return IfRes.Ok;
        }
    }
    let self_pay = hd_eq(hd_fpay(), sender20, 20);
    // setUserToken(address) to the fee manager by the payer itself (non-AA)
    if aa == 0 && self_pay && hd_ncalls > 0 && hd_cto[0] != 0 {
        let ul = hd_clen[0];
        let ut = hd_cto_at(0);
        let ud = hd_cdata_at(0, ul);
        if hd_fee_set_user(1, ut, ud, ul) {
            return IfRes.Ok;
        }
    }
    // stored user preference
    let k = hd_tw(13);
    hd_map(k, hd_fpay(), 20, HD_FM_USER);
    let v = hd_tw(14);
    hd_fsload(hd_afm(), k, v);
    if hd_iszero(v, 32) == 0 {
        hd_copy(hd_ftok(), v + 12, 20);
        return IfRes.Ok;
    }
    // inferred from TIP-20 transfer / transferWithMemo calls to one token
    if hd_ncalls > 0 && hd_cto[0] != 0 {
        let to = hd_cto_at(0);
        let can = 1;
        if aa && self_pay == 0 {
            can = 0;
        }
        let j = 0;
        while can == 1 && j < hd_ncalls && j < 1024 fuel 1024 {
            let s = hd_sel(j);
            if hd_cto[j] == 0 || hd_eq(hd_cto[j], to, 20) == 0 {
                can = 0;
            } else if s != 0xa9059cbb && s != 0x95777d59 {
                if tempo_at(Fork.T7) || s != 0x940a4e45 {
                    can = 0;
                }
            }
            j = j + 1;
        }
        if can == 1 {
            let vt = hd_valid_fee_token(to);
            if vt == 2 {
                return IfRes.Invalid;
            }
            if vt == 1 {
                hd_copy(hd_ftok(), to, 20);
                return IfRes.Ok;
            }
        }
    }
    // Stablecoin DEX swaps: tokenIn (one call for AA)
    if hd_ncalls > 0 && (aa == 0 || hd_ncalls == 1) && hd_cto[0] != 0 {
        let xl = hd_clen[0];
        let xt = hd_cto_at(0);
        let xd = hd_cdata_at(0, xl);
        let dx = hd_fee_dex_in(xt, xd, xl);
        if dx == 2 {
            return IfRes.Invalid;
        }
        if dx == 1 {
            return IfRes.Ok;
        }
    }
    if tempo_before(Fork.T13) || w_is_zero(maxw) {
        hd_copy(hd_ftok(), hd_apath(), 20);
        return IfRes.Ok;
    }
    // T13 fallback list: pathUSD, then OUSD, the first covering max_fee.
    // Each balance is only compared with max_fee: a delta-window check
    // (exec/tempo.tl px_dcheck), so a TL_PARX record stays good on any
    // balance that still covers it; one that did not is compared exactly.
    let bw = hd_tw(15);
    hd_map(k, hd_fpay(), 20, HD_T20_BALANCES);
    if hd_fee_cover(hd_apath(), k, v, bw, maxw) == 1 {
        hd_copy(hd_ftok(), hd_apath(), 20);
        return IfRes.Ok;
    }
    if hd_fee_cover(hd_aousd(), k, v, bw, maxw) == 1 {
        hd_copy(hd_ftok(), hd_aousd(), 20);
        return IfRes.Ok;
    }
    return IfRes.Invalid;
}

// 1 when token's balance slot k (value into v, word bw) covers maxw, read
// in a delta window and checked there (exec/tempo.tl px_dcheck); else 0,
// the slot left to the exact comparison (px_dfail).
fn hd_fee_cover(token: u64, k: u64, v: u64, bw: u64, maxw: u64) -> u64 {
    let pf = px_fee;
    px_fee = 2;
    hd_fsload(token, k, v);
    px_fee = pf;
    w_from_be(bw, v, 0, 32);
    if w_lt(bw, maxw) == 0 {
        px_dcheck(token, k, bw, maxw);
        return 1;
    }
    px_dfail(token, k);
    return 0;
}

// ---- resolve_fee_context checks (handler/config.rs:309) --------------------

const HD_T20_PAUSED = 12;

// Storage read outside the journal's warm set (StorageActions::disabled /
// read-only storage ctx): the value as this block sees it, nothing warmed.
@effect(rawstate) @span(a20, 20, k32, 32, out32, 32) fn hd_peek(a20: u64, k32: u64, out32: u64) -> u64 {
    let e = hd_ent(a20, k32);
    w_to_be(out32, 0, sx_ent(e) + 40);
    return 0;
}


// 1: print an FC line per hd_fee_check (tests/node/fee/run.sh sets it).
const HD_FCDEBUG = 0;
const HD_KADEBUG = 0;   // 1: print "KA ..." per keychain tx / key authorization (tests/node/keychain)
var hd_fc_last: u64;    // reason of the last hd_fee_check rejection (0: ok)
var hd_fc_ty: TxType;    // tx type of the current hd_fee_check (FC lines)

// After fee-token resolution, the rest of resolve_fee_context
// (handler/config.rs:350-372), for every tx type and fork:
//   FeeTokenNotTip20 when the resolved token lacks the 0x20c0 prefix (1);
//   validate_fee_token -> FeeTokenNotUsdCurrency when max_fee != 0 (2);
//   InsufficientFeeTokenBalance when balance(fee_token, fee_payer) <
//   max_fee = ceil(gas_limit * max_fee_per_gas / 1e12) (3).
// maxw is max_fee (word). Reads warm (hd_fsload), as the journal's reads do.
// Returns IfRes.Ok or IfRes.Invalid (the block is invalid).
fn hd_fee_check(maxw: AmountW) -> u64 {
    hd_fc_last = 0;
    if hd_is_tip20(hd_ftok()) == 0 {
        hd_fc_last = 1;
        return IfRes.Invalid;
    }
    if w_is_zero(maxw) == 0 && hd_usd(hd_ftok(), 1) != 1 {
        hd_fc_last = 2;
        return IfRes.Invalid;
    }
    let k = hd_tw(17);
    hd_map(k, hd_fpay(), 20, HD_T20_BALANCES);
    let v = hd_tw(18);
    let pf = px_fee;
    px_fee = 2;
    hd_fsload(hd_ftok(), k, v);
    px_fee = pf;
    let bw = hd_tw(19);
    w_from_be(bw, v, 0, 32);
    px_dcheck(hd_ftok(), k, bw, maxw);
    if HD_FCDEBUG == 1 {
        // "FC <block> <payer> <token> <balance> <slot> <type> <sponsored> <max_fee>" (tests/node/fee)
        put(70); put(67); put(32); put_num(load64(hd_envp() + BE_NUMBER)); put(32);
        hd_phex(hd_fpay(), 20); put(32); hd_phex(hd_ftok(), 20); put(32);
        hd_phex(v, 32); put(32);
        hd_phex(k, 32); put(32); put_num(hd_fc_ty); put(32);
        put(48 + (hd_eq(hd_fpay(), hd_snd(), 20) == 0)); put(32);
        w_to_be(hd_tw(18), 0, maxw);
        hd_phex(hd_tw(18), 32); put(10);
    }
    if w_lt(bw, maxw) && hd_rpc == 0 {
        hd_fc_last = 3;
        return IfRes.Invalid;
    }
    return IfRes.Ok;
}

// 1 when the fee token is paused (TIP20 transfer_fee_pre_tx check_not_paused,
// tip20/mod.rs:1472: FeeTokenPaused), read without warming; the word != 0.
@grant(rawstate) @effect(txstate) @span(a20, 20) fn hd_paused_peek(a20: u64) -> u64 {
    let k = hd_tw(17);
    hd_zero(k, 32);
    store8(k + 31, HD_T20_PAUSED);
    let v = hd_tw(18);
    hd_peek(a20, k, v);
    return hd_iszero(v, 32) == 0;
}

// d = ceil(gas * price / 1e12) (calc_gas_balance_spending), price a word.
@total @span(d, 32, price, 32) fn hd_spend(d: AmountW, gas: Gas, price: PriceW) -> u64 {
    // a price that fits u64 and a product that leaves room for the
    // rounding term: the same quotient in u64
    if HD_FT == 1 && w_fits64(price) {
        let p = w_low64(price);
        if p == 0 {
            w_set64(d, 0);
            return 0;
        }
        if gas <= (18446744073709551615 - (HD_SCALE - 1)) / p {
            w_set64(d, wadd(wmul(gas, p), HD_SCALE - 1) / HD_SCALE);
            return 0;
        }
    }
    w_set64(hd_tw(16), gas);
    w_mul(d, hd_tw(16), price);
    w_set64(hd_tw(16), HD_SCALE - 1);
    w_add(d, d, hd_tw(16));
    w_set64(hd_tw(16), HD_SCALE);
    w_div(d, d, hd_tw(16));
    return 0;
}

// Validator token of the block beneficiary (env coinbase): stored
// preference, else pathUSD.
@grant(rawstate) @effect(txstate) @span(env, BE_SIZE) fn hd_validator_token(env: u64) -> u64 {
    let k = hd_tw(13);
    hd_map(k, env + BE_COINBASE, 20, HD_FM_VALIDATOR);
    let v = hd_tw(14);
    hd_sload(hd_afm(), k, v);
    if hd_iszero(v, 32) {
        hd_copy(hd_vtok(), hd_apath(), 20);
    } else {
        hd_copy(hd_vtok(), v + 12, 20);
    }
    return 0;
}

// collect_fee_pre_tx (tip_fee_manager/mod.rs:158 -> TIP20 transfer_fee_pre_tx):
// the payer moves collected (word) of the fee token to the fee manager,
// inside the transaction's journal (its slots become warm). Returns 1 when
// the payer cannot cover it (the transaction is invalid). T1C+: the fee
// swap's pool liquidity is reserved in the fee manager's transient storage
// (reserve_fee_liquidity), which burn and rebalanceSwap check.
@grant(txstate) fn hd_fee_pre(coll: AmountW) -> u64 {
    hd_fp_init();
    hd_zero(hd_fhop(), 20);
    np_noncred_clear();              // resolve_fee_context: non_creditable_slots.clear()
    if w_is_zero(coll) {
        return 0;
    }
    let fw = np_fee_warm(hd_ftok(), hd_fpay(), hd_envp() + BE_COINBASE);
    if fw == 1 {
        return 1;                    // PolicyForbids
    }
    if fw == 2 {
        hd_nunsup = wadd(hd_nunsup, 1);
    }
    // validate_fee_token (config.rs:359 -> ensure_tip20_usd): the fee
    // token's currency slot is read through the journal, warm afterwards
    if hd_is_tip20(hd_ftok()) {
        let ck = hd_tw(13);
        hd_zero(ck, 32);
        store8(ck + 31, HD_T20_CURRENCY);
        hd_tx_sload(hd_ftok(), ck, hd_tw(14));
    }
    if hd_is_tip20(hd_ftok()) && hd_paused_peek(hd_ftok()) {
        return 1;                    // FeeTokenPaused
    }
    if hd_kc_on == 1 && hd_eq(hd_fpay(), hd_snd(), 20) {
        if hd_kc_spend(hd_snd(), hd_ftok(), coll) != 0 {
            return 1;
        }
    }
    hd_rw_fee(hd_ftok(), hd_fpay(), coll, 0);
    if hd_bal_add(hd_ftok(), hd_fpay(), coll, 0) != 0 {
        return 1;
    }
    px_fee = 1;
    px_fee_amt(coll);
    hd_bal_add(hd_ftok(), hd_afm(), coll, 1);
    px_fee = 0;
    // plan_fee_route + reserve_fee_liquidity (amm.rs:587, mod.rs:190): the
    // route is fixed here from max_amount = coll; no route is invalid.
    hd_validator_token(hd_envp());
    if hd_fee_route(hd_ftok(), hd_vtok(), coll) == 0 {
        return 1;
    }
    if hd_fee_reserve() != 0 {
        return 1;
    }
    if tempo_at(Fork.T7) {
        hd_noncred_set();
    }
    return 0;
}

// collect_fee (T7, a fee collected): NonCreditableSlots::initialize with the
// fee payer, the fee token and, when the payer is the sender signing with an
// access key that enforces limits, that key.
fn hd_noncred_set() -> u64 {
    np_noncred_init();
    if np_nc_s1 == 0 || np_nc_s2 == 0 { exit(99); }   // np_noncred_init allocates both
    let s1 = np_nc_s1;
    let s2 = np_nc_s2;
    hd_map(s1, hd_fpay(), 20, T20_BAL);
    let hk = 0;
    if hd_kc_on == 1 && hd_eq(hd_fpay(), hd_snd(), 20) {
        hk = hd_kc_row(hd_snd(), hd_ftok(), s2);
    }
    return np_noncred_set(hd_ftok(), hd_akc(), s1, hk, s2);
}

// collect_fee_post_tx (mod.rs:234 -> transfer_fee_post_tx): refund
// coll - actual to the payer, credit collected_fees[beneficiary][validator
// token] with actual (same-token route; cross-token AMM swaps at 9970/10000
// counted in hd_nunsup), and arm the Transfer(payer, fee manager, actual) log.
@grant(txstate) @span(env, BE_SIZE) fn hd_fee_post(actual_in: AmountW, coll: AmountW, env: u64) -> u64 {
    hd_fp_init();
    // private copy: callers' scratch words (hd_xw) are reused by the
    // keychain refund below
    let actual: AmountW = hd_fpw(0);
    w_copy(actual, actual_in);
    if w_is_zero(coll) && w_is_zero(actual) == 0 {
        return 0;
    }
    if w_is_zero(actual) && w_eq(coll, actual) {
        return 0;
    }
    hd_fee_log = 1;
    w_to_be(hd_fee_amt, 0, actual);
    let refund: AmountW = hd_fpw(1);
    w_sub(refund, coll, actual);
    if w_is_zero(refund) == 0 {
        if hd_kc_on == 1 && hd_eq(hd_fpay(), hd_snd(), 20) {
            hd_kc_refund(hd_snd(), hd_ftok(), refund);
        }
        hd_rw_fee(hd_ftok(), hd_fpay(), refund, 1);
        px_fee = 1;
        px_fee_amt(refund);
        hd_bal_add(hd_ftok(), hd_afm(), refund, 0);
        px_fee = 0;
        hd_bal_add(hd_ftok(), hd_fpay(), refund, 1);
    }
    if w_is_zero(actual) {
        return 0;
    }
    hd_validator_token(env);
    // mod.rs:234: same token, else the AMM swap at M = 9970/10000 (direct,
    // or two hops through the route's intermediate fixed in hd_fee_pre)
    let amount: AmountW = hd_fpw(2);
    if hd_eq(hd_ftok(), hd_vtok(), 20) {
        w_copy(amount, actual);
    } else if hd_iszero(hd_fhop(), 20) {
        if hd_fee_swap(hd_ftok(), hd_vtok(), actual, amount) != 0 {
            hd_nunsup = wadd(hd_nunsup, 1);
            return 0;
        }
    } else {
        let mid: AmountW = hd_fpw(3);
        if hd_fee_swap(hd_ftok(), hd_fhop(), actual, mid) != 0 {
            hd_nunsup = wadd(hd_nunsup, 1);
            return 0;
        }
        if hd_fee_swap(hd_fhop(), hd_vtok(), mid, amount) != 0 {
            hd_nunsup = wadd(hd_nunsup, 1);
            return 0;
        }
    }
    if w_is_zero(amount) {
        return 0;
    }
    let base = hd_tw(17);
    hd_map(base, env + BE_COINBASE, 20, HD_FM_COLLECTED);
    let k = hd_tw(18);
    hd_map2(k, hd_vtok(), 20, base);
    let v = hd_tw(19);
    px_fee = 1;
    px_fee_amt(amount);
    hd_tx_sload(hd_afm(), k, v);
    let w = hd_fpw(4);
    w_from_be(w, v, 0, 32);
    w_add(w, w, amount);
    w_to_be(v, 0, w);
    hd_tx_sstore(hd_afm(), k, v);
    px_fee = 0;
    return 0;
}

// ---- fee AMM (tip_fee_manager/amm.rs) ---------------------------------------
// pools 3: Mapping<B256, Pool>, pool id keccak(abi.encode(user, validator)),
// Pool packs reserve_user_token (u128, low half) and reserve_validator_token
// (u128, high half). TIP-20 quote_token is slot 6.
const HD_FM_POOLS = 3;
const HD_T20_QUOTE = 6;

@range(140737488355328) var hd_fp: u64;       // 20 private words for fee settlement
var hd_fp_hop: Addr20;   // 20 bytes: two-hop intermediate of this tx (transient), zero = direct
var hd_fp_b: u64;     // 64 bytes scratch

@once fn hd_fp_init() -> u64 {
    if hd_fp != 0 {
        return 0;
    }
    hd_fp = nd_alloc(HD_FP_BYTES);
    hd_fp_hop = nd_alloc(32);
    hd_fp_b = nd_alloc(64);
    hd_zero(hd_fhop(), 32);
    return 0;
}

@span(return, 32) @pre(k < 20) fn hd_fpw(k: u64) -> u64 {
    if hd_fp == 0 { exit(99); }
    return hd_fp + 32 * k;
}

@span(return, 32) fn hd_fhop() -> Addr20 {
    if hd_fp_hop == 0 { exit(99); }
    return hd_fp_hop;
}

@span(return, 64) fn hd_fpb() -> u64 {
    if hd_fp_b == 0 { exit(99); }
    return hd_fp_b;
}

// out = amount_in * 9970 / 10000 (compute_amount_out)
@total @span(out, 32, a, 32) fn hd_amm_out(out: u64, a: u64) -> u64 {
    w_set64(hd_fpw(15), 9970);
    w_mul(out, a, hd_fpw(15));
    w_set64(hd_fpw(15), 10000);
    w_div(out, out, hd_fpw(15));
    return 0;
}

// Storage slot of pools[pool_id(user20, val20)] into out32.
@span(out32, 32, user20, 20, val20, 20) fn hd_pool_slot(out32: u64, user20: u64, val20: u64) -> u64 {
    let b = hd_fpb();
    hd_zero(b, 64);
    hd_copy(b + 12, user20, 20);
    hd_copy(b + 44, val20, 20);
    keccak256(b, 64, out32);
    hd_map(out32, out32, 32, HD_FM_POOLS);
    return 0;
}

// has_enough_reserve_validator_token: pool (user20, val20) holds a nonzero
// validator reserve >= amount (word). A packed delta window (exec/tempo.tl
// px_pval): a check of the validator half only.
@grant(rawstate) fn hd_pool_enough(user20: Addr20, val20: Addr20, amount: AmountW) -> u64 {
    let k = hd_fpw(5);
    hd_pool_slot(k, user20, val20);
    let v = hd_fpw(6);
    let pf = px_fee;
    px_fee = 2;
    hd_sload(hd_afm(), k, v);
    px_fee = pf;
    let r = hd_fpw(7);
    w_from_be(r, v, 0, 16);
    let u = hd_fpw(16);
    w_from_be(u, v, 16, 16);
    px_pval(hd_afm(), k, r, u);
    if hd_iszero(v, 16) {
        px_pfail(hd_afm(), k);
        return 0;
    }
    px_pcheck(hd_afm(), k, r, amount);
    return w_lt(r, amount) == 0;
}

// plan_fee_route: 1 with hd_fp_hop set (zero = same token or direct pool),
// 0 when no pool route covers compute_amount_out(max).
@grant(rawstate) fn hd_fee_route(user20: Addr20, val20: Addr20, max: AmountW) -> u64 {
    hd_zero(hd_fhop(), 20);
    if hd_eq(user20, val20, 20) {
        return 1;
    }
    let out: AmountW = hd_fpw(8);
    hd_amm_out(out, max);
    if hd_pool_enough(user20, val20, out) {
        return 1;
    }
    if tempo_before(Fork.T5) {
        return 0;
    }
    let k = hd_fpw(9);
    hd_zero(k, 32);
    store8(k + 31, HD_T20_QUOTE);
    let q = hd_fpw(10);
    hd_sload(user20, k, q);
    let mid: Addr20 = q + 12;
    if hd_iszero(mid, 20) || hd_eq(mid, val20, 20) {
        return 0;
    }
    if hd_pool_enough(user20, mid, out) == 0 {
        return 0;
    }
    let out2: AmountW = hd_fpw(11);
    hd_amm_out(out2, out);
    if hd_pool_enough(mid, val20, out2) == 0 {
        return 0;
    }
    hd_copy(hd_fhop(), mid, 20);
    return 1;
}

@grant(rawstate) @halts("unreviewed") fn hd_fm_twrite(k32: u64, v32: u64) -> u64 {
    let aw = hd_fpw(15);
    w_from_be(aw, hd_afm(), 0, 20);
    let ai = sx_slot(aw);
    let kw = hd_fpw(9);
    w_from_be(kw, k32, 0, 32);
    let vw = hd_fpw(10);
    w_from_be(vw, v32, 0, 32);
    let e = sx_sfind(1, ai, kw, 1);
    if e == 0 {
        rt_fatal(95); return 0;
    }
    if e > SX_MAXT {
        rt_fatal(95); return 0;
    }
    sx_t_write(e - 1, vw);
    return 0;
}

// execute_fee_swap: out = amount_in * M / SCALE; pool user += in, validator
// -= out. Returns 1 on insufficient liquidity or u128 overflow (state
// untouched). A packed delta window (exec/tempo.tl px_pval): the validator
// half checked and subtracted from, the user half added to.
@grant(rawstate) fn hd_fee_swap(user20: Addr20, val20: Addr20, ain: AmountW, aout: AmountW) -> u64 {
    hd_amm_out(aout, ain);
    let k = hd_fpw(12);
    hd_pool_slot(k, user20, val20);
    let v = hd_fpw(13);
    let pf = px_fee;
    px_fee = 2;
    hd_sload(hd_afm(), k, v);
    px_fee = pf;
    let rv = hd_fpw(7);
    w_from_be(rv, v, 0, 16);
    let ru = hd_fpw(14);
    w_from_be(ru, v, 16, 16);
    px_pval(hd_afm(), k, rv, ru);
    if w_lt(rv, aout) {
        px_pfail(hd_afm(), k);
        return 1;
    }
    px_pcheck(hd_afm(), k, rv, aout);
    w_sub(rv, rv, aout);
    w_add(ru, ru, ain);
    let t = hd_fpb();
    w_to_be(t, 0, ru);
    if hd_iszero(t, 16) == 0 {
        px_pfail(hd_afm(), k);
        return 1;
    }
    px_pval(hd_afm(), k, rv, ru);
    hd_copy(v + 16, t + 16, 16);
    w_to_be(t, 0, rv);
    hd_copy(v, t + 16, 16);
    px_fee = 2;
    hd_sstore(hd_afm(), k, v);
    px_fee = pf;
    return 0;
}

// ---- receipt logs ---------------------------------------------------------

// Payload length of the fee Transfer log: [addr(21), [3 topics](2 + 99), data(33)].
const HD_FEE_PLEN = 155;

// hd_out: the receipt's tail as imp_receipt_put encodes it after the
// cumulative gas (import.tl imp_px_rt's layout): its byte count (8 bytes),
// then the bloom as an RLP string (0xb9 0x01 0x00 and 256 bytes) and the
// log list, if_logs. iface.tl's if_rtail names it while if_logs points at
// its list: the bloom is the list's, written by the same call.
const HD_RT_BLOOM = 11;
const HD_RT_LOGS = 267;

fn hd_logs_build() -> u64 {
    let total = 0;
    let k = 0;
    while k < lg_n fuel LG_MAX {
        let pl_ = lg_plen(k);
        // the items' lengths add up to at most lg_hp <= LG_HEAP (lg_rlp's guards)
        if pl_ >= LG_HEAP || total >= LG_HEAP { exit(99); }
        total = total + lg_hlen(pl_) + pl_;
        k = k + 1;
    }
    if hd_fee_log == 1 {
        total = total + 2 + HD_FEE_PLEN;        // lg_hlen(HD_FEE_PLEN) == 2
    }
    if hd_out == 0 || hd_topic == 0 || hd_fee_amt == 0 { exit(99); }   // hd_init's allocations halt rather than return 0
    let bl = mem_sl(hd_out, HD_OUTCAP, HD_RT_BLOOM, 256);
    hd_bl_zero(bl);                  // node/handler_ft.tl
    let off = HD_RT_LOGS + lg_hdr_at(hd_out, HD_OUTCAP, HD_RT_LOGS, 0xc0, total);
    k = 0;
    while k < lg_n fuel LG_MAX {
        if hd_out == 0 { exit(99); }   // hd_bl_log's calls may set globals, the checker reads
        let m = lg_item_at(k, hd_out, HD_OUTCAP, off);   // halts past HD_OUTCAP
        if m >= LG_HEAP || off >= HD_OUTCAP { exit(99); }   // an item is shorter than its LG_HEAP-byte heap; lg_item_at halted past HD_OUTCAP
        hd_bl_log(bl, k);
        off = off + m;
        k = k + 1;
    }
    if hd_out == 0 || hd_topic == 0 || hd_fee_amt == 0 { exit(99); }   // again past hd_bl_log's calls
    if hd_fee_log == 1 {
        // [0xf8 155, 0x94 token, [0xf8 99, 0xa0 topic, 0xa0 payer word, 0xa0 manager word], 0xa0 amount]
        if off > HD_OUTCAP - 2 - HD_FEE_PLEN { exit(99); }   // no room: mem_sl would halt too
        let p = mem_sl(hd_out, HD_OUTCAP, off, 2 + HD_FEE_PLEN);
        lg_hdr(p, 0xc0, HD_FEE_PLEN);
        store8(p + 2, 0x80 + 20);
        hd_copy(p + 3, hd_ftok(), 20);
        lg_hdr(p + 23, 0xc0, 99);
        store8(p + 25, 0x80 + 32);
        hd_copy(p + 26, hd_topic, 32);
        store8(p + 58, 0x80 + 32);
        hd_zero(p + 59, 12);
        hd_copy(p + 71, hd_fpay(), 20);
        store8(p + 91, 0x80 + 32);
        hd_zero(p + 92, 12);
        hd_copy(p + 104, hd_afm(), 20);
        store8(p + 124, 0x80 + 32);
        hd_copy(p + 125, hd_fee_amt, 32);
        hd_bl_a20(bl, p + 3);         // node/handler_ft.tl
        hd_bl_w32(bl, p + 26);
        hd_bl_w32(bl, p + 59);
        hd_bl_w32(bl, p + 92);
        off = off + 2 + HD_FEE_PLEN;
    }
    if hd_out == 0 { exit(99); }
    let h = mem_sl(hd_out, HD_OUTCAP, 0, HD_RT_LOGS);
    store64(h, off - 8);
    store8(h + 8, 0xb9);
    store8(h + 9, 1);
    store8(h + 10, 0);
    hd_out_len = off - HD_RT_LOGS;
    if_logs = hd_out + HD_RT_LOGS;
    if_logs_len = hd_out_len;
    if_rtail = hd_out;
    return 0;
}

// ---- the seam --------------------------------------------------------------

// Effective gas price (word d) and max fee per gas (word m) of a non-0x76 tx.
fn hd_prices(tx: u64, env: u64, d: u64, m: u64) -> u64 {
    let ty = TxType(pool_o(tx));
    let s = pool_v(tx);
    if ty == TxType.Legacy {
        na_span(d, fld(s, 1));
        w_copy(m, d);
        return 0;
    }
    if ty == TxType.Eip2930 {
        na_span(d, fld(s, 2));
        w_copy(m, d);
        return 0;
    }
    let pr = hd_tw(9);
    na_span(pr, fld(s, 2));
    na_span(m, fld(s, 3));
    w_set64(d, load64(env + BE_BASE_FEE));
    w_add(d, d, pr);
    if w_lt(m, d) {
        w_copy(d, m);
    }
    return 0;
}

fn hd_gas_limit(tx: u64) -> Gas {
    let ty = TxType(pool_o(tx));
    let s = pool_v(tx);
    if ty == TxType.Legacy {
        return pool_v(fld(s, 2));
    }
    if ty == TxType.Eip2930 {
        return pool_v(fld(s, 3));
    }
    if ty == TxType.Tempo {
        return pool_v(fld(s, 3));
    }
    return pool_v(fld(s, 4));
}

var hd_env: u64;        // block env of the current tx (BE_* record)
// Seams to callees in @legacy files (not checked yet).
@halts("unreviewed") fn hdl_tlg_nonce_mark(h: u64, vb: u64) -> u64 { return tlg_nonce_do_check_and_mark_expiring_nonce(h, vb); }
@total fn hdl_tlg_nonce_incr(a: u64, k: u64) -> u64 { return tlg_nonce_do_increment_nonce(a, k); }

@trusted("hd_env is 0 or the BE_SIZE-byte block env record hd_aa was given (its only assignment); halts on 0") @span(return, BE_SIZE) fn hd_envp() -> u64 {
    if hd_env == 0 { exit(95); }
    return hd_env;
}
// 1: an eth_call / eth_estimateGas simulation (node/rpc_call.tl): reth
// removes FEE_CHARGE, so nothing is collected or settled and the fee
// payer's balance is not checked (handler/config.rs before_execution,
// settle_transaction, resolve_fee_context); the fee token is still resolved.
var hd_rpc: u64;
// 1: validation only (node/rpc_pool.tl's admission, with exec/tx.tl's
// tz_vonly): every check up to the fee collection, the key authorization
// and the nonce, then IfRes.Ok without the calls or the write-back.
var hd_vonly: u64;
var hd_rpc_ferr: u64;   // simulation: resolve_fee_context's error, raised at before_execution (0, hd_fc_last's 1 / 2, 4 no fee token covers max_fee)
var hd_rpc_mw: u64;     // simulation: max_fee (word) of the current tx
var hd_sender: Addr20;     // sender (20 bytes) of the current tx, copied in by hd_exec_tx

@span(return, 32) fn hd_snd() -> Addr20 {
    if hd_sender == 0 { exit(99); }
    return hd_sender;
}
var hd_gprice: u64;     // word: effective gas price of the current tx

// 1: print "TXG <block> <gas used> <status>" per transaction.
const HD_TXDEBUG = 1;

// node/iface.tl exec_start: tl-exec's one-time start-up (na_init ->
// exec_init) and the handler's own allocations, once at node start.
// node/iface.tl exec_genesis_fork: the chain's genesis hardfork (node ordinal)
// for tl-exec's fork-boundary writes (forks.tl: which runtime set genesis runs).
@total fn exec_genesis_fork(hf: Hardfork) -> u64 {
    na_genesis_fork = na_tempo(hf);
    return 0;
}

fn exec_start() -> u64 {
    na_init();
    hd_init();
    return IfRes.Ok;
}

@run(report) @roots(report) @span(sender, 20, env, BE_SIZE) fn exec_tx(tx: u64, sender: u64, env: u64) -> u64 {
    if dec_txl(tx) != 0 {
        return IfRes.Invalid;       // kept as its bytes (codec.tl dec_lazy), not decoding
    }
    let r = hd_exec_tx(tx, sender, env);
    if tp_cc_bad != 0 {
        // a T14+ account's config commitment (TIP-1113 root-key
        // retirement) was unknown: the result may be wrong, not invalid
        hd_aa_unsup = 90;
        r = IfRes.Unavailable;
    }
    hd_txg(env, r);
    return r;
}

@total @span(env, 8) fn hd_txg(env: u64, r: u64) -> u64 {
    if HD_TXDEBUG == 1 && if_txquiet == 0 {
        put(84); put(88); put(71); put(32); put_num(load64(env + BE_NUMBER)); put(32); put_num(if_gas_used); put(32); put_num(r);
        if r == IfRes.Unavailable { put(32); put(85); put(32); put_num(hd_aa_unsup); put(32); put_num(evm_unsupported); }
        put(10);
    }
    return 0;
}

// In-block workers (node/import.tl imp_px_start): exec's hash indexes
// (sx_ahash, sx_shash, sx_thash) hold nothing a worker needs, since
// exec_par_run starts every tx from emptied caches and an all-zero index
// is an empty one. exec_fork_fresh (in each worker, after the fork)
// drops its copy-on-write view of their page-aligned interiors
// (MADV_DONTNEED: they read as zero again) and faults the account and
// slot indexes back in as zeroed pages in one batch
// (MADV_POPULATE_WRITE), since a worker writes most of their pages at
// random and a zeroed page costs less than a copy-on-write fault; the
// transient index is left to fault as used. madvise only: the worker
// maps nothing (a @run path may not reach mmap).
var hd_fk_a: [u64; 4];   // 0-2: hd_fk_set, 3: hd_mc
var hd_fk_l: [u64; 4];

fn hd_fk_set() -> u64 {
    hd_fk_a[0] = sx_ahash;
    hd_fk_l[0] = 8 * (SX_AMASK + 1);
    hd_fk_a[1] = sx_shash;
    hd_fk_l[1] = 8 * (SX_SMASK + 1);
    hd_fk_a[2] = sx_thash;
    hd_fk_l[2] = 8 * (SX_TMASK + 1);
    let i = 0;
    while i < 3 fuel 3 {
        let a = hd_fk_a[i];
        let l = hd_fk_l[i];
        let lo = 0;
        let hi = 0;
        if a != 0 && a < 140737488355328 && l < 140737488355328 {
            lo = (a + 4095) & 18446744073709547520;
            hi = (a + l) & 18446744073709547520;
        }
        if a == 0 || hi <= lo {
            hd_fk_a[i] = 0;
            hd_fk_l[i] = 0;
        } else {
            hd_fk_a[i] = lo;
            hd_fk_l[i] = hi - lo;
        }
        i = i + 1;
    }
    return 0;
}

// World seam (tl0c/det.tl): madvise of exec's index and cache pages around forks (DONTNEED, WIPEONFORK, KEEPONFORK, POPULATE_WRITE).
world handler_os { spawn: hd_fk_madv; }
// madvise(2) of entry i of hd_fk_a / hd_fk_l with advice adv, unless empty.
@trusted("hd_fk_a[i], hd_fk_l[i] are 0 or a page-aligned interior of an exec index (hd_fk_set) or hd_mc's HD_MC_BYTES (exec_nocow_fresh), their only stores; adv is one of its callers' literals 4, 18, 19, 23, which keep the range mapped") @pre(i < 4) fn hd_fk_madv(i: u64, adv: u64) -> u64 {
    if hd_fk_l[i] != 0 {
        syscall6(28, hd_fk_a[i], hd_fk_l[i], adv, 0, 0, 0);
    }
    return 0;
}

// TL_NOCOW, in the committer and each TL_PARX worker right after the
// workers' fork: the digest cache (hd_mc) and the account and slot indexes
// made present and this process's own in one batch each (madvise
// MADV_POPULATE_WRITE: contents kept), instead of a read and a write fault
// (or a copy-on-write fault) per page as lookups first touch them at random.
fn exec_nocow_fresh() -> u64 {
    if hd_mc != 0 {
        hd_fk_a[3] = hd_mc;
        hd_fk_l[3] = HD_MC_BYTES;
        hd_fk_madv(3, 23);
    }
    hd_fk_set();
    let i = 0;
    while i < 2 fuel 2 {
        hd_fk_madv(i, 23);
        i = i + 1;
    }
    return 0;
}

// Around the in-block workers' fork only (node/import.tl imp_px_start):
// on 1, the indexes' interiors are MADV_WIPEONFORK, so the fork neither
// copies their page table entries nor write-protects the committer's pages,
// and each worker (and the workers it clones) starts from zeroed ones; on 0,
// MADV_KEEPONFORK again, so every other fork keeps them. A kernel without
// it (EINVAL) leaves exec_fork_fresh's MADV_DONTNEED to empty them.
fn exec_fork_wipe(on: u64) -> u64 {
    hd_fk_set();
    let adv = 19;                // MADV_KEEPONFORK
    if on == 1 {
        adv = 18;                // MADV_WIPEONFORK
    }
    let i = 0;
    while i < 3 fuel 3 {
        hd_fk_madv(i, adv);
        i = i + 1;
    }
    return 0;
}

fn exec_fork_fresh() -> u64 {
    hd_fk_set();
    let i = 0;
    while i < 3 fuel 3 {
        hd_fk_madv(i, 4);            // MADV_DONTNEED
        if i < 2 {
            hd_fk_madv(i, 23);       // MADV_POPULATE_WRITE
        }
        i = i + 1;
    }
    return 0;
}

// hd_rpc_mw and the buffers made with it, on first use.
@total @once fn hd_rpc_mw_once() -> u64 {
    if hd_rpc_mw == 0 {
        hd_rpc_mw = nd_alloc(32);
    }
    return 0;
}

fn hd_exec_tx(tx: u64, sender: u64, env: u64) -> u64 {
    lg_reset();
    hd_fee_log = 0;
    hd_env = env;
    hd_copy(hd_snd(), sender, 20);
    hd_kc_on = 0;
    hd_ctx_tx = tx;
    hd_ctx_ok = 0;
    tx_set_tempo(na_tempo(hf_load(env + BE_HARDFORK)));
    gas_set_fork(FORK_OSAKA, na_tempo(hf_load(env + BE_HARDFORK)));
    if TxType(pool_o(tx)) == TxType.Tempo {
        return hd_aa(tx, sender, env);
    }
    let price: PriceW = hd_tw(0);
    let maxp: PriceW = hd_tw(1);
    hd_prices(tx, env, price, maxp);
    hd_gprice = price;
    let gl = hd_gas_limit(tx);
    let maxw: AmountW = hd_tw(2);
    hd_spend(maxw, gl, maxp);
    hd_copy(hd_fpay(), sender, 20);
    hd_rpc_ferr = 0;
    if hd_rpc == 1 {
        // a simulation resolves the fee context at before_execution
        // (tempo_tx_pre), after the intrinsic gas check, inside the journal
        hd_rpc_mw_once();
        w_copy(hd_rpc_mw, maxw);
        if hd_resolve_token(tx, sender, maxw) != IfRes.Ok {
            hd_rpc_ferr = 4;
        } else if hd_fee_check(maxw) != IfRes.Ok {
            hd_rpc_ferr = hd_fc_last;
        }
    } else {
        if hd_resolve_token(tx, sender, maxw) != IfRes.Ok {
            return IfRes.Invalid;
        }
        hd_fc_ty = TxType(pool_o(tx));
        if hd_fee_check(maxw) != IfRes.Ok {
            return IfRes.Invalid;
        }
    }
    let r = na_exec_tx(tx, sender, env);
    if r != IfRes.Ok || hd_vonly == 1 {
        return r;
    }
    hd_logs_build();
    return IfRes.Ok;
}

// TIP20ChannelReserve channel_open_context_hash seeded for every tx type
// (handler/config.rs resolve_fee_context; transaction.rs
// unique_tx_identifier): keccak256(encode_for_signing || sender), the
// expiring nonce hash for 0x76. Computed when the reserve's open first
// reads it.
@grant(decode) @span(return, 32) fn hd_chctx_get() -> u64 {
    if hd_chctx == 0 { exit(99); }
    let c = hd_chctx;
    if hd_ctx_ok == 0 {
        hd_ctx_ok = 1;
        if tx_sighash(hd_ctx_tx, c) != 0 || wp + 20 > ENC_CAP {
            hd_zero(c, 32);
            return c;
        }
        hd_copy(enc_at(wp, 20), hd_snd(), 20);
        keccak256(wb, wp + 20, c);
    }
    return c;
}

// tx.tl hooks: before the frame, after the nonce
// bump and the warm set (evm2 eip1559.rs:86 before_execution), and after
// refunds and the floor, before the journal closes (settle_transaction).
// chain: the tx passed validate_chain_id (tz_chain_ok), so fees are
// collected only for a tx of this chain.
@grant(txstate) fn tempo_tx_pre(chain: ChainOk, sender: u64, gl: Gas) -> u64 {
    hd_aa_init();
    hd_kc_transient(hd_snd());      // resolve_fee_context: set_tx_origin
    // seed_upgrade_authority (T14+): an EIP-7702 authorization list makes
    // upgradeAccount a non-direct call; every other non-0x76 tx is signed
    // by a primitive root key.
    let el = CaElig.Root;
    if TxType(pool_o(hd_ctx_tx)) == TxType.Eip7702 && pool_l(fld(pool_v(hd_ctx_tx), 9)) != 0 {
        el = CaElig.Authlist;
    }
    ca_seed(hd_snd(), 0, el);
    let coll: AmountW = hd_tw(4);
    hd_spend(coll, gl, ev_pricep());
    if hd_rpc == 1 && TxType(pool_o(hd_ctx_tx)) != TxType.Tempo {
        // FEE_CHARGE off: resolve_fee_context's reads, in the journal (the
        // slots they read stay warm), and its error; nothing is collected
        if hd_rpc_ferr != 0 {
            return 1;
        }
        hd_resolve_token(hd_ctx_tx, hd_snd(), hd_rpc_mw);
        if hd_is_tip20(hd_ftok()) {
            hd_tx_fee_warm(w_is_zero(hd_rpc_mw) == 0, hd_tw(13), hd_tw(14));
        }
        w_zero(coll);
    }
    // resolve_fee_context runs inside the transaction's journal and its
    // reads stay warm; non-0x76 txs resolve before sx_tx_begin, so they are
    // read again here (hd_fsload's log)
    if hd_rpc == 0 && TxType(pool_o(hd_ctx_tx)) != TxType.Tempo {
        hd_fr_replay();
    }
    return hd_fee_pre(coll);
}

fn tempo_tx_post(sender: u64, used: Gas, gl: Gas) -> u64 {
    if hd_rpc == 1 {
        return 0;
    }
    let actual: AmountW = hd_tw(3);
    let coll: AmountW = hd_tw(4);
    hd_spend(actual, used, ev_pricep());
    hd_spend(coll, gl, ev_pricep());
    return hd_fee_post(actual, coll, hd_envp());
}


// ---- 0x76 TempoTransaction (handler.rs prepare_aa / execute_aa) -----------

const HD_MAXC = 1024;
const HD_CTW_BYTES = 32 * HD_MAXC;   // hd_ctw
const HD_EXP_GAS = 13000;        // EXPIRING_NONCE_GAS (handler.rs:85)
const HD_NEW_ACCT = 250000;      // TIP-1000 NewAccountCost (T1+)
const HD_KC_GAS = 3000;          // KEYCHAIN_VALIDATION_GAS = COLD_SLOAD + 900
const HD_NONCE = 0;              // NonceManager (nonce/mod.rs:44): nonces 0,
const HD_SEEN = 1;               // expiring_nonce_seen 1, expiring_nonce_ring 2,
const HD_RING = 2;               // expiring_nonce_ring_ptr 3
const HD_RING_PTR = 3;

var hd_a_nonce: Addr20;     // 0x4e4f4e4345 00.. (20 bytes)
var hd_buf: u64;         // signing payload || sender (mmap'd)
const HD_BUFN = 16777280;  // hd_buf's bytes: 16 MiB + 64
var hd_ctw: u64;         // call target words (HD_MAXC)
var hd_ccr: u64;         // call is CREATE flags (HD_MAXC bytes)
var hd_aa_inited: u64;
var hd_x: u64;           // hd_aa scratch words (apart from hd_w, which the helpers use)
var hd_nkc: u64;         // keychain-signed 0x76 txs (access-key checks not modelled)
var hd_ca_outer: u64;    // 20 bytes: the outer configurable signature's account, or 0
var hd_ca_sig: u64;      // its decoded S_CA_SIG slot
var hd_ca_kc: u64;       // a keychain signature's configurable delegate (S_CA_SIG slot), or 0
var hd_ka_ca: u64;       // a configurable-signed key authorization's S_CA_SIG slot, or 0
var hd_aa_unsup: u64;    // reason of the last IfRes.Unavailable from hd_aa
var hd_aa_out: u64;      // the output of the batch's last call (frame heap)
var hd_aa_outn: u64;

@span(return, 32) @pre(k <= 23) fn hd_xw(k: u64) -> u64 {
    if hd_x == 0 { exit(99); }
    return hd_x + 32 * k;
}

@once fn hd_aa_init() -> u64 {
    if hd_aa_inited == 1 {
        return 0;
    }
    hd_aa_inited = 1;
    hd_x = nd_alloc(HD_W_BYTES);
    hd_a_kc = nd_alloc(32);
    let kc = hd_akc();
    hd_zero(kc, 20);
    store8(kc, 0xaa);
    store8(kc + 1, 0xaa);
    store8(kc + 2, 0xaa);
    store8(kc + 3, 0xaa);
    hd_kid = nd_alloc(32);
    hd_a_nonce = nd_alloc(32);
    if hd_a_nonce == 0 { exit(99); }
    let an = hd_a_nonce;
    hd_zero(an, 20);
    store8(an, 0x4e);
    store8(an + 1, 0x4f);
    store8(an + 2, 0x4e);
    store8(an + 3, 0x43);
    store8(an + 4, 0x45);
    hd_buf = nd_mmap(HD_BUFN);
    hd_ctw = nd_alloc(HD_CTW_BYTES);
    hd_ccr = nd_alloc(HD_MAXC);
    return 0;
}

@span(return, 32) fn hd_akc() -> u64 {
    if hd_a_kc == 0 { exit(95); }
    return hd_a_kc;
}

@span(return, 32) fn hd_kidp() -> u64 {
    if hd_kid == 0 { exit(95); }
    return hd_kid;
}

@span(return, HD_BUFN) fn hd_bufp() -> u64 {
    if hd_buf == 0 { exit(95); }
    return hd_buf;
}

// A log made outside the EVM (protocol storage context): same record and
// journal entry as logs.tl's lg_add, topics from memory (ntop * 32 bytes).
@trusted("logs.tl's record layout in lg_init's LG_HEAP-byte heap and LG_MAX-entry table; halts unless ntop <= 4 and the 44 + 32 * ntop + n record bytes at lg_hp fit in LG_HEAP, and past LG_MAX logs; copies a20 (20 bytes), ntop topic words and n data bytes") @span(a20, 20, topics, ntop * 32, data, n) @pre(ntop <= 4) fn hd_lg_add(a20: u64, ntop: u64, topics: u64, data: u64, n: u64) -> u64 {
    lg_init();
    lg_sync();
    if ntop > 4 || n > LG_HEAP - 172 { rt_fatal(93); return 0; }
    if lg_hp > LG_HEAP - 44 - 32 * ntop - n { rt_fatal(93); return 0; }
    let jpos = jr_n;
    jr_push(JrKind.Log, lg_n, 0);
    store64(lg_tab + 8 * lg_n, lg_hp);
    let r = lg_heap + lg_hp;
    store64(r, jpos);
    store64(r + 8, ntop);
    store64(r + 16, n);
    hd_copy(r + 24, a20, 20);
    hd_copy(r + 44, topics, 32 * ntop);
    hd_copy(r + 44 + 32 * ntop, data, n);
    let p = r + 44 + 32 * ntop + n;
    if tr_on == 1 {
        let rl = 44 + 32 * ntop + n;
        tr_log(lg_n, lg_rp(lg_hp, rl), rl);    // exec/trace.tl
    }
    if lg_n == LG_MAX {
        rt_fatal(93);
    }
    lg_n = lg_n + 1;
    lg_hp = (p - lg_heap + 7) / 8 * 8;
    store64(lg_tab + 8 * lg_n, lg_hp);
    return 0;
}

@total @span(out32, 32) fn hd_u64_32(out32: u64, v: u64) -> u64 {
    store64(out32, 0);
    store64(out32 + 8, 0);
    store64(out32 + 16, 0);
    store64(out32 + 24, bswap(v));
    return 0;
}

// 2D nonce slot nonces[account][key] (key32: 32 bytes) into out32.
@span(out32, 32, acct20, 20, key32, 32) fn hd_nonce_slot(out32: u64, acct20: u64, key32: u64) -> u64 {
    let base = hd_tw(6);
    hd_map(base, acct20, 20, HD_NONCE);
    return hd_map2(out32, key32, 32, base);
}

// The Nonce precompile runs from its checked tl-ledger program
// (examples/precompiles/nonce.tl): gen0 generates node/pc_lg_nonce.tl,
// with its storage, entries (tlg_nonce_do_*), NonceIncremented log and
// getNonce call (tlg_nonce_abi) from the program's node declarations.

// Low 64 bits of a 32-byte big-endian value.
@total @span(p, 32) fn hd_be64(p: u64) -> u64 {
    return bswap(load64(p + 24));
}

@trusted("sg_wa, sg_wa_len are set together (sig_prim: the WebAuthn data, inside the decoded span (a, n) sig_parse read, which stays mapped with the pool; saves restore both); halts unless k == sg_wa_len") @span(return, k) fn hd_wa_at(k: u64) -> u64 {
    if k != sg_wa_len { exit(99); }
    return sg_wa;
}

// TempoSignature verification gas of the parsed approval (signature_gas.rs
// intrinsic_verification_gas): secp256k1 0, P256 5000, WebAuthn 5000 plus
// its data's calldata cost.
fn hd_prim_sig_gas() -> Gas {
    if sg_prim == SigType.P256 {
        return 5000;
    }
    if sg_prim != SigType.WebAuthn {
        return 0;
    }
    let g = 5000;
    let i = 0;
    let wl = sg_wa_len;
    if wl > MAX_WEBAUTHN { exit(99); }      // sig_prim keeps it below MAX_WEBAUTHN
    let wa = hd_wa_at(wl);
    while i < wl fuel MAX_WEBAUTHN {
        if g > 5000 + 16 * MAX_WEBAUTHN { exit(99); }   // at most 16 per byte
        if load8(wa + i) == 0 {
            g = g + 4;
        } else {
            g = g + 16;
        }
        i = i + 1;
    }
    return g;
}

var hd_au_b: u64;        // 3 words + 64 bytes: authority, delegated address, chain id, code

// hd_auth_apply's scratch, on first use or at startup (hd_static_init).
@once fn hd_au_init() -> u64 {
    if hd_au_b == 0 {
        hd_au_b = nd_alloc(192);
    }
    return 0;
}

// apply_authorization_list (handler.rs) over the tx's tempo_authorization_list:
// from T0 entries signed through a keychain are skipped; an entry for another
// chain (chain id not 0), with nonce u64::MAX or whose authority does not
// recover is skipped; so is one whose authority has code other than a
// delegation or another nonce. The rest delegate the authority (0xef0100 ||
// address, cleared for the zero address) and bump its nonce. Returns the
// regular refund: TxEip7702AuthRefund per applied entry whose authority
// existed or was touched (the sender). The sg_* globals are kept.
@unspecced("bumps sx_nonce of each authority through sx_set_nonce: no g[x] clause yet (its index or value is no parameter, or a call or loop ends the cell fact)") @ghost(j) fn hd_auth_apply(auths: u64, sender: u64, j: TxOpen) -> u64 {
    hd_au_init();
    if hd_au_b == 0 { exit(99); }    // just allocated
    let b = hd_au_b;
    let t0 = sg_type; let t1 = sg_prim; let t2 = sg_r; let t3 = sg_s;
    let t4 = sg_v; let t5 = sg_par; let t6 = sg_x; let t7 = sg_y;
    let t8 = sg_pre; let t9 = sg_wa; let t10 = sg_wa_len; let t11 = sg_user;
    let t12 = sg_ca; let t13 = sg_off; let t14 = sg_len;
    let aw = b;
    let cw = b + 32;
    let a20 = b + 64;
    let rf = 0;
    let n = pool_l(auths);
    if n > 4096 { exit(99); }        // hd_aa's walk of the same list has this fuel
    let j = 0;
    while j < n fuel 4096 {
        let au = fld(auths, j);
        let ok = 1;
        na_span(cw, fld(au, 0));
        if w_is_zero(cw) == 0 && w_eq(cw, ev_env + 32 * ENV_CHAINID) == 0 {
            ok = 0;
        }
        let nonce = pool_v(fld(au, 2));
        if nonce == 18446744073709551615 {
            ok = 0;
        }
        if ok == 1 && tauth_authority(au, a20) != 0 {
            ok = 0;
        }
        if ok == 1 && sg_user != 0 {
            ok = 0;                  // T0+: keychain-signed entries are filtered out
        }
        let ai = 0;
        if ok == 1 {
            w_zero(aw);
            w_from_be(aw, a20, 0, 20);
            ai = sx_slot(aw);
            sx_warm_acct(ai);
            if sx_clen[ai] != 0 && ev_delegate(ai) == 0 {
                ok = 0;
            } else if sx_nonce[ai] != nonce {
                ok = 0;
            }
        }
        if ok == 1 {
            if sx_live[ai] == 1 || hd_eq(a20, sender, 20) {
                let gr = gp(GP_AUTH_REFUND);
                if rf > 4611686018427387904 || gr > 4611686018427387904 { exit(99); }   // n <= 4096 refunds of a gas constant
                rf = rf + gr;
            }
            let ad = fld(au, 1);
            if hd_iszero(pool_span(ad, 20), 20) {      // FieldKind.Fix 20 (S_TAUTH)
                sx_set_code(ai, b + 96, 0);
            } else {
                let cb = sx_halloc(23);      // sx_set_code keeps the pointer
                store8(cb, 0xef);
                store8(cb + 1, 0x01);
                store8(cb + 2, 0x00);
                hd_copy(cb + 3, pool_span(ad, 20), 20);
                sx_set_code(ai, cb, 23);
            }
            sx_make_live(ai);
            sx_touch_j(ai);
            let nn = sx_nonce[ai];
            if nn == 18446744073709551615 { exit(99); }   // it is nonce, below u64::MAX
            sx_set_nonce(ai, nn + 1);
        }
        j = j + 1;
    }
    sg_type = t0; sg_prim = t1; sg_r = t2; sg_s = t3; sg_v = t4; sg_par = t5;
    sg_x = t6; sg_y = t7; sg_pre = t8; sg_wa = t9; sg_wa_len = t10; sg_user = t11;
    sg_ca = t12; sg_off = t13; sg_len = t14;
    return rf;
}

// TempoSignature::validate_version (tt_signature.rs:1003) for the signature
// sig_parse just read: a V1 keychain (0x03) from T1C, or a V2 keychain (0x04)
// before T1C, makes the tx invalid.
@total fn hd_kc_version_bad() -> u64 {
    if sg_type == SigType.Keychain && tempo_at(Fork.T1C) {
        return 1;
    }
    return sg_type == SigType.Keychain2 && tempo_before(Fork.T1C);
}

// validate_chain_id (handler.rs:1464): a 0x76 tx's chain id (field 0 of
// its signed list s) is this chain's; simulations (hd_rpc) skip it. 1: it
// passes, 0: InvalidTransaction 20. An AaChainOk comes only from here
// (tl0c/units.tl), and hd_aa collects the fee only with one, so no path
// charges or runs a 0x76 tx without the check.
sealed AaChainOk = hd_chain_ok;

fn hd_chain_ok(s: u64, env: u64) -> AaChainOk {
    if hd_rpc == 0 && pool_v(fld(s, 0)) != load64(hd_envp() + BE_CHAIN_ID) {   // env is hd_env (hd_aa's only caller sets it)
        return 0;
    }
    return 1;
}

@span(coll, 32) @ghost(j) fn hd_aa_collect(cok: AaChainOk, coll: AmountW, j: TxOpen) -> u64 {
    return hd_fee_pre(coll);
}

// Recovery hints (import.tl imp_hx): per tx HD_HX bytes, a status byte (0:
// present) and the keychain access key id that recover_sender left in
// sh_buf + 64, then a status byte and the fee payer recovered from
// tx_fee_payer_hash. They are filled where the sender was recovered (a Y
// worker, or the import's own sender loop: the key id only), so hd_aa skips
// the same recoveries; a record whose status is not 0 is recovered here.
// hd_hx_t0 and hd_hx_n name the tx slots of the block being imported
// (hd_hx_n is 0 outside imp_execute1).
const HD_HX = 42;
var hd_hx: u64;
var hd_hx_t0: u64;
var hd_hx_n: u64;
var hd_hx_hit: u64;      // recoveries a hint saved (a count)
var hd_hx_h: u64;        // arena 32

@trusted("hd_hx is imp_hx, import.tl's arena_alloc(IMP_MAX_TX * HD_HX) (its only assignment, beside hd_hx_n, the block's tx count); 0 outside the block's hd_hx_n slots, else record tx - hd_hx_t0; halts unless hd_hx_n <= IMP_MAX_TX") @span(return, HD_HX) fn hd_hx_rec(tx: u64) -> u64 {
    if hd_hx_n > 65536 { exit(99); }   // IMP_MAX_TX (import.tl, not in every build)
    if hd_hx_n == 0 || tx < hd_hx_t0 || tx - hd_hx_t0 >= hd_hx_n {
        return 0;
    }
    return hd_hx + (tx - hd_hx_t0) * HD_HX;
}

// hd_hx_fill's fee payer hash, on first use or at startup (hd_static_init).
fn hd_hx_init() -> u64 {
    if hd_hx_h == 0 {
        hd_hx_h = nd_alloc(32);
    }
    return 0;
}

// Right after recover_sender(t, sender) returned IfRes.Ok: t's record at rec.
// The key id is kept for a Tempo tx with a keychain signature; with fp != 0
// the fee payer is recovered too.
@span(sender, 20, rec, HD_HX) fn hd_hx_fill(t: u64, sender: u64, rec: u64, fp: u64) -> u64 {
    store8(rec, 1);
    store8(rec + 21, 1);
    if TxType(pool_o(t)) != TxType.Tempo {
        return 0;
    }
    mem_copy(rec + 1, sh_buf + 64, 20);
    let s = pool_v(t);
    let f = fld(s, T_SIG);
    let fl = pool_l(f);
    if sig_parse(DEC_DEP, pool_span(f, fl), fl, SigMode.Tempo) == 0 && sg_user != 0 {
        store8(rec, 0);
    }
    if fp != 0 && pool_p(fld(s, T_FEE_PAYER)) != 0 {
        hd_hx_init();
        if hd_hx_h == 0 { exit(99); }     // just allocated
        let h = hd_hx_h;
        if tx_fee_payer_hash(t, sender, h) == 0 {
            if sh_r == 0 || sh_s == 0 { exit(99); }   // it returned 1 without them
            if secp256k1_recover(h, sh_recid, sh_r, sh_s, rec + 22) == 0 {
                store8(rec + 21, 0);
            }
        }
    }
    return 0;
}

@total @span(rec, 22) fn hd_hx_none(rec: u64) -> u64 {
    store8(rec, 1);
    store8(rec + 21, 1);
    return 0;
}

// validate_aa_tx's intrinsic gas check (handler.rs). The 2D / expiring
// nonce and new-account gas is a NonceGas, which Gas cannot add (tl0c units,
// 111), so the order the fork sets is the API's: hd_intr_ok is the check
// and the only place that decides whether the nonce gas counts in it (from
// T0; pre-T0, Genesis, it is added after the check, and a limit it then
// exceeds runs the calls with an unbounded budget settled against the
// limit: unb below), and the intrinsic total with the nonce gas comes only
// from hd_intr_total, which takes the check's IntrOk (115, 116). #676 added
// it before the check under Genesis. On failure hd_intr_req is the gas the
// check needed.
unit NonceGas;
sealed IntrOk = hd_intr_ok;

@total @pre(intr <= 4611686018427387904 && ng <= 4611686018427387904) fn hd_intr_ok(gl: Gas, intr: Gas, ng: NonceGas, floor: Gas) -> IntrOk {
    let need: Gas = intr;
    if gas_genesis == 0 {
        let n: u64 = ng;
        need = intr + n;
    }
    if gl < need || gl < floor {
        hd_intr_req = need;
        if gl >= need {
            hd_intr_req = floor;
        }
        return 0;
    }
    return 1;
}

@total @pre(intr <= 4611686018427387904 && ng <= 4611686018427387904) fn hd_intr_total(ok: IntrOk, intr: Gas, ng: NonceGas) -> Gas {
    let n: u64 = ng;
    return intr + n;
}

// hd_aa's encodes of tx, under the decode effect's grant (hd_aa holds
// txstate's): k 0 its signing payload (tx_sigenc), 1 that payload hashed
// into hh (tx_sighash), 2 its EIP-2718 bytes (enc_tx_2718), each in the
// encoder's buffer.
@grant(decode) fn hd_aa_enc(tx: u64, k: u64, hh: u64) -> u64 {
    if k == 0 {
        return tx_sigenc(tx);
    }
    if k == 1 {
        return tx_sighash(tx, hh);
    }
    enc_init();
    return enc_tx_2718(tx);
}

@unspecced("bumps sx_nonce of the sender through sx_set_nonce: no g[x] clause yet (its index or value is no parameter, or a call or loop ends the cell fact)") @grant(txstate) fn hd_aa(tx: u64, sender: u64, env: u64) -> u64 {
    hd_aa_init();
    if HD_FT == 1 {
        hd_ft_count(0);              // node/handler_ft.tl: the lanes' hit counts
    }
    if hd_ccr == 0 || hd_ctw == 0 || hd_kid == 0 || hd_a_nonce == 0 || hd_b == 0 { exit(99); }   // hd_aa_init and hd_init allocated them
    let ccr = hd_ccr; let ctw = hd_ctw; let kid = hd_kid; let anon = hd_a_nonce; let hb = hd_b;   // assigned once: spans kept across calls
    let s = pool_v(tx);
    hd_aa_unsup = 0;
    hd_ca_outer = 0;
    hd_ca_kc = 0;
    hd_ka_ca = 0;
    hd_cr_n = 0;
    // tempo_authorization_list (handler.rs calculate_aa_batch_intrinsic_gas,
    // validate_aa_tx): no configurable-account quorum may sign a delegation;
    // each entry costs the per-authorization gas, its signature's
    // verification gas and, from T1, NewAccountCost when its nonce is 0
    let auths = fld(s, T_AUTHS);
    let nau = pool_l(auths);
    let au_gas: Gas = 0;
    let ai0 = 0;
    while ai0 < nau && ai0 < 4096 fuel 4096 {
        let au = fld(auths, ai0);
        let af = fld(au, 3);
        let afl = pool_l(af);
        if sig_parse(DEC_DEP, pool_span(af, afl), afl, SigMode.Tempo) != 0 {
            return hd_inv(74);
        }
        if sg_prim == SigType.Config {
            return hd_inv(75);       // ConfigurableAccountError::InvalidSignatureContext
        }
        if hd_kc_version_bad() {
            return hd_inv(23);
        }
        au_gas = tp_add(tp_add(au_gas, gp(GP_AUTH_EMPTY)), hd_prim_sig_gas());
        if sg_user != 0 {
            au_gas = tp_add(au_gas, HD_KC_GAS);
        }
        if tempo_at(Fork.T1) && pool_v(fld(au, 2)) == 0 {
            au_gas = tp_add(au_gas, gp(GP_NEW_ACCOUNT));
        }
        ai0 = ai0 + 1;
    }
    if ai0 < nau { exit(99); }   // where the loop's fuel (4096) trapped before
    let cok = hd_chain_ok(s, env);
    if cok == 0 {
        return hd_inv(20);
    }
    let ka = fld(s, T_KEYAUTH);
    let has_ka = pool_p(ka) != 0;
    let gl: Gas = pool_v(fld(s, 3));
    let prio = hd_xw(0);
    let maxf: PriceW = hd_xw(1);
    let price: PriceW = hd_xw(2);
    na_span(prio, fld(s, 1));
    na_span(maxf, fld(s, 2));
    let bf = hd_xw(3);
    w_set64(bf, load64(env + BE_BASE_FEE));
    if w_gt(prio, maxf) || (w_lt(maxf, bf) && hd_rpc == 0) {
        return hd_inv(1);
    }
    w_add(price, bf, prio);
    if w_lt(maxf, price) {
        w_copy(price, maxf);
    }
    hd_gprice = price;
    if gl > load64(env + BE_GAS_LIMIT) && hd_rpc == 0 {
        return hd_inv(2);
    }
    // validate_tx_gas_limit_cap (handler.rs:1465): the fork's per-tx cap
    if hd_rpc == 0 && gp(GP_TX_GAS_CAP) != 0 && gl > gp(GP_TX_GAS_CAP) {
        return hd_inv(21);
    }
    let nk = fld(s, 6);
    let nkw = hd_xw(4);
    na_span(nkw, nk);
    // The scratch word does not last the transaction (the fee transfer and
    // the calls reach hd_kc_spend, which reuses hd_xw(4)): whether this is
    // the protocol nonce is kept for burn_create_nonce_on_failure.
    let nk_zero = w_is_zero(nkw);
    let nonce = pool_v(fld(s, 7));
    let vb = pool_v(fld(s, 8));
    let va = pool_v(fld(s, 9));
    let now = load64(env + BE_TIMESTAMP);
    if va != 0 && now < va {
        return hd_inv(3);
    }
    if vb != 0 && now >= vb {
        return hd_inv(4);
    }
    let expiring = 0;
    if load64(nkw) == TP_MAX && load64(nkw + 8) == TP_MAX && load64(nkw + 16) == TP_MAX && load64(nkw + 24) == TP_MAX && tempo_at(Fork.T1) {
        expiring = 1;
    }
    if expiring == 1 && tempo_before(Fork.T12) && nonce != 0 {
        return hd_inv(5);
    }
    // calls
    hd_calls_of(tx);
    let n = hd_ncalls;
    if n > HD_MAXC { exit(99); }     // hd_calls_of stores at most HD_MAXC calls
    if n == 0 {
        return hd_inv(6);
    }
    if pool_l(fld(s, 4)) > HD_MAXC {
        // Rust has no consensus cap on calls (the pool takes at most 32);
        // past HD_MAXC tl would drop the rest, so it stops instead
        hd_aa_unsup = 31;
        return IfRes.Unavailable;
    }
    let cs = fld(s, 4);
    let k = 0;
    while k < n fuel HD_MAXC {
        let c = fld(cs, k);
        let vf = fld(c, 1);
        let vl = pool_l(vf);
        if vl > 32 { exit(99); }     // FieldKind.Uint 32: the decoder keeps the value within 32 bytes
        if vl != 0 && hd_iszero(pool_span(vf, vl), vl) == 0 {
            return hd_inv(7);       // ValueTransferNotAllowedInAATx
        }
        w_zero(ctw + 32 * k);
        store8(ccr + k, 0);
        if hd_cto[k] == 0 {
            store8(ccr + k, 1);
            if k != 0 {
                return hd_inv(8);   // validate_calls: CREATE only first
            }
            if nau != 0 {
                return hd_inv(76);  // validate_calls: no CREATE with an authorization list
            }
            if hd_clen[k] > gp(GP_MAX_INITCODE) {
                return hd_inv(22);  // validate_create_initcode (EIP-3860)
            }
        } else {
            w_from_be(ctw + 32 * k, hd_cto[k], 0, 20);
        }
        let cl = hd_clen[k];
        tp_cd_set(k, hd_cdata_at(k, cl), cl);
        k = k + 1;
    }
    // signature gas
    let f = fld(s, T_SIG);
    let fl = pool_l(f);
    if sig_parse(DEC_DEP, pool_span(f, fl), fl, SigMode.Tempo) != 0 {
        return hd_inv(9);
    }
    let sg = hd_prim_sig_gas();
    if sg_prim == SigType.Config {
        if tempo_before(Fork.T14) {
            return hd_inv(71);       // ConfigurableAccountError::UnsupportedContext
        }
        // TempoSignature::ConfigurableAccount, or a keychain signature by a
        // configurable delegate (TIP-1111): the owner quorum's verification
        // gas past the base 21k's one secp256k1 check
        if sg_user != 0 {
            hd_ca_kc = sg_ca;
        } else {
            hd_ca_sig = sg_ca;
            hd_ca_outer = pool_o(fld(sg_ca, 0));
        }
        sg = tp_sub(ca_sig_vgas(sg_ca), 3000);
    }
    let keychain = sg_user != 0;
    if hd_kc_version_bad() {
        return hd_inv(23);
    }
    // T3+: an access key may not CREATE in the first call (handler.rs:1429)
    if tempo_at(Fork.T3) && keychain && hd_cto[0] == 0 {
        return hd_inv(24);
    }
    // The tx's (inner) signature type as Rust's SignatureType numbers it:
    // SigType's, but ConfigurableAccount is 3 (SigType's Keychain value,
    // which sg_prim never holds).
    let otype = sg_prim;
    if otype == SigType.Config {
        otype = SigType(3);          // SignatureType::ConfigurableAccount
    }
    if keychain {
        sg = tp_add(sg, HD_KC_GAS);
        hd_nkc = wadd(hd_nkc, 1);
        let hk = hd_hx_rec(tx);
        if hk != 0 && load8(hk) == 0 {
            hd_copy(kid, hk + 1, 20);
            hd_hx_hit = wadd(hd_hx_hit, 1);
        } else {
            if recover_sender(tx, hb + 448) != 0 {
                return hd_inv(30);
            }
            if sh_buf == 0 { exit(99); }   // recover_sender ran sh_init, which allocated it
            hd_copy(kid, sh_buf + 64, 20);
        }
        hd_kc_on = 1;
    }
    // key authorization: validated statelessly, its gas is intrinsic
    let ka_gas: Gas = 0;
    let same_tx = 0;
    if has_ka {
        let kr = hd_ka_check(ka, sender, load64(env + BE_CHAIN_ID));   // the host's chain (handler.rs:573)
        if kr != IfRes.Ok {
            return kr;
        }
        ka_gas = hd_ka_gas;
        hd_ka_deleg = 0;
        // validate_key_authorization (handler.rs), the access-key parts
        if keychain {
            if hd_eq(hd_ka_kid, kid, 20) {
                if tempo_at(Fork.T3) && pool_v(fld(fld(ka, 0), 1)) != otype {
                    return hd_inv(55);   // key_type does not match the keychain signature type
                }
                if tempo_at(Fork.T6) && hd_ka_root == 0 {
                    return hd_inv(56);   // admin-signed: the tx key must be the signer
                }
                same_tx = 1;             // the key exists only after authorization
                hd_kc_on = 0;
            } else {
                if tempo_before(Fork.T6) {
                    return hd_inv(57);   // AccessKeyCannotAuthorizeOtherKeys
                }
                if hd_ka_root {
                    return hd_inv(58);   // root-signed: must use the root tx signature
                }
                if hd_eq(hd_ka_signer, kid, 20) == 0 || hd_ka_sigty != otype {
                    return hd_inv(59);   // admin-signed: signed by the tx key, same type
                }
                hd_ka_deleg = 1;         // prepare_keychain checks the key is admin
            }
        } else if hd_ka_root == 0 {
            return hd_inv(56);           // admin-signed: must be signed by the tx key
        }
    }
    // access list counts
    let al = fld(s, 5);
    let nal = pool_l(al);
    if nal > 4096 { exit(99); }      // the loops' fuel (4096) trapped past it before
    let nkeys = 0;
    k = 0;
    while k < nal fuel 4096 {
        nkeys = tp_add(nkeys, pool_l(fld(fld(al, k), 1)));
        k = k + 1;
    }
    // T14 batch-target access reads the prewarm set (tempo.tl tp_pw_*): the
    // caller, the first call's target, the base precompiles, the access list.
    tp_pw_reset();
    tp_pw_add20(sender);
    if hd_cto[0] != 0 {
        tp_pw_add20(hd_cto[0]);
    }
    k = 0;
    while k < nal fuel 4096 {
        tp_pw_add20(pool_o(fld(fld(al, k), 0)));
        k = k + 1;
    }
    // intrinsic (pre-T14 order: before the warm set)
    if ctw >= TP_PTR_MAX { exit(99); }   // the arena lies below 2^47
    let intr: Gas = 0;
    let tokens = 0;
    if HD_FT == 1 {
        // node/handler_ft.tl: the tokens counted once, for both
        k = 0;
        while k < n fuel HD_MAXC {
            let zq = hd_clen[k];          // not zl: the region checker keys a span's length by its name
            if zq > 16777216 { exit(99); }   // as the loop below
            tokens = wadd(tokens, hd_ft_tokens(hd_cdata_at(k, zq), zq));   // at most 4 * HD_MAXC * 2^24: no wrap
            k = k + 1;
        }
        intr = tp_aa_intrinsic_t(sg, ctw, ccr, n, nal, nkeys, au_gas, tokens);
        k = n;
    } else {
        intr = tp_aa_intrinsic(sg, ctw, ccr, n, nal, nkeys, au_gas);
        k = 0;
    }
    while k < n fuel HD_MAXC {
        let zl = hd_clen[k];
        if zl > 16777216 { exit(99); }   // the loop's fuel trapped past it before
        let zd = hd_cdata_at(k, zl);
        let i = 0;
        while i < zl fuel 16777216 {
            if load8(mem_sl(zd, zl, i, 1)) == 0 {
                tokens = wadd(tokens, 1);   // at most 4 * HD_MAXC * 2^24: no wrap
            } else {
                tokens = wadd(tokens, 4);
            }
            i = i + 1;
        }
        k = k + 1;
    }
    let floor = 0;
    if gp(GP_TX_FLOOR_PER_TOKEN) != 0 {
        floor = tp_add(gp(GP_TX), tp_mul(gp(GP_TX_FLOOR_PER_TOKEN), tokens));
    }
    let ng: NonceGas = 0;
    if expiring == 1 {
        ng = HD_EXP_GAS;
    } else if tempo_at(Fork.T1) && nonce == 0 {
        ng = HD_NEW_ACCT;
    } else if w_is_zero(nkw) == 0 {
        if nonce == 0 {
            ng = 2100 + 20000;
        } else {
            ng = 2100 + 2900;
        }
        if tempo_at(Fork.T2) {
            ng = ng + 200;
        }
    }
    // The nonce gas is a NonceGas: hd_intr_ok decides whether the check
    // counts it, and the total with it comes only from hd_intr_total, after
    // the check (#676).
    intr = tp_add(intr, ka_gas);
    if intr > 4611686018427387904 { exit(99); }   // fuel-bounded counts (1024 calls of 2^24 bytes, 4096 x 65536 keys) times gas constants: far under 2^62
    let iok = hd_intr_ok(gl, intr, ng, floor);
    if iok == 0 {
        return hd_inv(10);
    }
    intr = hd_intr_total(iok, intr, ng);
    // fee payer
    hd_copy(hd_fpay(), sender, 20);
    if pool_p(fld(s, T_FEE_PAYER)) != 0 {
        let hf = hd_hx_rec(tx);
        if hf != 0 && load8(hf + 21) == 0 {
            hd_copy(hd_fpay(), hf + 22, 20);
            hd_hx_hit = wadd(hd_hx_hit, 1);
        } else {
            let h = hd_xw(5);
            tx_fee_payer_hash(tx, sender, h);
            if sh_r == 0 || sh_s == 0 { exit(99); }   // tx_fee_payer_hash ran sh_init, which allocated them
            if secp256k1_recover(h, sh_recid, sh_r, sh_s, hd_fpay()) != 0 {
                return hd_inv(11);
            }
        }
        if tempo_at(Fork.T2) && hd_eq(hd_fpay(), sender, 20) {
            return hd_inv(12);       // SelfSponsoredFeePayer
        }
    }
    // the transaction's journal
    let txj = hd_tx_open(cok, iok);
    ev_ftop = 0;
    ev_logs = 0;
    ev_fork = FORK_OSAKA;
    let sw = hd_xw(12);
    w_from_be(sw, sender, 0, 20);
    let si = 0;
    if HD_FT == 1 {
        si = hd_acct(sender);        // sx_slot(sw) through hd_acct's cache
    } else {
        si = sx_slot(sw);
    }
    if si >= SX_MAXA { exit(99); }   // sx_slot halts rather than return a slot past SX_MAXA
    ev_origin = si;
    // CREATE with a 2D or expiring nonce key from a caller whose account nonce is
    // zero creates the caller: NewAccountCost on top of intrinsic (handler.rs
    // validate_aa_tx, after the nonce gas), checked against the gas limit again.
    if w_is_zero(nkw) == 0 && load8(ccr) == 1 && sx_nonce[si] == 0 {
        intr = tp_add(intr, gp(GP_NEW_ACCOUNT));
        if gl < intr {
            hd_intr_req = intr;
            return hd_tx_drop(txj, hd_inv(10));
        }
    }
    w_copy(ev_price, price);
    // warm_aa_accounts + warm_beneficiary
    sx_warm_acct(si);
    if load8(ccr) == 0 {
        if HD_FT == 1 {
            let ti = hd_acct(hd_cto_at(0));   // sx_slot(ctw) through hd_acct's cache
            if ti >= SX_MAXA { exit(99); }
            sx_warm_acct(ti);
        } else {
            sx_warm_acct(sx_slot(ctw));
        }
    }
    if HD_FT == 1 {
        hd_ftw_warm();                  // node/handler_ft.tl: the same set, unjournaled
    } else {
        tp_warm_precompiles(FORK_OSAKA);    // the base set: Prague's before T1C, Osaka's (0x100) after
    }
    k = 0;
    while k < nal fuel 4096 {
        let it = fld(al, k);
        let aw = hd_xw(14);
        w_from_be(aw, pool_o(fld(it, 0)), 0, 20);
        let ai = sx_slot(aw);
        sx_warm_acct(ai);
        let ks = fld(it, 1);
        let nq = pool_l(ks);
        if nq > 65536 { exit(99); }   // the loop's fuel trapped past it before
        let q = 0;
        while q < nq fuel 65536 {
            let kw = hd_xw(15);
            na_span(kw, fld(ks, q));
            hd_tx_warm_slot(ai, kw);
            q = q + 1;
        }
        k = k + 1;
    }
    // T14 validate_state (configurable_account/mod.rs:171) runs after the
    // warm set above and before the beneficiary is warm: root-key retirement
    // and the role / granted-key account access gas, part of intrinsic gas.
    if tempo_at(Fork.T14) {
        // validate_configurable_roles: a keychain tx's registered sender
        // must carry the marker; the outer configurable role is checked
        // against its account's state and pays for its registration
        if keychain && tp_reg[si] && (sx_clen[si] != 1 || load8(tp_sxcode(si, 1)) != 0xef) {
            return hd_tx_drop(txj, hd_inv(72));       // ConfigurableAccountError::InvalidAccount
        }
        let paid = 0;
        if w_is_zero(nkw) && nonce == 0 {
            paid = 1;                // the nonce-zero NewAccountCost
        }
        if w_is_zero(nkw) == 0 && load8(ccr) == 1 && sx_nonce[si] == 0 {
            paid = 1;                // the first-call CREATE charge
        }
        hd_rk_init();
        // the roles in order: the outer configurable signature or the
        // keychain's configurable delegate, then a configurable-signed grant
        let oc = hd_ca_kc;
        if hd_ca_outer != 0 {
            oc = hd_ca_sig;
        }
        let ri = 0;
        while ri < 2 fuel 2 {
            let rc = oc;
            if ri == 1 {
                rc = hd_ka_ca;
            }
            if rc != 0 {
                let cg = hd_ca_role(rc, si, paid);
                if cg == TP_MAX {
                    return hd_tx_drop(txj, hd_inv(73));   // InvalidAccount / ConfigurationCommitmentMismatch
                }
                intr = tp_add(intr, cg);
            }
            ri = ri + 1;
        }
        if keychain == 0 && hd_ca_outer == 0 && tp_root_key_retired(si) {
            return hd_tx_drop(txj, hd_inv(70));       // RootKeyRetired (sender)
        }
        let rg = hd_t14_roles(si, keychain, has_ka, pool_p(fld(s, T_FEE_PAYER)) != 0);
        if rg == TP_MAX {
            return hd_tx_drop(txj, hd_inv(70));       // RootKeyRetired
        }
        intr = tp_add(intr, rg);
        if gl < intr {
            hd_intr_req = intr;
            return hd_tx_drop(txj, hd_inv(10));
        }
    }
    sx_warm_acct(sx_slot(ev_env + 32 * ENV_COINBASE));
    hd_kc_transient(sender);
    // seed_upgrade_authority: the outer configurable signature's account is
    // the directly authorized one; only a bare primitive signature may
    // migrate its sender, and not in a transaction with an authorization list.
    if nau != 0 {
        ca_seed(sender, hd_ca_outer, CaElig.Authlist);
    } else if hd_ca_outer != 0 {
        ca_seed(sender, hd_ca_outer, CaElig.NotRoot);
    } else if keychain {
        ca_seed(sender, 0, CaElig.NotRoot);
    } else {
        ca_seed(sender, 0, CaElig.Root);
    }
    // fee token
    let maxw: AmountW = hd_xw(16);
    hd_spend(maxw, gl, maxf);
    if hd_rpc == 1 {
        hd_rpc_mw_once();
        w_copy(hd_rpc_mw, maxw);
    }
    // node/handler_ft.tl: the shape the fast lanes serve (0: none of them
    // runs), then the fee lane
    let ft = hd_ft_admit(sender, keychain, has_ka, expiring);
    let ftr = 0;
    if ft != 0 {
        ftr = hd_ftf_resolve(ft, tx, maxw);   // 0 not taken
    }
    if ftr == 0 && hd_resolve_token(tx, sender, maxw) != IfRes.Ok {
        return hd_tx_drop(txj, hd_inv(13));
    }
    hd_fc_ty = TxType.Tempo;
    if ftr == 2 || (ftr == 0 && hd_fee_check(maxw) != IfRes.Ok) {
        return hd_tx_drop(txj, hd_inv(31));
    }
    if hd_rpc == 1 {
        // simulation (FEE_CHARGE off): resolve_fee_context's own reads of
        // the fee token, which collect_fee would otherwise make
        hd_rpc_mw_once();
        w_copy(hd_rpc_mw, maxw);
        hd_tx_fee_warm(w_is_zero(maxw) == 0, hd_xw(14), hd_xw(15));
    }
    // apply_nonce: from T14 a registered configurable sender carries the
    // [0xef] marker and may still send owner- or keychain-signed txs
    let ca_sender = tempo_at(Fork.T14) && (hd_ca_outer != 0 || keychain) && tp_reg[si] && sx_clen[si] == 1 && load8(tp_sxcode(si, 1)) == 0xef;
    if sx_clen[si] != 0 && ev_delegate(si) == 0 && ca_sender == 0 && hd_rpc == 0 {
        return hd_tx_drop(txj, hd_inv(14));           // RejectCallerWithCode (EIP-3607)
    }
    sx_touch_j(si);
    let create_nonce = sx_nonce[si];
    if w_is_zero(nkw) {
        if sx_nonce[si] != nonce {
            return hd_tx_drop(txj, hd_inv(15));
        }
        if nonce == 18446744073709551615 {
            return hd_tx_drop(txj, hd_inv(25));       // NonceOverflowInTransaction
        }
        if load8(ccr) == 0 {
            sx_set_nonce(si, nonce + 1);
            sx_make_live(si);        // a fresh sender exists from now on
        }
    } else if expiring == 1 {
        if vb == 0 {
            return hd_tx_drop(txj, hd_inv(16));
        }
        let hh = hd_xw(17);
        if tempo_at(Fork.T1B) && HD_FT == 1 {
            // the same bytes: the payload tx_sighash hashes, then the
            // sender, hashed once in the encoder's buffer
            if hd_ftk_hh(tx, sender, hh) == 0 {   // node/handler_ft.tl
                if hd_ftp_sigpay(tx) == 0 {
                    hd_aa_enc(tx, 0, hh);
                }
                enc_copy(sender, 20);
                let wq = wp;
                keccak256(enc_at(0, wq), wq, hh);
            }
        } else if tempo_at(Fork.T1B) {
            hd_aa_enc(tx, 1, hh);
            let wn = wp; if wn > 16777216 { exit(99); }   // a signing payload fits hd_buf (HD_BUFN) with the sender
            hd_copy(hd_bufp(), enc_at(0, wn), wn);
            hd_copy(mem_sl(hd_bufp(), HD_BUFN, wn, 20), sender, 20);
            keccak256(hd_buf, wp + 20, hh);
        } else {
            // pre-T1B replay hash: the transaction hash (envelope.tx_hash)
            hd_aa_enc(tx, 2, hh);
            keccak256(wb, wp, hh);
        }
        tlg_nonce_in_block_timestamp = now;
        let nm = 0;
        if ft != 0 {
            nm = hd_ftn_mark(ft, hh, vb, now);   // node/handler_ft.tl
        } else {
            nm = hdl_tlg_nonce_mark(hh, vb);
        }
        if nm != 0 {
            return hd_tx_drop(txj, hd_inv(17));
        }
    } else {
        let ns = hd_xw(18);
        let kb = hd_xw(19);
        w_to_be(kb, 0, nkw);
        hd_nonce_slot(ns, sender, kb);
        let v = hd_xw(20);
        hd_tx_sload(anon, ns, v);
        if hd_be64(v) != nonce || hd_iszero(v, 24) == 0 {
            return hd_tx_drop(txj, hd_inv(18));
        }
        // The checked program's increment_nonce: NonceOverflow at 2^64 - 1
        // (the key is nonzero here, so not InvalidNonceKey).
        if hdl_tlg_nonce_incr(sender, kb) != 0 {
            return hd_tx_drop(txj, hd_inv(25));       // NonceOverflowInTransaction
        }
    }
    if HD_KADEBUG == 1 && (keychain || has_ka) {
        // "KA <block> <now> <mode> <sender> <key> <keys slot> <row>"
        // (tests/node/keychain); mode 0 existing key, 1 same-tx
        // authorization, 2 root-signed authorization in a root tx, 3 admin
        // delegation (key: the acting admin key)
        let md = 0;
        let kk = hd_xw(10); hd_copy(kk, kid, 20);   // a copy: reassigning kk would drop its span
        if has_ka {
            md = 3;
            if same_tx {
                md = 1;
            } else if keychain == 0 {
                md = 2;
                if hd_ka_kid == 0 { exit(99); } hd_copy(kk, hd_ka_kid, 20);   // allocated with the key authorization's buffers
            }
        }
        let d0 = hd_xw(9);
        hd_map(d0, sender, 20, HD_KC_KEYS);
        let dk = hd_xw(8);
        hd_map2(dk, kk, 20, d0);
        let dv = hd_xw(7);
        hd_tx_peek(hd_akc(), dk, dv);
        put(75); put(65); put(32); put_num(load64(env + BE_NUMBER)); put(32); put_num(now); put(32);
        put_num(md); put(32); hd_phex(sender, 20); put(32); hd_phex(kk, 20); put(32);
        hd_phex(dk, 32); put(32); hd_phex(dv, 32); put(10);
    }
    // prepare_keychain, existing-key path
    if keychain && same_tx == 0 {
        let kv = hd_kc_validate(sender, now, otype, has_ka);
        if kv != 0 {
            return hd_tx_drop(txj, hd_inv(kv));
        }
    }
    // collect_fee
    let coll: AmountW = hd_xw(21);
    hd_spend(coll, gl, price);
    if hd_rpc == 1 {
        w_zero(coll);
    }
    let ftc = 2;
    if ft != 0 {
        ftc = hd_ftf_pre(ft, cok, coll);      // node/handler_ft.tl: 2 not taken
    }
    if ftc == 2 {
        ftc = hd_aa_collect(cok, coll, txj);
    }
    if ftc != 0 {
        return hd_tx_drop(txj, hd_inv(19));
    }
    // apply_key_authorization: after fee collection, outside the batch
    // checkpoint, unmetered (T1B+: intrinsic only)
    if has_ka {
        let ar = hd_ka_apply(ka, sender, now, txj);
        if ar == 2 {
            return hd_tx_drop(txj, hd_inv(68));       // KeychainPrecompileError
        }
        if ar != 0 {
            hd_aa_unsup = 29;
            return hd_tx_drop(txj, IfRes.Unavailable);
        }
        if same_tx {
            // set_transaction_key, then authorize_transfer of the fee
            hd_kc_on = 1;
            let kaw = hd_xw(13);
            w_from_be(kaw, hd_akc(), 0, 20);
            let kai = sx_slot(kaw);
            let tk = hd_xw(12);
            let kv = hd_xw(11);
            w_set64(tk, HD_KC_TKEY);
            w_from_be(kv, kid, 0, 20);
            hd_tx_tset(kai, tk, kv);
            if w_is_zero(coll) == 0 && hd_eq(hd_fpay(), sender, 20) {
                if hd_kc_spend(sender, hd_ftok(), coll) != 0 {
                    return hd_tx_drop(txj, hd_inv(47));
                }
            }
        }
    }
    if hd_vonly == 1 {
        return hd_tx_drop(txj, IfRes.Ok);
    }
    // apply_authorization_list: after the key authorization, before the
    // commitments and the batch; its refund joins the batch's (record_refund)
    let au_rf = 0;
    if nau != 0 {
        au_rf = hd_auth_apply(auths, sender, txj);
    }
    // register_commitments: an unregistered signing account gets its
    // initial commitment and marker, outside the batch checkpoint
    let crn = hd_cr_n;
    if crn > 2 { exit(99); }         // hd_ca_role keeps at most two roles
    let rr = 0;
    while rr < crn fuel 2 {
        let rs = hd_cr_s[rr];
        if tp_reg[rs] == 0 {
            ca_register_commit(hd_cr_c[rr], rs);
        }
        rr = rr + 1;
    }
    // execute_batch: one checkpoint over all calls; any failure reverts all
    let snap = jr_n;
    let remaining = HD_UNBOUNDED;
    let unb = gas_genesis != 0 && intr > gl;
    if !unb {
        remaining = tp_sub(gl, intr);
    }
    let st = EvStatus.Ok;
    if keychain && tempo_at(Fork.T3) {
        hd_scopes(sender);
        if hd_sc_gas > remaining {
            st = EvStatus.Err;
            remaining = 0;
        } else {
            remaining = remaining - hd_sc_gas;
            if hd_sc_fail != 0 {
                st = EvStatus.Revert;
            }
        }
        if st != EvStatus.Ok {
            jr_revert(snap);
        }
    }
    let zero = hd_xw(22);
    w_zero(zero);
    evm_unsupported = 0;
    if tr_on == 1 && st == EvStatus.Ok {
        // tempo's handler runs the calls one level below the transaction,
        // so tracers nest them under one root (handler.rs execute_batch)
        tr_enter(TraceKind.Call, acct_addr(si), zero, 0, 0, 0, remaining);   // exec/trace.tl
        tr_batch = 1;
    }
    k = 0;
    while k < n && st == EvStatus.Ok fuel HD_MAXC {
        let dl = hd_clen[k];
        let d = hd_cdata_at(k, dl);
        if load8(ccr + k) == 1 {
            let sn = sx_nonce[si];
            if sn == 18446744073709551615 {
                ev_r_gas = remaining;
            } else {
                sx_set_nonce(si, sn + 1);
                sx_make_live(si);
                let caw = hd_xw(23);
                ev_create_addr(caw, si, create_nonce);
                let nt = sx_slot(caw); if nt >= SX_MAXA { exit(99); }   // as si
                sx_warm_acct(nt);
                st = ev_do_create(EV_REC, si, nt, zero, d, dl, remaining, 0);
            }
        } else {
            let tw = mem_sl(ctw, HD_CTW_BYTES, 32 * k, 32);
            let t = 0;
            if HD_FT == 1 {
                t = hd_acct(hd_cto_at(k));   // sx_slot(tw) through hd_acct's cache
            } else {
                t = sx_slot(tw);
            }
            if t >= SX_MAXA { exit(99); }   // as si
            sx_warm_acct(t);
            let codei = t;
            let dg = ev_delegate(t);
            if dg != 0 {
                codei = dg - 1;
                sx_warm_acct(codei);
            }
            let pre = tz_is_precompile_addr(tw) || tp_is_precompile(tw);
            if tr_on == 1 {
                tr_enter(TraceKind.Call, acct_addr(si), acct_addr(t), zero, d, dl, remaining);
                if pre {
                    tr_mark_pre();
                }
                ev_r_len = 0;
            }
            if sx_live[t] == 0 && pre == 0 {
                ev_r_gas = remaining;
            } else {
                sx_make_live(t);
                sx_touch_j(t);
                if pre {
                    tp_caller = si + 1;
                    let fs = HD_FTT_NO;
                    if ft != 0 {
                        // node/handler_ft.tl: the one call, its 68 bytes
                        fs = hd_ftt_call(ft, t, si, hd_cdata_at(0, 68), remaining, env, now, txj);
                    }
                    if fs == HD_FTT_NO {
                        st = ev_precompile(t, d, dl, remaining);
                    } else {
                        st = EvStatus(fs);
                    }
                    tp_caller = 0;
                } else if sx_clen[codei] == 0 {
                    ev_r_gas = remaining;
                } else {
                    let ccl = sx_clen[codei];
                    st = ev_exec_frame(EV_REC, tp_sxcode(codei, ccl), ccl, t, si, zero, d, dl, 0, remaining, 0);
                }
            }
            if tr_on == 1 {
                tr_exit(st, ev_r_gas, ev_r_out, ev_r_len);
            }
        }
        if evm_unsupported != 0 {
            hd_aa_unsup = 100 + evm_unsupported;
            return hd_tx_drop(txj, IfRes.Unavailable);
        }
        remaining = ev_r_gas;
        if st != EvStatus.Ok {
            jr_revert(snap);
            if nk_zero && load8(ccr) == 1 {
                sx_set_nonce(si, tp_add(sx_nonce[si], 1));   // burn_create_nonce_on_failure
                sx_make_live(si);
            }
        }
        k = k + 1;
    }
    if tr_on == 1 && tr_batch == 1 {
        tr_exit(EvStatus.Ok, remaining, 0, 0);
    }
    tz_status = st;
    hd_aa_out = ev_r_out;            // the last call's output (eth_call answers it)
    hd_aa_outn = ev_r_len;
    tp_settle_credits(st == EvStatus.Ok);
    // unbounded (Genesis): spent against the original limit saturates to
    // zero, so the floor settles it
    let used: Gas = 0;
    if !unb {
        used = tp_sub(gl, remaining);
    }
    let rf = tp_add(sx_refund, au_rf);
    let rq = gp(GP_MAX_REFUND_QUOTIENT);
    if rq == 0 { exit(99); }         // the division trapped on 0 before
    let cap = used / rq;
    if slt(rf, 0) {
        rf = cap;                    // config.rs:255 net-negative refund -> full cap
    }
    if rf > cap {
        rf = cap;
    }
    tz_refund = rf;
    used = tp_sub(used, rf);
    if used < floor {
        used = floor;
    }
    let actual: AmountW = hd_xw(5);
    hd_spend(actual, used, price);
    let ftp = 1;
    if ft != 0 {
        ftp = hd_ftf_post(ft, actual, coll, env, txj);   // node/handler_ft.tl: 1 not taken
    }
    if ftp != 0 {
        hd_fee_post(actual, coll, env);
    }
    lg_sync();
    hd_tx_close(txj);
    if_success = st == EvStatus.Ok;
    if_gas_used = used;
    hd_logs_build();
    return na_write_back();
}


// Genesis execution budget when the 2D nonce gas pushes intrinsic over the
// gas limit (handler.rs: u64::MAX; any budget no call can exhaust).
const HD_UNBOUNDED = 4611686018427387904;

// Invalid-transaction exits of hd_aa carry a number; HD_DEBUG = 1 prints the
// first 40 with the fee payer and token (INV k payer token).
const HD_DEBUG = 0;
var hd_dbg: u64;
var hd_inv_last: u64;
var hd_intr_req: u64;    // hd_inv(10): the intrinsic gas it needed (node/rpc_pool.tl)
// T14 validate_root_keys + granted_key_access_gas (configurable_account/
// mod.rs:414-489), after the tx warm set and before the beneficiary's: the
// key-authorization signer, the fee payer (sponsored) and the access key
// (keychain) are each loaded and warmed, and each distinct non-caller one
// pays an account access (tempo.tl tp_root_key_gas); then the granted key,
// unless it is the caller or already charged. TP_MAX: a role's root key is
// retired (tx invalid). Configurable signers and delegates are not checked:
// their accounts (hd_ca_role) only count as charged.
var hd_rk_w: u64;        // 8 words: the role accounts so far
@range(8) var hd_rk_n: u64;
var hd_cr_c: [u64; 2];   // the configurable roles (S_CA_SIG slots) for register_commitments
var hd_cr_s: [u64; 2];   //   and their account slots
@range(2) var hd_cr_n: u64;

@total @once fn hd_rk_init() -> u64 {
    if hd_rk_w == 0 {
        hd_rk_w = nd_alloc(HD_RK_BYTES);
    }
    hd_rk_n = 0;
    hd_cr_n = 0;
    return 0;
}

fn hd_rk_seen(w: u64) -> u64 {
    let j = 0;
    while j < hd_rk_n fuel 8 {
        if w_eq(w, hd_rk_w + 32 * j) {
            return 1;
        }
        j = j + 1;
    }
    return 0;
}

fn hd_rk_role(a20: u64, si: u64) -> u64 {
    let n = hd_rk_n;
    if hd_rk_w == 0 || n >= 8 { exit(99); }   // hd_rk_init ran; at most 2 + 3 roles a tx
    let w = hd_rk_w + 32 * n;
    w_from_be(w, a20, 0, 20);
    let g = tp_root_key_gas(sx_slot(w), si, hd_rk_seen(w));
    hd_rk_n = n + 1;
    return g;
}

// One configurable role of validate_configurable_roles (mod.rs:315): the
// signing account of S_CA_SIG c loaded and warmed, its code and witness
// checked and its registration priced (ca_role_gas; the sender's creation
// is paid only when the role account is the caller), plus one account
// access when it is not the caller; an account already charged pays only
// its derivation again. TP_MAX: invalid.
fn hd_ca_role(c: u64, si: u64, paid: u64) -> u64 {
    let n = hd_rk_n;
    let m = hd_cr_n;
    if hd_rk_w == 0 || n >= 8 || m >= 2 { exit(99); }   // hd_rk_init ran; hd_aa calls this at most twice a tx
    let w = hd_rk_w + 32 * n;
    w_from_be(w, pool_o(fld(c, 0)), 0, 20);
    let ri = sx_slot(w);
    let seen = hd_rk_seen(w);
    let cold = sx_warm_acct(ri);
    let p = 0;
    if ri == si {
        p = paid;
    }
    let g = ca_role_gas(c, ri, p);
    if g == TP_MAX {
        return TP_MAX;
    }
    hd_rk_n = n + 1;
    hd_cr_c[m] = c;
    hd_cr_s[m] = ri;
    hd_cr_n = m + 1;
    if seen {
        if ca_reg == 1 {
            let sn = ca_sn;
            if sn > POOL { exit(99); }   // an owner list's length: it fits the decode pool
            return ca_kgas(34 + 32 + 2 + 21 * sn);
        }
        return 0;
    }
    if ri != si {
        if cold {
            g = wadd(g, gp(GP_COLD_ACCOUNT));   // gas: far below 2^64
        } else {
            g = wadd(g, gp(GP_WARM));
        }
    }
    return g;
}

// After the configurable roles (hd_ca_role): their accounts count as charged.
fn hd_t14_roles(si: u64, keychain: u64, has_ka: u64, sponsored: u64) -> u64 {
    let g = 0;
    let r = 0;
    if has_ka && hd_ka_ca == 0 {
        r = hd_rk_role(hd_ka_signer, si);
        if r == TP_MAX {
            return TP_MAX;
        }
        g = wadd(g, r);   // gas: far below 2^64
    }
    if sponsored {
        r = hd_rk_role(hd_fpay(), si);
        if r == TP_MAX {
            return TP_MAX;
        }
        g = wadd(g, r);
    }
    if keychain && hd_ca_kc == 0 {
        r = hd_rk_role(hd_kid, si);
        if r == TP_MAX {
            return TP_MAX;
        }
        g = wadd(g, r);
    }
    if has_ka {
        let n = hd_rk_n;
        if hd_rk_w == 0 || n >= 8 { exit(99); }   // hd_rk_init ran; at most 2 + 3 roles a tx
        let w = hd_rk_w + 32 * n;
        w_from_be(w, hd_ka_kid, 0, 20);
        let i = sx_slot(w);
        if i != si && hd_rk_seen(w) == 0 {
            if sx_warm_acct(i) {
                g = wadd(g, gp(GP_COLD_ACCOUNT));
            } else {
                g = wadd(g, gp(GP_WARM));
            }
        }
    }
    return g;
}

// hd_aa's transaction journal as a session (tl0c/session.tl,
// docs/TYPESTATE.md): opened once the static checks pass, then on every path
// either dropped (its writes reverted, for an invalid or unavailable exit)
// or closed (kept). A return that forgets either is error 124, a second
// end is 123: no rejected transaction's writes reach the block. It opens
// only with the checks' tokens, validate_chain_id's AaChainOk and the
// intrinsic gas check's IntrOk (a plain value there is 115), so no state is
// written for a 0x76 tx before both passed; and the steps that write the
// transaction's state (the fee collection, apply_key_authorization,
// apply_authorization_list, and the fast lanes' TIP-20 call and settlement in
// node/handler_ft.tl) are uses of the open journal, so one run before it
// opens or after it ended has no token (123) and its writes could not be
// reverted with the rest. The tokens are ghost parameters (tl0c/modes.tl):
// erased, so the ELF is byte for byte the one without them.
session TxJournal {
    -> TxOpen by hd_tx_open;
    TxOpen -> by hd_tx_drop;
    TxOpen -> by hd_tx_close;
    TxOpen: hd_aa_collect;
    TxOpen: hd_ka_apply;
    TxOpen: hd_auth_apply;
}

@ghost(cok, iok) fn hd_tx_open(cok: AaChainOk, iok: IntrOk) -> TxOpen {
    tx_reset();
    sx_tx_begin();
    return 1;
}

// Reverts the journal's writes, ends it and gives v (hd_aa's result).
fn hd_tx_drop(j: TxOpen, v: u64) -> u64 {
    if HD_FT == 1 {
        hd_ftw_clear();              // node/handler_ft.tl
    }
    jr_revert(0);
    sx_tx_end();
    return v;
}

fn hd_tx_close(j: TxOpen) -> u64 {
    if HD_FT == 1 {
        hd_ftw_clear();              // node/handler_ft.tl
    }
    sx_tx_end();
    return 0;
}

fn hd_inv(k: u64) -> u64 {
    hd_inv_last = k;
    if HD_DEBUG == 1 && hd_dbg < 40 {
        hd_dbg = wadd(hd_dbg, 1);
        put(73); put(78); put(86); put(32); put_num(k); put(32);
        hd_phex(hd_fpay(), 20); put(32); hd_phex(hd_ftok(), 20); put(10);
    }
    return IfRes.Invalid;
}

@total @span(a, n) @pre(n <= 64) fn hd_phex(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 64 {
        let b = load8(a + i);
        let h = b >> 4;
        let l = b & 15;
        if h < 10 { put(48 + h); } else { put(87 + h); }
        if l < 10 { put(48 + l); } else { put(87 + l); }
        i = i + 1;
    }
    return 0;
}

// ---- keychain call scopes (handler.rs:1062 prevalidate_call_scopes, T3+) --
// AccountKeychain (account_keychain/mod.rs:118): keys 0, spending_limits 1,
// key_scopes 2. key_scopes[keccak(account || key_id)] = KeyScope { is_scoped
// (+0), targets: Set (+1 values length, +2 positions), target_scopes (+3) };
// TargetScope { selectors: Set (+0, +1), selector_scopes (+2) };
// SelectorScope { recipients: Set (+0, +1) }. The walk runs under a metered
// storage provider: each SLOAD costs 2100 cold / 100 warm.
const HD_KC_SCOPES = 2;

var hd_a_kc: u64;        // 0xaaaaaaaa00.. (20 bytes)
var hd_kid: u64;         // access key id (20 bytes)
var hd_sc_gas: Gas;      // gas the walk used
var hd_sc_fail: u64;     // 0 allowed, 1 CallNotAllowed (revert)

// d32 = a32 + k (big-endian, k small).
@total fn hd_add32(d32: u64, a32: u64, k: u64) -> u64 {
    let w = hd_xw(23);
    w_from_be(w, a32, 0, 32);
    let t = hd_xw(22);
    w_set64(t, k);
    w_add(w, w, t);
    w_to_be(d32, 0, w);
    return 0;
}


// ---- keychain spending limits on the fee (TIP20 transfer_fee_pre_tx ->
// AccountKeychain::authorize_transfer / verify_and_update_spending, and
// transfer_fee_post_tx -> refund_spending_limit from T1C) -------------------
// keys[account][key_id] = AuthorizedKey packed right-aligned: byte 0 type,
// bytes 1..8 expiry (u64), byte 9 enforce_limits, 10 is_revoked, 11 is_admin.
// spending_limits[keccak(account || key_id)][token] = { remaining (+0),
// max u128 | period u64 << 128 | period_end u64 << 192 (+1) }.
// Transient: transaction_key (slot 4), tx_origin (slot 5).
const HD_KC_KEYS = 0;
const HD_KC_LIMITS = 1;
const HD_KC_TKEY = 4;
const HD_KC_ORIGIN = 5;

var hd_kc_on: u64;       // 1: the current tx is keychain-signed (hd_kid set)
var hd_kc_topic: u64;    // AccessKeySpend topic

@total @span(p, 32) fn hd_is_max32(p: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        if load8(p + i) != 255 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}


// ---- pre-T8 rewards in the fee path (tip20 transfer_fee_pre_tx /
// transfer_fee_post_tx -> rewards.rs update_rewards), unmetered ------------
// user_reward_info 17 { reward_recipient +0, reward_per_token +1,
// reward_balance +2 }, global_reward_per_token 15, opted_in_supply 16.

var hd_rw: u64;          // 16 scratch words

@once @span(return, 32) @pre(k < 16) fn hd_rww(k: u64) -> u64 {
    if hd_rw == 0 {
        hd_rw = nd_alloc(HD_RW_BYTES);
    }
    if hd_rw == 0 { exit(99); }
    return mem_sl(hd_rw, HD_RW_BYTES, 32 * k, 32);
}

// k32 = base32 + i
@total fn hd_rw_add(k32: u64, base32: u64, i: u64) -> u64 {
    let w = hd_rww(14);
    w_from_be(w, base32, 0, 32);
    let a = hd_rww(15);
    w_set64(a, i);
    w_add(w, w, a);
    w_to_be(k32, 0, w);
    return 0;
}

// update_rewards(holder) of token tok: the cached delegate into out20.
@grant(rawstate) @effect(txstate) @span(tok, 20, holder20, 20, out20, 20) fn hd_rw_update(tok: u64, holder20: u64, out20: u64) -> u64 {
    let base = hd_rww(0);
    hd_map(base, holder20, 20, 17);
    let k = hd_rww(1);
    let rr = hd_rww(2);
    let rpt = hd_rww(3);
    let rb = hd_rww(4);
    hd_sload(tok, base, rr);
    hd_rw_add(k, base, 1);
    hd_sload(tok, k, rpt);
    hd_rw_add(k, base, 2);
    hd_sload(tok, k, rb);
    hd_copy(out20, rr + 12, 20);
    let g = hd_rww(5);
    hd_zero(k, 32);
    store8(k + 31, 15);
    hd_sload(tok, k, g);
    let gw = hd_rww(6);
    w_from_be(gw, g, 0, 32);
    let uw = hd_rww(7);
    w_from_be(uw, rpt, 0, 32);
    if w_lt(gw, uw) {
        return 1;
    }
    let dw = hd_rww(8);
    w_sub(dw, gw, uw);
    if w_is_zero(dw) {
        return 0;
    }
    if hd_iszero(out20, 20) == 0 {
        let bv = hd_rww(9);
        hd_balance(tok, holder20, bv);
        let bw = hd_rww(10);
        w_from_be(bw, bv, 0, 32);
        w_mul(bw, bw, dw);
        let pw = hd_rww(11);
        w_set64(pw, 1000000000000000000);
        w_div(bw, bw, pw);
        if hd_eq(out20, holder20, 20) {
            let rw = hd_rww(12);
            w_from_be(rw, rb, 0, 32);
            w_add(rw, rw, bw);
            w_to_be(rb, 0, rw);
        } else {
            let db = hd_rww(9);
            hd_map(db, out20, 20, 17);
            let dk = hd_rww(11);
            hd_rw_add(dk, db, 2);
            let d2 = hd_rww(13);
            hd_sload(tok, dk, d2);
            let rw2 = hd_rww(12);
            w_from_be(rw2, d2, 0, 32);
            w_add(rw2, rw2, bw);
            w_to_be(d2, 0, rw2);
            hd_sstore(tok, dk, d2);
        }
    }
    hd_sstore(tok, base, rr);
    hd_rw_add(k, base, 1);
    hd_sstore(tok, k, g);
    hd_rw_add(k, base, 2);
    hd_sstore(tok, k, rb);
    return 0;
}

// opted_in_supply (u128) += amount (add = 1) or -= amount.
@grant(rawstate) @span(tok, 20, amount, 32) fn hd_rw_opted(tok: Addr20, amount: AmountW, add: u64) -> u64 {
    let k = hd_rww(0);
    hd_zero(k, 32);
    store8(k + 31, 16);
    let v = hd_rww(1);
    hd_sload(tok, k, v);
    let w = hd_rww(2);
    w_zero(w);
    w_from_be(w, v, 16, 16);
    if add == 1 {
        w_add(w, w, amount);
    } else {
        if w_lt(w, amount) {
            return 1;
        }
        w_sub(w, w, amount);
    }
    w_to_be(v, 0, w);
    hd_sstore(tok, k, v);
    return 0;
}

// The fee path's rewards step for holder moving amount (add = 1: refund in).
@grant(txstate) @span(tok, 20, holder20, 20, amount, 32) fn hd_rw_fee(tok: Addr20, holder20: Addr20, amount: AmountW, add: u64) -> u64 {
    if tempo_at(Fork.T8) {
        return 0;
    }
    let d = hd_bp() + 448;
    hd_rw_update(tok, holder20, d);
    if hd_iszero(d, 20) == 0 {
        hd_rw_opted(tok, amount, add);
    }
    return 0;
}


// ---- 0x76 key_authorization (evm/src/handler.rs calculate_key_authorization_gas,
// validate_key_authorization, apply_key_authorization; precompiles
// account_keychain/mod.rs authorize_key_internal) ---------------------------
// Modelled: a root-signed (or same-tx authorize-and-use) authorization of a
// primitive key with optional expiry, limits (T3 periodic) and call scopes.
// Also modelled from T14: ConfigurableAccount key types (TIP-1111 delegate
// grants) and configurable-signed authorizations (the grant role, checked in
// validate_state), and call-scope rows already in storage (set.rs). Not
// modelled (IfRes.Unavailable, hd_aa_unsup 26, 29): a crypto hook missing from
// the build, a stored set past HD_SET_CAP elements or a full bytes4 vector.

var hd_kab: u64;         // 40 scratch 32-byte buffers
var hd_kaw: u64;         // 4 scratch words
var hd_ka_gas: Gas;      // intrinsic gas of the last checked authorization
var hd_ka_kid: u64;      // its key id (20 bytes)
var hd_ka_root: u64;     // 1: signed by the sender (root), 0: by an admin key (T6)
unitless hd_ka_root "a 0/1 flag: the authorization was signed by the sender's root key, not a trie root";
var hd_ka_signer: u64;   // 20: the account that signed it
var hd_ka_sigty: u64;    // its signature type (0 secp256k1, 1 P256, 2 WebAuthn)
var hd_ka_deleg: u64;    // 1: admin-signed authorization used by its signer's tx (T6)
var hd_ka_topic: u64;    // KeyAuthorized(address,address,uint8,uint64)

@once fn hd_ka_init() -> u64 {
    if hd_kab != 0 {
        return 0;
    }
    hd_kab = nd_alloc(HD_KAB_BYTES);
    hd_kaw = nd_alloc(HD_KAW_BYTES);
    hd_ka_kid = nd_alloc(32);
    hd_ka_signer = nd_alloc(32);
    hd_ka_topic = nd_alloc(32);
    if hd_ka_topic == 0 { exit(99); }   // nd_alloc halts rather than return 0
    hd_put64be(hd_ka_topic, 0x7c46af0758d3eca5);
    hd_put64be(hd_ka_topic + 8, 0xe8195833bff1e515);
    hd_put64be(hd_ka_topic + 16, 0x3f6249fc0f2968a8);
    hd_put64be(hd_ka_topic + 24, 0x78fd28544315a03c);
    return 0;
}

@span(return, 32) @pre(k <= 39) fn hd_kb(k: u64) -> u64 {
    if hd_kab == 0 { exit(99); }
    return hd_kab + 32 * k;
}

// d32 = a32 + k (256-bit, big-endian).
@total fn hd_ka_add(d32: u64, a32: u64, k: u64) -> u64 {
    let w = hd_kaw;
    let t = hd_kaw + 32;
    w_from_be(w, a32, 0, 32);
    w_set64(t, k);
    w_add(w, w, t);
    w_to_be(d32, 0, w);
    return 0;
}

// Storage word holding an address (right-aligned) or a u64.
@effect(rawstate) fn hd_ka_store_addr(slot32: u64, a20: u64) -> u64 {
    let v = hd_kb(39);
    hd_zero(v, 12);
    hd_copy(v + 12, a20, 20);
    hd_sstore(hd_akc(), slot32, v);
    return 0;
}

@grant(rawstate) @effect(txstate) fn hd_ka_store_u64(slot32: u64, x: u64) -> u64 {
    let v = hd_kb(39);
    hd_u64_32(v, x);
    hd_sstore(hd_akc(), slot32, v);
    return 0;
}

// 1 when trailing-option field j of struct slot x is present (omitted
// trailing fields leave the pool slot stale: j >= pool_l(x)).
fn hd_ka_has(x: u64, j: u64) -> u64 {
    if j >= pool_l(x) {
        return 0;
    }
    return pool_p(fld(x, j)) != 0;
}

// The child of trailing-option field j of x, or 0 when absent.
fn hd_ka_optf(x: u64, j: u64) -> u64 {
    if hd_ka_has(x, j) == 0 {
        return 0;
    }
    return pool_v(fld(x, j));
}

// Storage-creating scope rows (call_scope_storage_slots) and the T4 surcharge
// (call_scope_extra_gas) of the allowed_calls list c (0 = none).
var hd_ka_extra: u64;
fn hd_ka_scope_slots(c: u64) -> u64 {
    hd_ka_extra = 5000;
    if c == 0 {
        return 0;
    }
    let n = pool_l(c);
    if n == 0 {
        return 1;
    }
    if n > 65536 { exit(99); }   // past the loop's fuel it trapped
    let sets = 0;
    let sels = 0;
    let cons = 0;
    let recips = 0;
    let j = 0;
    while j < n fuel 65536 {
        let rules = fld(fld(c, j), 1);
        let nr = pool_l(rules);
        if nr > 65536 { exit(99); }   // past the loop's fuel it trapped
        if nr != 0 {
            sets = wadd(sets, 1);    // the counts below each count distinct pool slots
        }
        sels = wadd(sels, nr);
        let k = 0;
        while k < nr fuel 65536 {
            let nrec = pool_l(fld(fld(rules, k), 1));
            if nrec != 0 {
                cons = wadd(cons, 1);
                recips = wadd(recips, nrec);
            }
            k = k + 1;
        }
        j = j + 1;
    }
    if sets > POOL || sels > POOL || cons > POOL || recips > POOL { exit(99); }   // distinct decoded slots
    hd_ka_extra = 5000 + 7000 * n + 7000 * sels + 5000 * recips;
    if tempo_at(Fork.T4) {
        return 1 + n * 2 + 1 + sels * 2 + sets + cons + recips * 2;
    }
    return 1 + n * 3 + sels * 3 + cons + recips * 2;
}

// Validates the key authorization ka (S_SKA slot) of a tx from sender with
// chain id chain and sets hd_ka_gas / hd_ka_kid. IfRes.Ok, else IfRes.Unavailable
// (hd_aa_unsup set) or IfRes.Invalid.
fn hd_ka_check(ka: u64, sender: u64, chain: u64) -> u64 {
    hd_ka_init();
    let a = fld(ka, 0);
    let cid = pool_v(fld(a, 0));
    if cid != chain && (cid != 0 || tempo_at(Fork.T1C)) {
        return hd_inv(40);
    }
    if pool_v(fld(a, 1)) > 3 || (pool_v(fld(a, 1)) == 3 && tempo_before(Fork.T14)) {
        return hd_inv(50);           // UnsupportedContext / InvalidSignatureType
    }
    if hd_ka_kid == 0 { exit(99); }   // hd_ka_init allocated it
    hd_copy(hd_ka_kid, pool_span(fld(a, 2), 20), 20);   // FieldKind.Fix 20
    if hd_iszero(hd_ka_kid, 20) {
        return hd_inv(41);           // ZeroPublicKey
    }
    let wit = hd_ka_has(a, 6);
    if wit && tempo_before(Fork.T5) {
        return hd_inv(48);
    }
    let adm = hd_ka_has(a, 7);
    if adm {
        if tempo_before(Fork.T6) || hd_ka_has(a, 3) || hd_ka_has(a, 4) || hd_ka_has(a, 5) || hd_eq(hd_ka_kid, sender, 20) {
            return hd_inv(49);
        }
        if tempo_at(Fork.T14) {
            return hd_inv(51);       // TIP-1137 authorize_admin_key: InvalidKeyId
        }
    }
    let acct = fld(a, 8);
    let has_acct = hd_ka_has(a, 8);
    if has_acct {
        if tempo_before(Fork.T6) {
            return hd_inv(52);       // T6 key authorization fields before T6
        }
        if hd_eq(pool_o(pool_v(acct)), sender, 20) == 0 {
            return hd_inv(53);       // key authorization account mismatch
        }
    }
    // signer
    let h = hd_kb(0);
    enc_init();
    enc_field(DEC_DEP, a);
    keccak256(wb, wp, h);
    let sf = fld(ka, 1);
    let sl = pool_l(sf);
    let sp = pool_span(sf, sl);
    if sig_parse(DEC_DEP, sp, sl, SigMode.Account) != 0 {
        return hd_inv(42);
    }
    hd_ka_sigty = sg_prim;
    let sg = 3000;
    if sg_prim == SigType.Config {
        // a configurable account's owner quorum (T14): its full
        // verification gas; the grant role is checked in validate_state
        if tempo_before(Fork.T14) {
            return hd_inv(71);       // ConfigurableAccountError::UnsupportedContext
        }
        hd_ka_ca = sg_ca;
        hd_ka_sigty = 3;
        sg = ca_sig_vgas(sg_ca);
    } else if sg_prim == SigType.P256 {
        sg = 8000;
    } else if sg_prim == SigType.WebAuthn {
        sg = 8000;
        let wl = sg_wa_len;
        let wo = sg_wa;
        if wo < sp || wl > MAX_WEBAUTHN { exit(99); }   // sig_parse: inside its span, its length checked
        let wa = mem_sl(sp, sl, wo - sp, wl);
        let i = 0;
        while i < wl fuel 4096 {
            if load8(wa + i) == 0 {
                sg = wadd(sg, 4);    // at most 8000 + 16 * 2048
            } else {
                sg = wadd(sg, 16);
            }
            i = i + 1;
        }
    }
    let who = hd_kb(1);
    if sg_off != sp || sg_len != sl { exit(99); }   // sig_parse set them; nothing since parses
    let e = approval_recover(DEC_DEP, sp, sl, h, who);
    if e == 1 {
        hd_aa_unsup = 26;            // crypto hook unavailable
        return IfRes.Unavailable;
    }
    if e != 0 {
        return hd_inv(43);
    }
    if hd_ka_signer == 0 { exit(99); }   // hd_ka_init allocated it
    hd_copy(hd_ka_signer, who, 20);
    hd_ka_root = hd_eq(who, sender, 20);
    if hd_ka_root == 0 {
        if tempo_before(Fork.T6) {
            return hd_inv(44);       // KeyAuthorizationNotSignedByRoot
        }
        if has_acct == 0 {
            return hd_inv(54);       // admin-signed key authorization account mismatch
        }
        // the tx must be signed by this admin key: hd_aa, hd_kc_validate
    }
    // limits, periodic limits and call scopes before T3
    let lim = hd_ka_optf(a, 4);
    let nlim = 0;
    if lim != 0 {
        nlim = pool_l(lim);
        if nlim > 65536 { exit(99); }   // past the loop's fuel it trapped
        let j = 0;
        while j < nlim fuel 65536 {
            if hd_ka_has(fld(lim, j), 2) && tempo_before(Fork.T3) {
                return hd_inv(45);
            }
            j = j + 1;
        }
    }
    let calls = hd_ka_optf(a, 5);
    if calls != 0 && tempo_before(Fork.T3) {
        return hd_inv(46);
    }
    if tempo_at(Fork.T1B) {
        let sload = gp(GP_COLD_SLOAD);
        let slots = nlim;
        if tempo_at(Fork.T3) {
            slots = nlim * 2;
        }
        let ns = 1 + slots;
        let sc = hd_ka_scope_slots(calls);
        if tempo_at(Fork.T3) {
            ns = wadd(ns, sc);       // gas terms here stay far below 2^64
        }
        let ss = wsub(gp(GP_SSTORE_SET), gp(GP_WARM));   // SstoreSetWithoutLoadCost
        if tempo_at(Fork.T7) {
            ss = wadd(ss, 245000);   // STORAGE_CREDIT_VALUE
        }
        let g = wadd(wadd(sg, sload), wadd(wmul(ss, ns), 2000));
        if wit {
            g = wadd(wadd(g, sload), 1500);   // KEY_AUTH_EXTRA_EVENT_BUFFER
        }
        if adm && tempo_at(Fork.T6) {
            g = wadd(g, 1500);
        }
        if tempo_at(Fork.T4) {
            g = wadd(g, hd_ka_extra);
        }
        hd_ka_gas = g;
    } else {
        hd_ka_gas = wadd(27000 + 22000 * nlim, sg);
        if tempo_at(Fork.T1) {
            // T1/T1A (apply_key_authorization metered): authorize_key runs
            // with every gas parameter zero but SstoreSetWithoutLoadCost and
            // WarmStorageReadCost, its gas added to the intrinsic gas: TLOAD
            // transaction_key, SLOAD of the key row, the pre-T4 group load,
            // one SSTORE set per new row (the key, each nonzero limit) and
            // KeyAuthorized's LOG base (375).
            let ss = wsub(gp(GP_SSTORE_SET), gp(GP_WARM));
            let rows = 1;
            let j2 = 0;
            while j2 < nlim fuel 65536 {
                let af = fld(fld(lim, j2), 1);
                let al = pool_l(af);
                if al > 32 { exit(99); }   // FieldKind.Uint 32: at most 32 bytes
                let ap = pool_span(af, al);
                let k2 = 0;
                let nz = 0;
                while k2 < al fuel 64 {
                    if load8(ap + k2) != 0 {
                        nz = 1;
                    }
                    k2 = k2 + 1;
                }
                rows = wadd(rows, nz);
                j2 = j2 + 1;
            }
            hd_ka_gas = wadd(wadd(hd_ka_gas, wmul(3, gp(GP_WARM))), wadd(375, wmul(ss, rows)));
        }
    }
    return IfRes.Ok;
}

// ---- Set (precompiles storage/types/set.rs) for apply_key_authorization,
// unmetered: length slot len32, positions (u32, 1-based) at keccak(el ||
// len32 + 1), values from keccak(len32) (bytes4 eight to a word from the
// right, an address per word). Helpers return 0, 1 (unavailable: a set
// past HD_SET_CAP elements, or a full bytes4 vector, Fatal in the
// reference) or 2 (a length past u32: Panic(UnderOverflow), the key
// authorization fails).
const HD_SET_CAP = 1048576;
var hd_sb: u64;          // 12 scratch words
var hd_sn: u64;          // length of the last hd_set_len

@once @span(return, 32) @pre(k <= 11) fn hd_sw(k: u64) -> u64 {
    if hd_sb == 0 {
        hd_sb = nd_alloc(HD_SB_BYTES);
    }
    if hd_sb == 0 { exit(99); }
    return hd_sb + 32 * k;
}

// load_checked_len into hd_sn: 0, or 1 + the helper code above.
@grant(rawstate) @span(len32, 32) fn hd_set_len(len32: u64) -> u64 {
    let v = hd_sw(0);
    hd_sload(hd_akc(), len32, v);
    if hd_iszero(v, 28) == 0 {
        return 3;
    }
    hd_sn = hd_be64(v);
    if hd_sn > HD_SET_CAP {
        return 2;
    }
    return 0;
}

@grant(rawstate) @span(len32, 32, out, 32) fn hd_set_get(len32: u64, i: u64, klen: u64, out: u64) -> u64 {
    let d = hd_sw(1);
    keccak256(len32, 32, d);
    let es = hd_sw(2);
    let v = hd_sw(3);
    if klen == 4 {
        hd_ka_add(es, d, i / 8);
        hd_sload(hd_akc(), es, v);
        hd_copy(out, mem_sl(v, 32, 28 - (i % 8) * 4, 4), 4);
        return 0;
    }
    hd_ka_add(es, d, i);
    hd_sload(hd_akc(), es, v);
    hd_copy(out, mem_sl(v, 32, 12, 20), 20);
    return 0;
}

// SetHandler::delete: every position cleared, the length zeroed, the value
// slots zeroed.
@grant(rawstate) @span(len32, 32) @pre(klen <= 32) fn hd_set_del(len32: u64, klen: u64) -> u64 {
    let r = hd_set_len(len32);
    if r != 0 {
        return r - 1;
    }
    let n = hd_sn;
    if n > HD_SET_CAP { exit(99); }   // hd_set_len returned 0
    let p1 = hd_sw(4);
    hd_ka_add(p1, len32, 1);
    let e = hd_sw(5);
    let ps = hd_sw(6);
    let z = hd_sw(7);
    hd_zero(z, 32);
    let i = 0;
    while i < n fuel HD_SET_CAP {
        hd_set_get(len32, i, klen, e);
        hd_map2(ps, e, klen, p1);
        hd_sstore(hd_akc(), ps, z);
        i = i + 1;
    }
    hd_sstore(hd_akc(), len32, z);
    let slots = n;
    if klen == 4 {
        slots = (n + 7) / 8;
    }
    let d = hd_sw(8);
    keccak256(len32, 32, d);
    let es = hd_sw(9);
    i = 0;
    while i < slots fuel HD_SET_CAP {
        hd_ka_add(es, d, i);
        hd_sstore(hd_akc(), es, z);
        i = i + 1;
    }
    return 0;
}

// clear_target_selectors(target) under key_scopes base32: each stored
// selector's recipients deleted, then the selectors set.
@span(base32, 32, t20, 20) fn hd_clear_target(base32: u64, t20: u64) -> u64 {
    let t3 = hd_sw(10);
    hd_ka_add(t3, base32, 3);
    let ts = hd_kb(37);
    hd_map2(ts, t20, 20, t3);
    let r = hd_set_len(ts);
    if r != 0 {
        return r - 1;
    }
    let n = hd_sn;
    if n > HD_SET_CAP { exit(99); }   // hd_set_len returned 0
    let ts2 = hd_kb(38);
    hd_ka_add(ts2, ts, 2);
    let sel = hd_sw(11);
    let ss = hd_kb(29);
    let i = 0;
    while i < n fuel HD_SET_CAP {
        hd_set_get(ts, i, 4, sel);
        hd_map2(ss, sel, 4, ts2);
        r = hd_set_del(ss, 20);
        if r != 0 {
            return r;
        }
        i = i + 1;
    }
    return hd_set_del(ts, 4);
}

// Set::insert(el): nothing when present, else its position and a push.
@grant(rawstate) @effect(txstate) @span(len32, 32, el, klen) @pre(klen >= 1 && klen <= 20) fn hd_set_ins(len32: u64, el: u64, klen: u64) -> u64 {
    let p1 = hd_sw(4);
    hd_ka_add(p1, len32, 1);
    let ps = hd_sw(6);
    hd_map2(ps, el, klen, p1);
    let v = hd_sw(5);
    hd_sload(hd_akc(), ps, v);
    if hd_iszero(v, 32) == 0 {
        return 0;
    }
    let r = hd_set_len(len32);
    if r == 3 {
        return 2;
    }
    let len = hd_sn;
    if len >= 0xffffffff {           // below 2^32: hd_set_len read 4 bytes
        return 2;                    // checked_position
    }
    if klen <= 16 && len >= 0xffffffff / klen {
        return 1;                    // Fatal: Vec is at max capacity
    }
    hd_ka_store_u64(ps, len + 1);
    let d = hd_sw(1);
    keccak256(len32, 32, d);
    let es = hd_sw(2);
    if klen <= 16 {
        let per = 32 / klen;
        hd_ka_add(es, d, len / per);
        let w = hd_sw(3);
        hd_sload(hd_akc(), es, w);
        let end = (len % per) * klen + klen;
        if end > 32 { exit(99); }   // len % per < 32 / klen
        hd_copy(mem_sl(w, 32, 32 - end, klen), el, klen);
        hd_sstore(hd_akc(), es, w);
    } else {
        if klen != 20 { exit(99); }   // an address set
        hd_ka_add(es, d, len);
        hd_ka_store_addr(es, el);
    }
    hd_ka_store_u64(len32, len + 1);
    return 0;
}

// Set::write(recipients rl): the old values' positions cleared, the new
// values and positions, the length, then the stale tail cleared.
@grant(rawstate) @effect(txstate) @span(len32, 32) fn hd_set_write(len32: u64, rl: u64) -> u64 {
    let r = hd_set_len(len32);
    if r != 0 {
        return r - 1;
    }
    let old = hd_sn;
    if old > HD_SET_CAP { exit(99); }   // hd_set_len returned 0
    let p1 = hd_sw(4);
    hd_ka_add(p1, len32, 1);
    let e = hd_sw(5);
    let ps = hd_sw(6);
    let z = hd_sw(7);
    hd_zero(z, 32);
    let i = 0;
    while i < old fuel HD_SET_CAP {
        hd_set_get(len32, i, 20, e);
        hd_map2(ps, e, 20, p1);
        hd_sstore(hd_akc(), ps, z);
        i = i + 1;
    }
    let d = hd_sw(8);
    keccak256(len32, 32, d);
    let es = hd_sw(9);
    let n = pool_l(rl);
    if n > 65536 { exit(99); }   // a decoded list's length
    i = 0;
    while i < n fuel 65536 {
        let el = pool_span(fld(rl, i), 20);
        hd_map2(ps, el, 20, p1);
        hd_ka_store_u64(ps, i + 1);
        hd_ka_add(es, d, i);
        hd_ka_store_addr(es, el);
        i = i + 1;
    }
    hd_ka_store_u64(len32, n);
    i = n;
    while i < old fuel HD_SET_CAP {
        hd_ka_add(es, d, i);
        hd_sstore(hd_akc(), es, z);
        i = i + 1;
    }
    return 0;
}

// authorize_key for sender at time now (validated by hd_ka_check): the key
// row, its limits and call-scope tree, and KeyAuthorized. 0, or 1 when the
// state is not what a fresh key needs (unavailable).
@grant(txstate) @span(sender, 20) @ghost(j) fn hd_ka_apply(ka: u64, sender: u64, now: u64, j: TxOpen) -> u64 {
    hd_ka_init();
    let a = fld(ka, 0);
    if hd_ka_kid == 0 || hd_kab == 0 || hd_ka_topic == 0 { exit(99); }   // hd_ka_init allocated them
    let kid = hd_ka_kid;
    let kb = hd_kab;
    let topic = hd_ka_topic;
    let kt = pool_v(fld(a, 1));
    if kt > 3 { exit(99); }          // FieldKind.Enum 3: the decoder rejects key types past 3
    let s0 = hd_kb(2);
    hd_map(s0, sender, 20, HD_KC_KEYS);
    let ks = hd_kb(3);
    hd_map2(ks, kid, 20, s0);
    let ef = hd_ka_optf(a, 3);
    let expiry = TP_MAX;
    if ef != 0 {
        expiry = pool_v(ef);
    }
    if tempo_at(Fork.T14) {
        // with_warm_caller_info: a caller with a commitment carries [0xef]
        let cw = hd_kb(35);
        w_from_be(cw, sender, 0, 20);
        let ci = sx_slot(cw);
        if tp_reg[ci] && (acct_code_len(ci) != 1 || load8(tp_sxcode(ci, 1)) != 0xef) {
            return 2;                // InvalidKeyId
        }
        let kw = hd_kb(36);
        w_from_be(kw, kid, 0, 20);
        let ki = sx_slot(kw);
        if kt == 3 {
            // TIP-1111 delegate grant: not the caller, a native account,
            // code matching its registration
            kc_init();
            if hd_eq(kid, sender, 20) || tp_valid_native_account(kw, gas_tempo) == 0 || kc_code_ok(ki) == 0 {
                return 2;            // InvalidKeyId
            }
        } else if tp_reg[ki] != 0 {
            return 2;                // retired root: InvalidSignatureType
        }
    }
    if tempo_is_t0() && expiry <= now {
        return 2;                    // ExpiryInPast (is_t0(): not under Genesis)
    }
    let old = hd_kb(4);
    hd_tx_sload(hd_akc(), ks, old);
    if hd_iszero(old + 23, 8) == 0 || load8(old + 21) != 0 {
        return 2;                    // KeyAlreadyExists / KeyAlreadyRevoked
    }
    let lim = hd_ka_optf(a, 4);
    let nl = 0;
    if lim != 0 {
        nl = pool_l(lim);
    }
    if nl > 65536 { exit(99); }   // past the loop's fuel it trapped
    if lim != 0 && tempo_at(Fork.T3) {
        // seen_tokens: a token twice is InvalidSpendingLimit
        let j0 = 0;
        while j0 < nl fuel 65536 {
            let j1 = j0 + 1;
            while j1 < nl fuel 65536 {
                if hd_eq(pool_o(fld(fld(lim, j0), 0)), pool_o(fld(fld(lim, j1), 0)), 20) {
                    return 2;
                }
                j1 = j1 + 1;
            }
            j0 = j0 + 1;
        }
    }
    let wf0 = hd_ka_optf(a, 6);
    if wf0 != 0 {
        let w0 = hd_kb(26);
        hd_map(w0, sender, 20, 3);
        let w1 = hd_kb(27);
        hd_map2(w1, pool_span(wf0, 32), 32, w0);   // FieldKind.Fix 32
        let wv = hd_kb(28);
        hd_tx_sload(hd_akc(), w1, wv);
        if hd_iszero(wv, 32) == 0 {
            return 2;                // KeyAuthorizationWitnessAlreadyBurned
        }
    }
    let row = hd_kb(5);
    hd_zero(row, 32);
    store8(row + 31, kt);
    hd_put64be(row + 23, expiry);
    store8(row + 22, hd_ka_has(a, 4));
    let adm = hd_ka_has(a, 7);
    store8(row + 20, adm);
    hd_tx_sstore(hd_akc(), ks, row);
    // spending_limits[keccak(account || key)][token]
    let b = mem_sl(kb, HD_KAB_BYTES, 32 * 6, 40);   // words 6-7
    hd_copy(b, sender, 20);
    hd_copy(b + 20, kid, 20);
    let lk = hd_kb(7);
    keccak256(b, 40, lk);
    if lim != 0 {
        let l0 = hd_kb(8);
        hd_map(l0, lk, 32, HD_KC_LIMITS);
        let j = 0;
        while j < nl fuel 65536 {
            let it = fld(lim, j);
            let st = hd_kb(9);
            hd_map2(st, pool_span(fld(it, 0), 20), 20, l0);   // FieldKind.Fix 20
            let am = hd_kb(10);
            hd_zero(am, 32);
            let af = fld(it, 1);
            let al = pool_l(af);
            if al > 32 { exit(99); }   // FieldKind.Uint 32: at most 32 bytes
            hd_copy(mem_sl(am, 32, 32 - al, al), pool_span(af, al), al);
            hd_tx_sstore(hd_akc(), st, am);
            if tempo_at(Fork.T3) {
                if hd_iszero(am, 16) == 0 {
                    return 2;        // InvalidSpendingLimit (> u128)
                }
                let pf = hd_ka_optf(it, 2);
                let period = 0;
                if pf != 0 {
                    period = pool_v(pf);
                }
                let pend = 0;
                if period != 0 {
                    pend = TP_MAX;
                    if now <= TP_MAX - period {
                        pend = now + period;
                    }
                }
                let pk = hd_kb(11);
                hd_copy(pk, am, 32);
                hd_put64be(pk, pend);
                hd_put64be(pk + 8, period);
                let st1 = hd_kb(12);
                hd_ka_add(st1, st, 1);
                hd_tx_sstore(hd_akc(), st1, pk);
            }
            j = j + 1;
        }
    }
    if tempo_at(Fork.T3) && adm == 0 {
        // replace_allowed_calls: key_scopes[lk] = { is_scoped, targets (Set,
        // 2 slots), target_scopes }
        let base = hd_kb(13);
        hd_map(base, lk, 32, 2);
        let tl = hd_kb(14);
        hd_ka_add(tl, base, 1);
        // clear_all_target_scopes: each stored target's tree, then targets
        let r = hd_set_len(tl);
        if r > 1 {
            return r - 1;
        }
        let nt = hd_sn;
        if nt > HD_SET_CAP { exit(99); }   // hd_set_len returned 0
        let t0 = hd_kb(15);
        let j0 = 0;
        while j0 < nt fuel HD_SET_CAP {
            hd_set_get(tl, j0, 20, t0);
            r = hd_clear_target(base, t0);
            if r != 0 {
                return r;
            }
            j0 = j0 + 1;
        }
        r = hd_set_del(tl, 20);
        if r != 0 {
            return r;
        }
        let calls = hd_ka_optf(a, 5);
        if calls == 0 {
            hd_ka_store_u64(base, 0);
        } else {
            hd_ka_store_u64(base, 1);
            let tsb = hd_kb(16);
            hd_ka_add(tsb, base, 3);
            let nc = pool_l(calls);
            if nc > 65536 { exit(99); }   // past the loop's fuel it trapped
            let j2 = 0;
            while j2 < nc fuel 65536 {
                // upsert_target_scope
                let sc = fld(calls, j2);
                let tgt = pool_span(fld(sc, 0), 20);   // FieldKind.Fix 20
                r = hd_set_ins(tl, tgt, 20);
                if r != 0 {
                    return r;
                }
                r = hd_clear_target(base, tgt);
                if r != 0 {
                    return r;
                }
                let t = hd_kb(17);
                hd_map2(t, tgt, 20, tsb);
                let rules = fld(sc, 1);
                let ssb = hd_kb(19);
                hd_ka_add(ssb, t, 2);
                let nr = pool_l(rules);
                if nr > 65536 { exit(99); }   // past the loop's fuel it trapped
                let k = 0;
                while k < nr fuel 65536 {
                    let ru = fld(rules, k);
                    let sel = pool_span(fld(ru, 0), 4);   // FieldKind.Fix 4
                    r = hd_set_ins(t, sel, 4);
                    if r != 0 {
                        return r;
                    }
                    let rl = fld(ru, 1);
                    let sv = hd_kb(20);
                    hd_map2(sv, sel, 4, ssb);
                    if pool_l(rl) != 0 {
                        r = hd_set_write(sv, rl);
                    } else if tempo_before(Fork.T4) {
                        r = hd_set_del(sv, 20);
                    }
                    if r != 0 {
                        return r;
                    }
                    k = k + 1;
                }
                j2 = j2 + 1;
            }
        }
    }
    let wf = hd_ka_optf(a, 6);
    if wf != 0 {
        // KeyAuthorizationWitness(account indexed, witness indexed)
        let tw = mem_sl(kb, HD_KAB_BYTES, 32 * 21, 96);   // words 21-23
        hd_put64be(tw, 0x1f09d8956d18ea18);
        hd_put64be(tw + 8, 0x5372a3f7f40aca24);
        hd_put64be(tw + 16, 0xbb45f303920c37c5);
        hd_put64be(tw + 24, 0xf0605f4871da41f6);
        hd_zero(tw + 32, 12);
        hd_copy(tw + 44, sender, 20);
        hd_copy(tw + 64, pool_span(wf, 32), 32);
        hd_lg_add(hd_akc(), 3, tw, tw, 0);
    }
    // KeyAuthorized(account indexed, publicKey indexed, signatureType, expiry)
    let tp = mem_sl(kb, HD_KAB_BYTES, 32 * 21, 96);
    hd_copy(tp, topic, 32);
    hd_zero(tp + 32, 64);
    hd_copy(tp + 44, sender, 20);
    hd_copy(tp + 76, kid, 20);
    let d = mem_sl(kb, HD_KAB_BYTES, 32 * 25, 64);   // words 25-26
    hd_u64_32(d, kt);
    hd_u64_32(d + 32, expiry);
    hd_lg_add(hd_akc(), 3, tp, d, 64);
    if adm {
        // AdminKeyAuthorized(account indexed, publicKey indexed)
        hd_put64be(tp, 0x493bc0240c1da6c7);
        hd_put64be(tp + 8, 0x92754dc5247d39ed);
        hd_put64be(tp + 16, 0x76c71c99a43e1677);
        hd_put64be(tp + 24, 0x7538687f8d05e88e);
        hd_lg_add(hd_akc(), 3, tp, d, 0);
    }
    return 0;
}

unitless hd_set_len "a status (0, or 1 + a helper code) of loading a checked length into hd_sn, not a length";

// The handler's and exec's first-use buffers, mapped at startup instead of
// on the block path (node/val_glue.tl node_start calls this before its
// first fork). Each is an arena block or a private MAP_NORESERVE mapping
// whose pages stay untouched until the run uses them, so only when the
// range is mapped changes; a process forked later inherits it untouched,
// which reads as the zeroed block it would have made itself. The few that
// write (hd_fp_init, hd_ka_init, hd_kc_init: 32 bytes each; ap_init: the
// environment) write what the first block would.
@init fn hd_static_init() -> u64 {
    hd_fp_init();
    hd_rpc_mw_once();
    hd_au_init();
    hd_hx_init();
    hd_rk_init();
    hd_rww(0);
    hd_ka_init();
    hd_sw(0);
    hd_kc_init();
    hd_ftb();
    hd_ftcb();
    hd_ftkr();
    hd_ftkp();
    hd_ftka();
    hd_ftkq();
    hd_ftc_named();
    hd_ftfb();
    hd_fttb();
    hd_blc();
    px_fd_alloc();
    px_pn_alloc();
    px_tf_alloc();
    px_t_alloc();
    px_bw_alloc();
    px_ef_alloc();
    px_dt_alloc();
    px_ws_alloc();
    tp_cc_alloc();
    tp_chh_alloc();
    tp_wbb_alloc();
    tp_wb_alloc();
    tp_pw_alloc();
    tp_bat_alloc();
    al_init();
    lg_init();
    ap_init();
    ev_pac_init();
    sx_rs_init();
    fk_rt_alloc();
    return 0;
}
