// xe_idx.tl: the xe engine's index in the offline builder (X-M1,
// docs/engine/xe_m1.md): a 20-byte address to a u32 account index (open
// addressing, linear probing), and per account the facts that never change
// (its slot keys, its bloom bits, its static flags) and the node-state
// record handles of its slots per token. Values are never kept here: every
// value xe uses comes from the node state when a run is gathered
// (src-tl/xe/xe_nb.tl) and goes back to it at write-back. A handle is an
// opaque store/state.tl record (src-tl/xe/xe_nst.tl): a stale one costs a
// table lookup there, never a wrong value.
//
// An account index is also the kernel's (src-tl/xe/xe_kern.tl): its
// balance cells and flags byte are found by it. Tokens get ids 0 ..
// XE_NTOK - 1 on first sight.
//
// On the node with xe's intake (TL_XE_SRC=1: xe_aix.tl's account index
// open before the first xi_init, xi_ax) the indexes are the account
// index's, the ones admission writes into each record, and the token ids
// admission's columns (xe_adm.tl xe_adm_tcol): an admitted record's
// indexes and columns are the kernel's as they are (x3_prep reads them;
// xi_ax_acc / xi_ax_tok fill an account's or a token's record on first
// sight), and xi_get / xi_find / xi_tokid answer from the same index and
// columns for every other address (the fee manager, a record admission
// left without indexes, the journal's accounts). xi's own table is unused
// then. The account index never reuses or evicts an index, so the records
// and x3's per-account cache keep theirs for the process's life. Only the
// process that opened the index (admission's, which is the leader's today)
// inserts into it from here: a forked process that meets a new address
// gets XI_NONE (the generic path).

@deterministic;

const XI_MAX = 1048576;          // accounts the index holds (below the kernel's XE_MAXA)
const XI_NONE = 1048576;         // no index: the table is full
const XI_REC = 256;              // bytes an account
const XI_RB = 268435456;         // XI_MAX * XI_REC
const XI_TCAP = 2097152;         // table slots: 2 * XI_MAX, so the load stays at most 1/2
const XI_TMASK = 2097151;
const XI_TB = 16777216;          // XI_TCAP * 8
const XI_AMIN = 1024;            // the smallest account cap TL_XE_ACCTS takes

// The account cap: TL_XE_ACCTS (rounded up to a power of two, XI_AMIN ..
// XI_MAX; unset: XI_MAX) accounts, read once by xi_init. The table uses its
// first 2 x xi_amax slots (xi_tmask + 1), so its resident size follows the
// cap: every slot of the used part is touched (homes are random), 8 bytes
// each, 16 MiB at XI_MAX, 2 MiB at 131,072. A new account past the cap
// gets XI_NONE (the generic path), counted in xi_nfull.

// An account's record.
const XA_PAD = 0;      // pad32(addr): 12 zero bytes, then the address at 12
const XA_BKEY = 32;    // balances[addr] in every TIP-20: keccak256(pad32(addr) . u(9))
const XA_PKEY = 64;    // TIP403Registry receive_policies[addr]: keccak256(pad32(addr) . u(3))
const XA_UKEY = 96;    // FeeManager user_tokens[addr]: keccak256(pad32(addr) . u(1))
const XA_BLOOM = 128;  // bloom indices of pad32(addr) as a log topic (3 x 11 bits)
const XA_SFL = 136;    // static flags (XF_SLOW: zero, a precompile, a TIP-20, a fixed contract, virtual, the guard)
const XA_RUN = 144;    // the run that last read its account facts (xe_nb)
const XA_HP = 152;     // record handle: receive_policies[addr]
const XA_HU = 160;     // record handle: user_tokens[addr]
const XA_HB = 168;     // record handles: balances[addr] per token id (XE_NTOK words)
const XA_RB = 200;     // the run that last read its balance per token id (XE_NTOK words)
const XA_URUN = 232;   // the run that last read user_tokens[addr]
const XA_UNZ = 240;    // 1 when that value was nonzero

// A token's record (XE_NTOK of them).
const XT_REC = 256;
const XT_B = 1024;     // XE_NTOK * XT_REC
const XT_PAD = 0;      // pad32(token)
const XT_BIND = 32;    // TIP403Registry token_transfer_policies[token]: keccak256(pad32(token) . u(4))
const XT_COLL = 64;    // FeeManager collected_fees[coinbase][token] for the coinbase at XT_CB
const XT_CB = 96;      // that coinbase, pad32
const XT_BLOOM = 128;  // bloom indices of the token address as a log address
const XT_HCUR = 136;   // record handles: currency (slot 4), paused (12), slot 7, the binding, collected_fees
const XT_HPAU = 144;
const XT_HS7 = 152;
const XT_HBIND = 160;
const XT_HCOLL = 168;
const XT_USED = 176;   // 1 once the id names a token
const XT_CBOK = 184;   // 1 when XT_COLL is for XT_CB
const XT_RUN = 192;    // the run that last read its config (xe_nb)
const XT_CFG = 200;    // that config: the kernel's XC_* bits
const XT_FRUN = 208;   // the run that last read its fee side (collected_fees, the fee manager's balance)
const XT_CLO = 216;    // collected_fees[coinbase][token] as read then, low and high 64 bits
const XT_CHI = 224;

// The fixed contracts, pad32 each, then scratch.
const XF_B = 512;
const XFA_FM = 0;      // FeeManager 0xfeec..
const XFA_NM = 32;     // NonceManager 0x4e4f4e4345..
const XFA_REG = 64;    // TIP403Registry 0x403c..
const XFA_KC = 96;     // AccountKeychain 0xaaaaaaaa..
const XFA_PATH = 128;  // pathUSD 0x20c0..00
const XFA_PRE = 192;   // a mapping key's preimage (64 bytes)
const XFA_H = 256;     // a digest (32 bytes)

var xi_tab: u64;       // XI_TB bytes: index + 1 per slot, 0 empty
var xi_acc: u64;       // XI_RB bytes: the records
var xi_tok: u64;       // XT_B bytes
var xi_fix: u64;       // XF_B bytes
@capacity(1048576, drop) var xi_n: u64;    // accounts indexed
@range(1048577) var xi_amax: u64;          // the account cap (0 before xi_init: XI_MAX)
var xi_tmask: u64;                         // 2 * xi_amax - 1 (0 before xi_init: XI_TMASK)
var xi_nfull: u64;                         // new accounts refused at the cap
var xi_k_acc: [u8; 16] = "TL_XE_ACCTS=";
var xi_fm: u64;        // the fee manager's index
var xi_ready: u64;
var xi_ax: u64;        // 1: the indexes are xe_aix.tl's and the token ids xe_adm_tcol's (set by xi_init)
var xi_okm: u64;       // with xi_ax: XI_MAX bytes, 1 once account i's record is filled
var xi_wpid: u64;      // with xi_ax: the process that may insert into the account index

@span(return, XI_TB) fn xi_tabm() -> u64 {
    if xi_tab == 0 {
        xi_tab = nd_mmap(XI_TB);
    }
    if xi_tab == 0 { exit(99); }
    return xi_tab;
}

@span(return, XI_RB) fn xi_accm() -> u64 {
    if xi_acc == 0 {
        xi_acc = nd_mmap(XI_RB);
        nd_pool_note(xi_acc, XI_RB, ND_P_XI_ACC);
    }
    if xi_acc == 0 { exit(99); }
    return xi_acc;
}

@span(return, XT_B) fn xi_tokm() -> u64 {
    if xi_tok == 0 {
        xi_tok = nd_alloc(XT_B);
    }
    if xi_tok == 0 { exit(99); }
    return xi_tok;
}

@span(return, XF_B) fn xi_fixm() -> u64 {
    if xi_fix == 0 {
        xi_fix = nd_alloc(XF_B);
    }
    if xi_fix == 0 { exit(99); }
    return xi_fix;
}

// With xi_ax: account i's filled byte.
@span(return, 1) @pre(i < XI_MAX) fn xi_okp(i: u64) -> u64 {
    if xi_okm == 0 {
        xi_okm = nd_mmap(XI_MAX);
    }
    if xi_okm == 0 { exit(99); }
    return mem_sl(xi_okm, XI_MAX, i, 1);
}

// Account i's record.
@insns(830) @span(return, XI_REC) @pre(i < XI_MAX) fn xi_rec(i: u64) -> u64 {
    return mem_sl(xi_accm(), XI_RB, XI_REC * i, XI_REC);
}

// Token id t's record.
@span(return, XT_REC) @pre(t < XE_NTOK) fn xi_trec(t: u64) -> u64 {
    return mem_sl(xi_tokm(), XT_B, XT_REC * t, XT_REC);
}

// A fixed contract's pad32 (o one of XFA_*).
@span(return, 32) @pre(o <= 128) fn xi_fixa(o: u64) -> u64 {
    return mem_sl(xi_fixm(), XF_B, o, 32);
}

// pad32 of the 20 bytes at a20 into p.
@total @span(p, 32, a20, 20) fn xi_pad(p: u64, a20: u64) -> u64 {
    store64(p, 0);
    store64(p + 8, 0);
    store64(p + 16, 0);
    store64(p + 24, 0);
    hd_copy(p + 12, a20, 20);
    return 0;
}

// keccak256(w32 . u(slot)) into out32: a mapping slot whose key is the word w32.
@span(out32, 32, w32, 32) fn xi_map(out32: u64, w32: u64, slot: u64) -> u64 {
    let b = xi_fixm();
    let p = mem_sl(b, XF_B, XFA_PRE, 64);
    hd_copy(p, w32, 32);
    hd_u64_32(p + 32, slot);
    keccak256(p, 64, out32);
    return 0;
}

// The bloom indices of the n bytes at a (an address or a topic): keccak256,
// three 11-bit numbers from its first six bytes (import.tl imp_logs_bloom).
@span(a, n) @pre(n <= 32) fn xi_bloom(a: u64, n: u64) -> u64 {
    let h = mem_sl(xi_fixm(), XF_B, XFA_H, 32);
    keccak256(a, n, h);
    let b0 = ((load8(h) << 8) | load8(h + 1)) & 2047;
    let b1 = ((load8(h + 2) << 8) | load8(h + 3)) & 2047;
    let b2 = ((load8(h + 4) << 8) | load8(h + 5)) & 2047;
    return b0 | (b1 << 11) | (b2 << 22);
}

// The 32-byte padded addresses at p and q are equal.
@total @span(p, 32, q, 32) fn xi_eqw(p: u64, q: u64) -> u64 {
    if load64(p + 8) == load64(q + 8) && load64(p + 16) == load64(q + 16) && load64(p + 24) == load64(q + 24) && load64(p) == load64(q) {
        return 1;
    }
    return 0;
}

// The static flags of the address padded at p (32 bytes): XF_SLOW when the
// lanes or the kernel leave it to the generic path in any role (the zero
// address or a precompile, a TIP-20, a fixed contract, a virtual address,
// the receive-policy guard).
@span(p, 32) fn xi_sflags(p: u64) -> u64 {
    let a = p + 12;
    if load64(p + 8) == 0 && load64(p + 16) == 0 && (load64(p + 24) & 0x0000ffffffffffff) == 0 {
        return XF_SLOW;              // the first 18 bytes zero: 0 and the precompiles
    }
    if load8(a) == 0x20 && load8(a + 1) == 0xc0 && hd_iszero(a + 2, 10) == 1 {
        return XF_SLOW;              // a TIP-20
    }
    let f = xi_fixm();
    let i = 0;
    while i < 4 fuel 4 {
        if xi_eqw(p, mem_sl(f, XF_B, 32 * i, 32)) == 1 {
            return XF_SLOW;          // the fee manager, NonceManager, the registry, the keychain
        }
        i = i + 1;
    }
    if load8(a) == 0xb1 && load8(a + 1) == 0x0c && hd_iszero(a + 2, 18) == 1 {
        return XF_SLOW;              // the receive-policy guard
    }
    let v = 1;
    i = 4;
    while i < 14 fuel 14 {
        if load8(mem_sl(p, 32, 12 + i, 1)) != 0xfd {
            v = 0;
        }
        i = i + 1;
    }
    if v == 1 {
        return XF_SLOW;              // virtual (TIP-1022)
    }
    return 0;
}

// The mask of the table's used slots.
@total fn xi_mask() -> u64 {
    let m = xi_tmask;
    if m == 0 || m > XI_TMASK {
        return XI_TMASK;
    }
    return m;
}

// The account cap in force.
@total fn xi_cap() -> u64 {
    let a = xi_amax;
    if a == 0 || a > XI_MAX {
        return XI_MAX;
    }
    return a;
}

// The table's home slot of the address at a20.
@total @span(a20, 20) fn xi_home(a20: u64) -> u64 {
    let x = load64(a20) ^ rotl(load64(a20 + 8), 23) ^ rotl(load64(a20 + 12), 41);
    return (wmul(x, 0x9E3779B97F4A7C15) >> 43) & xi_mask();
}

// Fills account i's record for the address at a20.
@insns(178500) @span(a20, 20) @pre(i < XI_MAX) fn xi_fill(i: u64, a20: u64) -> u64 {
    let r = xi_rec(i);
    xi_pad(r, a20);
    xi_map(r + XA_BKEY, r, HD_T20_BALANCES);
    xi_map(r + XA_PKEY, r, 3);
    xi_map(r + XA_UKEY, r, HD_FM_USER);
    store64(r + XA_BLOOM, xi_bloom(r, 32));
    store64(r + XA_SFL, xi_sflags(r));
    store64(r + XA_RUN, 0);
    store64(r + XA_HP, 0);
    store64(r + XA_HU, 0);
    store64(r + XA_URUN, 0);
    store64(r + XA_UNZ, 0);
    let t = 0;
    while t < XE_NTOK fuel XE_NTOK {
        store64(r + XA_HB + 8 * t, 0);
        store64(r + XA_RB + 8 * t, 0);
        t = t + 1;
    }
    return 0;
}

// With xi_ax: account i (the account index's, of the address at a20)
// ready for the kernel, its record filled on first sight. 1, or 0 when i
// is past the cap (XI_NONE's path).
@span(a20, 20) fn xi_ax_acc(i: u64, a20: u64) -> u64 {
    if i >= XI_MAX || i >= xi_cap() {
        return 0;
    }
    let p = xi_okp(i);
    if load8(p) == 0 {
        xi_fill(i, a20);
        store8(p, 1);
    }
    return 1;
}

// With xi_ax: account i's balances[addr] slot (its record's XA_BKEY) when
// its record is filled, else 0 (the caller hashes it).
fn xi_bkey(i: u64) -> u64 {
    if xi_ax != 1 || xi_okm == 0 || i >= XI_MAX {
        return 0;
    }
    if load8(xi_okp(i)) == 0 {
        return 0;
    }
    return xi_rec(i) + XA_BKEY;
}

// With xi_ax: the index of the address at a20 from the account index,
// inserted when new (by the process that opened it only); XI_NONE when it
// has none, it is past the cap, or its probe run is full (XAI_SLOW: the
// account index's stash, which admission's records also leave without
// indexes, is not asked here).
@span(a20, 20) fn xi_get_ax(a20: u64) -> u64 {
    let k = xai_find(a20);
    if k == XAI_NONE && xo_getpid() == xi_wpid {
        k = xai_insert(a20);
    }
    if xi_ax_acc(k, a20) == 0 {
        xi_nfull = wadd(xi_nfull, 1);
        return XI_NONE;
    }
    return k;
}

// The index of the address at a20, made on first sight; XI_NONE when the
// index is full.
@span(a20, 20) fn xi_get(a20: u64) -> u64 {
    if xi_ax == 1 {
        return xi_get_ax(a20);
    }
    let tb = xi_tabm();
    let j = xi_home(a20);
    let m = xi_mask();
    let n = 0;
    while n < XI_TCAP fuel XI_TCAP {
        let s = mem_sl(tb, XI_TB, 8 * j, 8);
        let v = load64(s);
        if v == 0 {
            if xi_n >= XI_MAX || xi_n >= xi_cap() {
                xi_nfull = wadd(xi_nfull, 1);
                return XI_NONE;
            }
            let i = xi_n;
            xi_fill(i, a20);
            store64(s, i + 1);
            xi_n = i + 1;
            return i;
        }
        let i = v - 1;
        if i < XI_MAX {
            let r = xi_rec(i);
            if load64(r + 12) == load64(a20) && load64(r + 20) == load64(a20 + 8) && load64(r + 24) == load64(a20 + 12) {
                return i;
            }
        }
        j = (j + 1) & m;
        n = n + 1;
    }
    return XI_NONE;
}

// The index of the address at a20 when it has one (no insert), else
// XI_NONE (= XI_MAX). Probes the used part of the table as xi_get does
// (with xi_ax: the account index's, once its record is filled here).
@span(a20, 20) fn xi_find(a20: u64) -> u64 {
    if xi_ax == 1 {
        let k = xai_find(a20);
        if k >= XI_MAX || k >= xi_cap() || load8(xi_okp(k)) == 0 {
            return XI_NONE;
        }
        return k;
    }
    let tb = xi_tabm();
    let j = xi_home(a20);
    let m = xi_mask();
    let n = 0;
    while n < XI_TCAP fuel XI_TCAP {
        let v = load64(mem_sl(tb, XI_TB, 8 * j, 8));
        if v == 0 {
            return XI_NONE;
        }
        let i = v - 1;
        if i < XI_MAX {
            let r = xi_rec(i);
            if load64(r + 12) == load64(a20) && load64(r + 20) == load64(a20 + 8) && load64(r + 24) == load64(a20 + 12) {
                return i;
            }
        }
        j = (j + 1) & m;
        n = n + 1;
    }
    return XI_NONE;
}

// Token record r made for the TIP-20 at a20.
@span(r, XT_REC, a20, 20) fn xi_tfill(r: u64, a20: u64) -> u64 {
    hd_zero(r, XT_REC);
    xi_pad(r, a20);
    xi_map(r + XT_BIND, r, 4);
    store64(r + XT_BLOOM, xi_bloom(r + 12, 20));
    store64(r + XT_USED, 1);
    return 0;
}

// With xi_ax: token id t (admission's column) for the TIP-20 at a20, its
// record made on first sight. 1, or 0 when t is no kernel column or its
// record names another token (a forked process's columns can lag
// admission's).
@span(a20, 20) fn xi_ax_tok(t: u64, a20: u64) -> u64 {
    if t >= XE_NTOK {
        return 0;
    }
    let r = xi_trec(t);
    if load64(r + XT_USED) == 0 {
        xi_tfill(r, a20);
        return 1;
    }
    if load64(r + 12) == load64(a20) && load64(r + 20) == load64(a20 + 8) && load64(r + 24) == load64(a20 + 12) {
        return 1;
    }
    return 0;
}

// The id of the TIP-20 at a20 (taken on first sight), or XE_NTOK when the
// ids are spent. With xi_ax: admission's column (xe_adm_tcol).
@insns(87000) @span(a20, 20) fn xi_tokid(a20: u64) -> u64 {
    if xi_ax == 1 {
        let c = xe_adm_tcol(a20);
        if xi_ax_tok(c, a20) == 1 {
            return c;
        }
        return XE_NTOK;
    }
    let t = 0;
    while t < XE_NTOK fuel XE_NTOK {
        let r = xi_trec(t);
        if load64(r + XT_USED) == 0 {
            xi_tfill(r, a20);
            return t;
        }
        if load64(r + 12) == load64(a20) && load64(r + 20) == load64(a20 + 8) && load64(r + 24) == load64(a20 + 12) {
            return t;
        }
        t = t + 1;
    }
    return XE_NTOK;
}

// The fixed addresses and the fee manager's index, once.
fn xi_init() -> u64 {
    if xi_ready == 1 {
        return 0;
    }
    if xi_n == 0 {
        let want = imp_env(bufaddr(xi_k_acc), 12, 0);
        let a = XI_MAX;
        if want != 0 && want < XI_MAX {
            a = XI_AMIN;
            let k = 0;
            while k < 10 fuel 10 {
                if a < want {
                    a = a * 2;
                }
                k = k + 1;
            }
        }
        if a > XI_MAX {
            a = XI_MAX;
        }
        xi_amax = a;
        xi_tmask = 2 * a - 1;
        // xe's intake opened the account index (xe_in.tl xin_init): its
        // indexes are the kernel's (the header)
        if xai_t != 0 && xai_cap != 0 {
            xi_ax = 1;
            // the inserting process: this one, unless xe_in.tl named
            // admission's own process first (TL_XE_ADM_PROC=1: the leader
            // then only finds, and its fee manager was indexed before the
            // fork)
            if xi_wpid == 0 {
                xi_wpid = xo_getpid();
            }
        }
    }
    let f = xi_fixm();
    hd_zero(f, XF_B);
    hd_put64be(f + XFA_FM + 12, 0xfeec000000000000);
    hd_put64be(f + XFA_NM + 12, 0x4e4f4e4345000000);
    hd_put64be(f + XFA_REG + 12, 0x403c000000000000);
    hd_put64be(f + XFA_KC + 12, 0xaaaaaaaa00000000);
    hd_put64be(f + XFA_PATH + 12, 0x20c0000000000000);
    xi_fm = xi_get(f + XFA_FM + 12);
    xi_ready = 1;
    return 0;
}
