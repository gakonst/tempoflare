// Witness-backed state for the replay follower: the
// state_* hooks of node/iface.tl over (1) the prestate table of the block's
// A/S vector lines (prestateTracer) and (2) the parent
// state's sparse trie built from its W lines (eth_getProof nodes at block
// N-1, node/fetch_witness.sh; node/witness.tl). Reads missing from the table
// fall back to the trie; state_root applies every account and slot written
// this block to the parent trie and rehashes, so the root is checked per
// block without the full state (stateless, as reth's execution witness).
// TIP-1108 config commitments (node/iface.tl bk_state_config_commitment):
// an account leaf may carry Tempo's extension item (0x00 || hash) after the
// code hash; ws_acct_leaf decodes it into ws_cc under Tempo's rules and the
// write-back re-encodes it, so a leaf with one hashes back identically. A
// leaf whose extension Tempo would not decode (malformed, or any before
// T14) reads as missing and makes the block's root unavailable.
// Build: STATE_FILES="node/witness.tl node/state_store.tl".
//
// Checked (no @legacy): the tables' byte columns are blocks sv_init and
// ws_init allocate once (span globals), reached through getters that halt
// (SV_HALT) on an index past the table; the bk_state_* calls take the same
// spans as node/state_disk3.tl's (addr20 20 bytes, words 32). Leaf values
// are read in place through witness.tl's wt_mem; the account and slot
// leaves are written with rlp.tl's span writers.

@deterministic;

const SV_MAXA = 1048576;
const SV_MAXS = 4194304;
const SV_MAXJ = 4194304;
const SV_NONE = 18446744073709551615;
const SV_HALT = 93;           // an index past its table, or a leaf field longer than its word
const SV_ADDRB = 20971520;    // SV_MAXA x 20
const SV_W32B = 33554432;     // SV_MAXA x 32
const SS_W32B = 134217728;    // SV_MAXS x 32
const SJ_W32B = 134217728;    // SV_MAXJ x 32
const WS_POSTB = 8388608;     // SV_MAXA x 8
enum SvJournal {
    Acct = 1, // account fields changed: old values saved
    NewAcct,  // account appended
    Slot,     // slot changed: old value saved
    NewSlot,  // slot appended
    Flag,     // account existence flags changed: old sv_st | sv_wiped << 8 | sv_set << 16 saved
    Cc,       // config commitment changed: old sv_cc in sj_w1, old sv_ccw in sj_nonce
}
enum SvStatus {
    Parent, // sv_st: as in the parent state (not created or destroyed this block)
    Live,   // sv_st: written or created this block, exists
    Gone,   // sv_st: destroyed this block and not recreated
}

var sv_ready: u64;
@capacity(SV_MAXA, drop) var sv_n: u64;
var sv_addr: u64;      // 20 per account
var sv_bal: u64;       // 32 per account
var sv_ch: u64;        // 32 per account
var sv_cc: u64;        // 32 per account: config commitment written this block (sv_ccw)
var sv_ccw: [u8; SV_MAXA];  // 1: sv_cc holds it (set, or cleared by bk_state_destroy, this block)
@cell(nonce) var sv_nonce: [Nonce; SV_MAXA];
var sv_code: [u64; SV_MAXA];
var sv_codelen: [u64; SV_MAXA];
@capacity(SV_MAXS, drop) var ss_n: u64;
var ss_acct: [u64; SV_MAXS];
var ss_key: u64;       // 32 per slot
var ss_val: u64;       // 32 per slot
// Slot index: ss_find hashes (account, key) to a bucket and walks its chain
// instead of scanning every slot, which made a block's slot reads quadratic
// in the slots it touches. Chains run newest first (each link to an older
// slot), so dropping the newest slots (state_revert, prestate_reset) pops
// them off their bucket heads.
const SS_HN = 1048576;        // buckets (a power of two: ss_bucket keeps 20 bits)
var ss_head: [u64; SS_HN];    // bucket: its newest slot + 1 (0: empty)
var ss_next: [u64; SV_MAXS];  // slot: the next older slot of its bucket + 1 (0: end)
@capacity(SV_MAXJ, drop) var sj_n: u64;
var st_jmax: u64;      // the longest journal a block reached (stats; store/state.tl's in the full build)
var sj_kind: [u64; SV_MAXJ];
var sj_idx: [u64; SV_MAXJ];
@cell(nonce) var sj_nonce: [Nonce; SV_MAXJ];
var sj_code: [u64; SV_MAXJ];
var sj_codelen: [u64; SV_MAXJ];
var sj_w1: u64;        // 32 per entry: old balance or old slot value
var sj_w2: u64;        // 32 per entry: old code hash
var sv_empty_ch: u64;  // keccak("")
var sv_loading: u64;

fn sv_init() -> u64 {
    if sv_ready == 1 {
        return 0;
    }
    sv_addr = rt_alloc(SV_ADDRB);
    sv_bal = rt_alloc(SV_W32B);
    sv_ch = rt_alloc(SV_W32B);
    sv_cc = rt_alloc(SV_W32B);
    ss_key = rt_alloc(SS_W32B);
    ss_val = rt_alloc(SS_W32B);
    sj_w1 = rt_alloc(SJ_W32B);
    sj_w2 = rt_alloc(SJ_W32B);
    sv_empty_ch = rt_alloc(32);
    keccak256(sv_ecp(), 0, sv_ecp());
    sv_ready = 1;
    return 0;
}

// ---- the byte columns: each global's only assignment is sv_init's or
// ws_init's block; the getters halt before it and past the table ----

@halts("unreviewed") @span(return, 20) fn sv_ap(i: u64) -> u64 {
    if sv_addr == 0 || i >= SV_MAXA {
        exit(SV_HALT);
    }
    return sv_addr + 20 * i;
}

@halts("unreviewed") @span(return, 32) fn sv_bp(i: u64) -> u64 {
    if sv_bal == 0 || i >= SV_MAXA {
        exit(SV_HALT);
    }
    return sv_bal + 32 * i;
}

@halts("unreviewed") @span(return, 32) fn sv_hp(i: u64) -> u64 {
    if sv_ch == 0 || i >= SV_MAXA {
        exit(SV_HALT);
    }
    return sv_ch + 32 * i;
}

@halts("unreviewed") @span(return, 32) fn sv_cp(i: u64) -> u64 {
    if sv_cc == 0 || i >= SV_MAXA {
        exit(SV_HALT);
    }
    return sv_cc + 32 * i;
}

@halts("unreviewed") @span(return, 32) fn ss_kp(i: u64) -> u64 {
    if ss_key == 0 || i >= SV_MAXS {
        exit(SV_HALT);
    }
    return ss_key + 32 * i;
}

@halts("unreviewed") @span(return, 32) fn ss_vp(i: u64) -> u64 {
    if ss_val == 0 || i >= SV_MAXS {
        exit(SV_HALT);
    }
    return ss_val + 32 * i;
}

@halts("unreviewed") @span(return, 32) fn sj_1p(j: u64) -> u64 {
    if sj_w1 == 0 || j >= SV_MAXJ {
        exit(SV_HALT);
    }
    return sj_w1 + 32 * j;
}

@halts("unreviewed") @span(return, 32) fn sj_2p(j: u64) -> u64 {
    if sj_w2 == 0 || j >= SV_MAXJ {
        exit(SV_HALT);
    }
    return sj_w2 + 32 * j;
}

@halts("unreviewed") @span(return, 32) fn sv_ecp() -> u64 {
    if sv_empty_ch == 0 {
        exit(SV_HALT);
    }
    return sv_empty_ch;
}

@total @span(a, n) @pre(n <= 4096) fn sv_zero(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4096 {
        store8(a + i, 0);
        i = i + 1;
    }
    return 0;
}

@span(addr20, 20) fn sv_find(addr20: u64) -> u64 {
    let i = 0;
    while i < sv_n fuel SV_MAXA {
        if mem_eq(sv_ap(i), addr20, 20) == 1 {
            return i;
        }
        i = i + 1;
    }
    return SV_NONE;
}

fn sj_push(kind: SvJournal, idx: u64) -> u64 {
    if sv_loading == 1 {
        return 0;
    }
    if sj_n >= SV_MAXJ {
        // Journal full: the last entry is the sink (the block is ImpErr.UnavCap).
        cap_hit(CapKind.Journal);
        sj_n = SV_MAXJ - 1;
    }
    let j = sj_n;
    sj_kind[j] = kind;
    sj_idx[j] = idx;
    sj_n = j + 1;
    if sj_n > st_jmax {
        st_jmax = sj_n;
    }
    return j;
}

@unspecced("zeroes sv_nonce[i] of a new account slot: no g[x] clause yet (its index or value is no parameter, or a call or loop ends the cell fact)") @span(addr20, 20) fn sv_add(addr20: u64) -> u64 {
    if sv_n >= SV_MAXA {
        // Account table full: the last entry is the sink (the block is ImpErr.UnavCap).
        cap_hit(CapKind.Accounts);
        sv_n = SV_MAXA - 1;
    }
    let i = sv_n;
    mem_copy(sv_ap(i), addr20, 20);
    sv_zero(sv_bp(i), 32);
    mem_copy(sv_hp(i), sv_ecp(), 32);
    sv_nonce[i] = 0;
    sv_code[i] = 0;
    sv_codelen[i] = 0;
    sv_set[i] = 0;
    sv_ccw[i] = 0;
    sv_st[i] = SvStatus.Parent;
    sv_wiped[i] = 0;
    sv_n = i + 1;
    sj_push(SvJournal.NewAcct, i);
    return i;
}

@span(addr20, 20) fn sv_get(addr20: u64) -> u64 {
    let i = sv_find(addr20);
    if i == SV_NONE && sv_loading == 0 && ws_live == 1 {
        i = ws_load(addr20);
    }
    if i == SV_NONE {
        return sv_add(addr20);
    }
    return i;
}

// Saves account i's fields in the journal before a change.
@unspecced("journals sv_nonce[i] into sj_nonce[j]: no g[x] clause yet (its index or value is no parameter, or a call or loop ends the cell fact)") fn sv_save(i: u64) -> u64 {
    if sv_loading == 1 {
        return 0;
    }
    if i >= SV_MAXA {
        exit(SV_HALT);
    }
    let j = sj_push(SvJournal.Acct, i);
    if j >= SV_MAXJ {
        exit(SV_HALT);
    }
    sj_nonce[j] = sv_nonce[i];
    sj_code[j] = sv_code[i];
    sj_codelen[j] = sv_codelen[i];
    mem_copy(sj_1p(j), sv_bp(i), 32);
    mem_copy(sj_2p(j), sv_hp(i), 32);
    return 0;
}

// Sets account i's existence flags (st: SVS_*, wiped: parent storage
// discarded), journaled.
@unspecced("journals the account flags in sj_nonce[j]: no g[x] clause yet (its index or value is no parameter, or a call or loop ends the cell fact)") @pre(st <= 255 && wiped <= 255) fn sv_flag(i: u64, st: u64, wiped: u64) -> u64 {
    if i >= SV_MAXA {
        exit(SV_HALT);
    }
    if sv_st[i] == st && sv_wiped[i] == wiped {
        return 0;
    }
    if sv_loading == 0 {
        let j = sj_push(SvJournal.Flag, i);
        if j >= SV_MAXJ {
            exit(SV_HALT);
        }
        sj_nonce[j] = sv_st[i] | (sv_wiped[i] << 8) | (sv_set[i] << 16);
    }
    sv_st[i] = st;
    sv_wiped[i] = wiped;
    return 0;
}

// A write recreates a destroyed account (empty storage) or marks it live.
fn sv_live(i: u64) -> u64 {
    if i >= SV_MAXA {
        exit(SV_HALT);
    }
    if sv_st[i] != SvStatus.Live {
        sv_flag(i, SvStatus.Live, sv_wiped[i]);
    }
    return 0;
}

@total @span(key32, 32) fn ss_bucket(acct: u64, key32: u64) -> u64 {
    let x = load64(key32) ^ load64(key32 + 8) ^ load64(key32 + 16) ^ load64(key32 + 24);
    return wmul(wadd(x, wmul(acct, 0x9E3779B97F4A7C15)), 0x9E3779B97F4A7C15) >> 44;
}

// The bucket of (acct, key32), below SS_HN.
@span(key32, 32) fn ss_bix(acct: u64, key32: u64) -> u64 {
    let b = ss_bucket(acct, key32);
    if b >= SS_HN {
        exit(SV_HALT);
    }
    return b;
}

@span(key32, 32) fn ss_find(acct: u64, key32: u64) -> u64 {
    let b = ss_bix(acct, key32);
    if b >= SS_HN {
        exit(SV_HALT);
    }
    let e = ss_head[b];
    let it = 0;
    while e != 0 && it < SV_MAXS fuel SV_MAXS {
        let i = e - 1;
        if i >= SV_MAXS {
            exit(SV_HALT);
        }
        if ss_acct[i] == acct && mem_eq(ss_kp(i), key32, 32) == 1 {
            return i;
        }
        e = ss_next[i];
        it = it + 1;
    }
    if e != 0 {
        exit(SV_HALT);
    }
    return SV_NONE;
}

// Indexes slot i, just appended (the newest slot).
fn ss_link(i: u64) -> u64 {
    if i >= SV_MAXS {
        exit(SV_HALT);
    }
    let b = ss_bix(ss_acct[i], ss_kp(i));
    if b >= SS_HN {
        exit(SV_HALT);
    }
    ss_next[i] = ss_head[b];
    ss_head[b] = i + 1;
    return 0;
}

// Drops slots n.. from the table, newest first, each off its bucket head.
fn ss_trunc(n: u64) -> u64 {
    let it = 0;
    while ss_n > n && it < SV_MAXS fuel SV_MAXS {
        ss_n = ss_n - 1;
        let i = ss_n;
        let b = ss_bix(ss_acct[i], ss_kp(i));
        if b >= SS_HN {
            exit(SV_HALT);
        }
        if ss_head[b] == i + 1 {
            ss_head[b] = ss_next[i];
        }
        it = it + 1;
    }
    return 0;
}

// ---- loading the prestate (the import driver calls these) ----

fn prestate_reset() -> u64 {
    sv_init();
    ws_gen = wadd(ws_gen, 1);
    sv_n = 0;
    ss_trunc(0);
    sj_n = 0;
    ws_init();
    ws_first = 1;
    ws_have = 0;
    ws_live = 0;
    return 0;
}

// The first appearance of an account in a block's trace is its state before
// the block; later ones (after earlier txs) are ignored.
@unspecced("sets sv_nonce[i] from a prestate line: no g[x] clause yet (its index or value is no parameter, or a call or loop ends the cell fact)") @span(addr20, 20, bal32, 32, code, code_len) fn prestate_account(addr20: u64, bal32: u64, nonce: Nonce, code: u64, code_len: Len) -> u64 {
    sv_init();
    if sv_find(addr20) != SV_NONE {
        return 0;
    }
    sv_loading = 1;
    let i = sv_add(addr20);
    if i >= SV_MAXA {
        exit(SV_HALT);
    }
    mem_copy(sv_bp(i), bal32, 32);
    sv_nonce[i] = nonce;
    if code_len > 0 {
        let c = rt_alloc(code_len);
        mem_copy(c, code, code_len);
        sv_code[i] = c;
        sv_codelen[i] = code_len;
        keccak256(c, code_len, sv_hp(i));
    }
    sv_loading = 0;
    return 0;
}

@span(addr20, 20, key32, 32, val32, 32) fn prestate_slot(addr20: u64, key32: u64, val32: u64) -> u64 {
    sv_init();
    sv_loading = 1;
    let a = sv_get(addr20);
    if ss_find(a, key32) == SV_NONE {
        if ss_n >= SV_MAXS {
            // Slot table full: the last entry is the sink (the block is ImpErr.UnavCap).
            cap_hit(CapKind.Slots);
            ss_trunc(SV_MAXS - 1);   // the old sink leaves the index
            ss_n = SV_MAXS - 1;      // (ss_trunc's bound, for the capacity check)
        }
        let s = ss_n;
        ss_acct[s] = a;
        ss_dirty[s] = 0;
        mem_copy(ss_kp(s), key32, 32);
        mem_copy(ss_vp(s), val32, 32);
        ss_link(s);
        ss_n = s + 1;
    }
    sv_loading = 0;
    return 0;
}

// ---- iface.tl state hooks ----

// The post-state trie of the last block whose root was computed (for
// node/rpc_proof_sparse.tl's eth_getProof): its root node and each
// account's changed storage trie (node id + 1, 0: unchanged), valid while
// ws_gen is still ws_post_gen (the next bk_state_begin_block drops the
// block's nodes).
var ws_gen: u64;
var ws_post: u64;
var ws_post_gen: u64;
var ws_post_ok: u64;
var ws_post_st: u64;          // SV_MAXA u64

// A simulated block (eth_call, estimateGas, the pool's checks: parent root
// 0 on the block after one whose post-state trie is kept) keeps the trie:
// its nodes are allocated above a mark that bk_state_abort goes back to (no
// node is changed in place: puts are functional and resolving decodes a
// new node), so eth_getProof still answers after it.
var ws_sim: u64;              // 1 while such a block is open
var ws_sim_n: u64;            // the mark: wn_n, wt_dp, wt_missing, wt_need_n
var ws_sim_dp: u64;
var ws_sim_miss: u64;
var ws_sim_need: u64;
var ws_sim_num: BlockNum;
var ws_beg_miss: u64;         // wt_missing when the block opened

fn bk_state_begin_block(number: BlockNum, parent_root32: StateRoot) -> u64 {
    sv_init();
    ws_init();
    sj_n = 0;
    ws_sim = 0;
    // parent_root32 0 (no pointer: the RPC's simulations) reads as the zero root
    let pz = 1;
    if parent_root32 != 0 {
        mem_copy(ws_valp(), parent_root32, 32);
        pz = ws_is_zero(ws_valp(), 32);
    }
    if pz == 1 && ws_post_ok == 1 && ws_post_gen == ws_gen && number == wadd(ws_num, 1) {
        ws_sim = 1;
        ws_sim_n = wn_n;
        ws_sim_dp = wt_dp;
        ws_sim_miss = wt_missing;
        ws_sim_need = wt_need_n;
        ws_sim_num = ws_num;
    } else {
        ws_gen = wadd(ws_gen, 1);
        wt_reset();
    }
    ws_num = number;
    ws_beg_miss = wt_missing;
    if pz == 1 && ws_have == 1 {
        mem_copy(ws_parent, ws_wroot, 32);
    } else if parent_root32 == 0 {
        sv_zero(ws_parentp(), 32);
    } else {
        mem_copy(ws_parent, parent_root32, 32);
    }
    ws_ptrie = wt_trie(ws_parentp());
    ws_live = 1;
    ws_ext_bad_blk = 0;
    return IfRes.Ok;
}

// Sets account i's commitment (journaled).
@unspecced("journals the config-commitment word in sj_nonce[j]: no g[x] clause yet (its index or value is no parameter, or a call or loop ends the cell fact)") fn sv_set_cc(i: u64, h32: u64) -> u64 {
    ws_init();
    if i >= SV_MAXA {
        exit(SV_HALT);
    }
    if sv_loading == 0 {
        let j = sj_push(SvJournal.Cc, i);
        if j >= SV_MAXJ {
            exit(SV_HALT);
        }
        mem_copy(sj_1p(j), sv_cp(i), 32);
        sj_nonce[j] = sv_ccw[i];
    }
    mem_copy(sv_cp(i), h32, 32);
    sv_ccw[i] = 1;
    return 0;
}

// node/iface.tl: the commitment written this block, else the parent leaf's
// (zero when absent; a missing witness node is unavailable, an extension
// Tempo would reject invalid). Prestate lines carry no extension, so
// without the witness a T14+ commitment is unknown.
@span(addr20, 20, out32, 32) fn bk_state_config_commitment(addr20: u64, out32: u64) -> u64 {
    sv_init();
    ws_init();
    sv_zero(out32, 32);
    let i = sv_find(addr20);
    if i != SV_NONE {
        if i >= SV_MAXA {
            exit(SV_HALT);
        }
        if sv_ccw[i] == 1 {
            mem_copy(out32, sv_cp(i), 32);
            return IfRes.Ok;
        }
        if sv_st[i] == SvStatus.Gone || sv_wiped[i] == 1 {
            return IfRes.Ok;
        }
    }
    if ws_live == 0 {
        if if_state_hf < IF_HF_T14 {
            return IfRes.Ok;
        }
        return IfRes.Unavailable;
    }
    let r = ws_acct_leaf(addr20);
    if r == 0 {
        return IfRes.Ok;
    }
    if r != 1 {
        if ws_leaf_bad == 1 {
            return IfRes.Invalid;
        }
        return IfRes.Unavailable;
    }
    mem_copy(out32, ws_cc, 32);
    return IfRes.Ok;
}

@span(addr20, 20, h32, 32) fn bk_state_set_config_commitment(addr20: u64, h32: u64) -> u64 {
    sv_init();
    let i = sv_get(addr20);
    sv_live(i);
    sv_set_cc(i, h32);
    return IfRes.Ok;
}

@unspecced("if_nonce is the stored account nonce (sv_nonce[i]): no g[x] clause yet (its index or value is no parameter, or a call or loop ends the cell fact)") @span(addr20, 20, bal32, 32, codehash32, 32) fn bk_state_account(addr20: u64, bal32: u64, codehash32: CodeHash) -> u64 {
    sv_init();
    let i = sv_find(addr20);
    if i == SV_NONE && ws_live == 1 {
        i = ws_load(addr20);
    }
    if i == SV_NONE {
        if_nonce = 0;
        sv_zero(bal32, 32);
        mem_copy(codehash32, sv_ecp(), 32);
        return IfRes.Ok;
    }
    if i >= SV_MAXA {
        exit(SV_HALT);
    }
    if_nonce = sv_nonce[i];
    mem_copy(bal32, sv_bp(i), 32);
    mem_copy(codehash32, sv_hp(i), 32);
    return IfRes.Ok;
}

@unspecced("sets sv_nonce[i] to the committed nonce: no g[x] clause yet (its index or value is no parameter, or a call or loop ends the cell fact)") @span(addr20, 20, bal32, 32, codehash32, 32) fn bk_state_set_account(addr20: u64, nonce: Nonce, bal32: u64, codehash32: CodeHash) -> u64 {
    sv_init();
    let i = sv_get(addr20);
    if i >= SV_MAXA {
        exit(SV_HALT);
    }
    sv_save(i);
    sv_live(i);
    sv_set[i] = 1;
    sv_nonce[i] = nonce;
    mem_copy(sv_bp(i), bal32, 32);
    mem_copy(sv_hp(i), codehash32, 32);
    return IfRes.Ok;
}

// No prefetch in this backend (a hint: node/iface.tl).
@total @span(addr20, 20, slot32, 32) fn bk_state_sprefetch(addr20: u64, slot32: u64, stage: u64) -> u64 {
    return 0;
}

@span(addr20, 20, slot32, 32, out32, 32) fn bk_state_sload(addr20: u64, slot32: u64, out32: u64) -> u64 {
    sv_init();
    let a = sv_find(addr20);
    if a != SV_NONE {
        let s = ss_find(a, slot32);
        if s != SV_NONE {
            mem_copy(out32, ss_vp(s), 32);
            return IfRes.Ok;
        }
        if a >= SV_MAXA {
            exit(SV_HALT);
        }
        if sv_wiped[a] == 1 {
            // destroyed this block: the parent storage is gone
            sv_zero(out32, 32);
            return IfRes.Ok;
        }
    }
    sv_zero(out32, 32);
    if ws_live == 1 && ws_sload(addr20, slot32, out32) == 1 {
        sv_get(addr20);
        prestate_slot(addr20, slot32, out32);
    }
    return IfRes.Ok;
}

@span(addr20, 20, slot32, 32, val32, 32) fn bk_state_sstore(addr20: u64, slot32: u64, val32: u64) -> u64 {
    sv_init();
    let a = sv_get(addr20);
    sv_live(a);
    let s = ss_find(a, slot32);
    if s == SV_NONE {
        if ss_n >= SV_MAXS {
            // Slot table full: the last entry is the sink (the block is ImpErr.UnavCap).
            cap_hit(CapKind.Slots);
            ss_trunc(SV_MAXS - 1);   // the old sink leaves the index
            ss_n = SV_MAXS - 1;      // (ss_trunc's bound, for the capacity check)
        }
        let ns = ss_n;
        ss_acct[ns] = a;
        mem_copy(ss_kp(ns), slot32, 32);
        sv_zero(ss_vp(ns), 32);
        ss_link(ns);
        ss_n = ns + 1;
        sj_push(SvJournal.NewSlot, ns);
        ss_dirty[ns] = 0;
        s = ns;
    } else {
        let j = sj_push(SvJournal.Slot, s);
        mem_copy(sj_1p(j), ss_vp(s), 32);
    }
    mem_copy(ss_vp(s), val32, 32);
    if s >= SV_MAXS {
        exit(SV_HALT);
    }
    ss_dirty[s] = 1;
    return IfRes.Ok;
}

// The write-back's trie-key offer (exec/tempo.tl tp_hk): not taken here
// (0, so the write-back stops hashing ahead).
@total @span(k32, 32, h32, 32) fn bk_state_hslot_offer(k32: u64, h32: u64) -> u64 {
    return 0;
}

@span(codehash32, 32) fn bk_state_code(codehash32: CodeHash) -> u64 {
    sv_init();
    if_code = 0;
    if_code_len = 0;
    if mem_eq(codehash32, sv_ecp(), 32) == 1 {
        return IfRes.Ok;
    }
    let i = 0;
    while i < sv_n fuel SV_MAXA {
        if sv_codelen[i] > 0 && mem_eq(sv_hp(i), codehash32, 32) == 1 {
            if_code = sv_code[i];
            if_code_len = sv_codelen[i];
            return IfRes.Ok;
        }
        i = i + 1;
    }
    return IfRes.Unavailable;
}

@span(addr20, 20, code, code_len) fn bk_state_set_code(addr20: u64, code: u64, code_len: Len) -> u64 {
    sv_init();
    let i = sv_get(addr20);
    if i >= SV_MAXA {
        exit(SV_HALT);
    }
    sv_save(i);
    sv_live(i);
    sv_set[i] = 1;
    let c = 0;
    if code_len > 0 {
        c = rt_alloc(code_len);
        mem_copy(c, code, code_len);
        keccak256(c, code_len, sv_hp(i));
    } else {
        mem_copy(sv_hp(i), sv_ecp(), 32);
    }
    sv_code[i] = c;
    sv_codelen[i] = code_len;
    return IfRes.Ok;
}

fn state_checkpoint() -> u64 {
    return sj_n;
}

@unspecced("restores journaled sv_nonce entries in a loop: no g[x] clause yet (its index or value is no parameter, or a call or loop ends the cell fact)") fn state_revert(cp: u64) -> u64 {
    let it = 0;
    while sj_n > cp && it < SV_MAXJ fuel SV_MAXJ {
        sj_n = sj_n - 1;
        let j = sj_n;
        let k = SvJournal(sj_kind[j]);
        let i = sj_idx[j];
        it = it + 1;
        if k == SvJournal.NewAcct {
            if i <= SV_MAXA {
                sv_n = i;
            }
        } else if k == SvJournal.Slot {
            mem_copy(ss_vp(i), sj_1p(j), 32);
        } else if k == SvJournal.NewSlot {
            if i <= SV_MAXS {
                ss_trunc(i);
            }
        } else {
            if i >= SV_MAXA {
                exit(SV_HALT);
            }
            if k == SvJournal.Acct {
                sv_nonce[i] = sj_nonce[j];
                sv_code[i] = sj_code[j];
                sv_codelen[i] = sj_codelen[j];
                mem_copy(sv_bp(i), sj_1p(j), 32);
                mem_copy(sv_hp(i), sj_2p(j), 32);
            } else if k == SvJournal.Flag {
                sv_st[i] = sj_nonce[j] & 255;
                sv_wiped[i] = (sj_nonce[j] >> 8) & 255;
                sv_set[i] = (sj_nonce[j] >> 16) & 255;
            } else {
                mem_copy(sv_cp(i), sj_1p(j), 32);
                sv_ccw[i] = sj_nonce[j] & 255;
            }
        }
    }
    return IfRes.Ok;
}

// No trie pool to keep out of worker forks (store/state.tl state_fork_skip).
fn state_fork_skip(on: u64) -> u64 {
    return 0;
}
fn state_cow_own() -> u64 { return 0; }

// Record hints (store/state.tl state_hint_*): none here, so every read
// probes as before.
fn state_hint_find(addr20: u64, slot32: u64) -> u64 {
    return 0;
}

fn state_hint_set(h: u64) -> u64 {
    return 0;
}

fn state_hint_info(i: u64) -> u64 {
    return 0;
}

// The disk3 seam's early close (node/state_disk3.tl): nothing here.
fn state_root_pre() -> u64 {
    return 0;
}

fn state_root(out32: u64) -> u64 {
    if ws_sim == 1 {
        // the kept trie gives way to the simulated block's
        ws_sim = 2;
    }
    return ws_root(out32);
}

fn bk_state_commit() -> u64 {
    sj_n = 0;
    if ws_sim == 1 {
        // committed without a root: the kept trie is no longer the state's
        ws_gen = wadd(ws_gen, 1);
    }
    ws_sim = 0;
    return IfRes.Ok;
}

fn bk_state_abort() -> u64 {
    let r = state_revert(0);
    if ws_sim == 1 {
        let sn = ws_sim_n;
        if sn <= WT_MAXN {
            wn_n = sn;
        }
        wt_dp = ws_sim_dp;
        wt_missing = ws_sim_miss;
        wt_need_n = ws_sim_need;
        ws_num = ws_sim_num;
    } else if ws_sim == 2 {
        // its root replaced the kept trie: nothing to prove from now
        ws_post_ok = 0;
        ws_gen = wadd(ws_gen, 1);
    }
    ws_sim = 0;
    return r;
}

// ---- witness-backed state root ----
// The parent state is the sparse trie of the block's W lines (node/witness.tl):
// reads of accounts and slots missing from the A/S table fall back to it, and
// state_root applies this block's written accounts and slots to it.

var sv_set: [u8; SV_MAXA];    // account fields written this block
var sv_st: [u8; SV_MAXA];     // SVS_*: existence this block
var sv_wiped: [u8; SV_MAXA];  // destroyed this block: parent storage discarded (stays 1 when recreated)
var ss_dirty: [u8; SV_MAXS];  // slot written this block
var ws_ready: u64;
var ws_first: u64;            // the next W line is the block's root node
var ws_have: u64;
var ws_wroot: StateRoot;            // 32: root of the first W line
var ws_parent: StateRoot;           // 32: the parent state root
var ws_post_root: StateRoot;        // 32: ws_post's root (rpc_proof_sparse.tl checks it against the header)
var ws_ptrie: u64;            // parent trie node id
var ws_key: u64;              // 64 nibbles
var ws_skey: u64;             // 64 nibbles
var ws_buf: u64;              // 256 bytes
@cell(nonce) var ws_nonce: Nonce;
var ws_bal: u64;              // 32
var ws_sroot: StorageRoot;            // 32
var ws_ch: u64;               // 32
var ws_cc: u64;               // 32: the leaf's config commitment (zero: no extension)
var ws_leaf_bad: u64;         // 1: the last leaf ws_acct_leaf decoded has an extension Tempo rejects
var ws_ext_bad: u64;          // such leaves seen (all blocks)
var ws_ext_bad_blk: u64;      // 1: one was seen this block (state_root is unavailable)
var ws_zero32: u64;           // 32 zero bytes
var ws_val: u64;              // 32
var ws_trimmed: u64;
var ws_missing_blocks: u64;
var ws_live: u64;             // the parent trie is open (bk_state_begin_block)
var ws_num: BlockNum;
var ws_read_miss: u64;          // witness misses on reads (all blocks)
const WS_DEBUG = 0;           // 1: print this block's write set (wx/wy) and misses
var ws_need_acct: u64;        // index of the account whose trie missed a node
var ws_need_storage: u64;     // 1: its storage trie, 0: the account trie

fn ws_init() -> u64 {
    if ws_ready == 1 {
        return 0;
    }
    wt_init();
    ws_wroot = rt_alloc(32);
    ws_parent = rt_alloc(32);
    ws_post_root = rt_alloc(32);
    ws_key = rt_alloc(64);
    ws_skey = rt_alloc(64);
    ws_buf = rt_alloc(256);
    ws_bal = rt_alloc(32);
    ws_sroot = rt_alloc(32);
    ws_ch = rt_alloc(32);
    ws_cc = rt_alloc(32);
    ws_zero32 = rt_alloc(32);
    sv_zero(ws_zerop(), 32);
    ws_val = rt_alloc(32);
    ws_ready = 1;
    return 0;
}

@halts("unreviewed") @span(return, 32) fn ws_parentp() -> u64 {
    if ws_parent == 0 {
        exit(SV_HALT);
    }
    return ws_parent;
}

@halts("unreviewed") @span(return, 64) fn ws_keyp() -> u64 {
    if ws_key == 0 {
        exit(SV_HALT);
    }
    return ws_key;
}

@halts("unreviewed") @span(return, 64) fn ws_skeyp() -> u64 {
    if ws_skey == 0 {
        exit(SV_HALT);
    }
    return ws_skey;
}

@halts("unreviewed") @span(return, 256) fn ws_bufp() -> u64 {
    if ws_buf == 0 {
        exit(SV_HALT);
    }
    return ws_buf;
}

@halts("unreviewed") @span(return, 32) fn ws_balp() -> u64 {
    if ws_bal == 0 {
        exit(SV_HALT);
    }
    return ws_bal;
}

@halts("unreviewed") @span(return, 32) fn ws_srootp() -> StorageRoot {
    if ws_sroot == 0 {
        exit(SV_HALT);
    }
    return ws_sroot;
}

@halts("unreviewed") @span(return, 32) fn ws_chp() -> u64 {
    if ws_ch == 0 {
        exit(SV_HALT);
    }
    return ws_ch;
}

@halts("unreviewed") @span(return, 32) fn ws_ccp() -> u64 {
    if ws_cc == 0 {
        exit(SV_HALT);
    }
    return ws_cc;
}

@halts("unreviewed") @span(return, 32) fn ws_zerop() -> u64 {
    if ws_zero32 == 0 {
        exit(SV_HALT);
    }
    return ws_zero32;
}

@halts("unreviewed") @span(return, 32) fn ws_valp() -> u64 {
    if ws_val == 0 {
        exit(SV_HALT);
    }
    return ws_val;
}

@halts("unreviewed") @span(return, WS_POSTB) fn ws_postp() -> u64 {
    if ws_post_st == 0 {
        exit(SV_HALT);
    }
    return ws_post_st;
}

// a when sel is 1, else b.
@total @span(a, 32, b, 32, return, 32) fn ws_pick(sel: u64, a: u64, b: u64) -> u64 {
    if sel == 1 {
        return a;
    }
    return b;
}

// A W vector line: one RLP trie node of the parent state.
fn witness_node(p: u64, n: u64) -> u64 {
    ws_init();
    let h = wt_add(p, n);
    if ws_first == 1 {
        mem_copy(ws_wroot, h, 32);
        ws_have = 1;
        ws_first = 0;
    }
    return 0;
}

@total @span(p, n) @pre(n <= 64) fn ws_is_zero(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 64 {
        if load8(p + i) != 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// Big-endian bytes (n <= 32 at p) right-aligned into out32.
@total @span(out32, 32) @pre(n <= 32) fn ws_align(out32: u64, p: u64, n: u64) -> u64 {
    sv_zero(out32, 32);
    mem_copy(out32 + (32 - n), p, n);
    return 0;
}

// The parent trie's account leaf of addr20: 1 found (ws_nonce, ws_bal,
// ws_sroot, ws_ch, ws_cc), 0 absent, 2 a node is missing from the witness
// or the leaf's extension is one Tempo rejects (ws_leaf_bad = 1).
@unspecced("ws_nonce is decoded from a trie leaf: no term names a decoded field") @span(addr20, 20) fn ws_acct_leaf(addr20: u64) -> u64 {
    ws_init();
    ws_leaf_bad = 0;
    if ws_ptrie == 0 && ws_have == 0 {
        return 2;
    }
    wt_hkey(addr20, 20, ws_keyp());
    let r = wt_get(ws_ptrie, ws_keyp(), 64, 0);
    if r == 2 && WS_DEBUG == 1 {
        put('m');
        put(' ');
        put_num(ws_num);
        put(' ');
        ws_hex(addr20, 20);
        put('\n');
        flush();
    }
    if r != 1 {
        return r;
    }
    wt_item(wt_gv, wadd(wt_gv, wt_gvl));
    let q = wt_ip;
    let qe = wadd(wt_ip, wt_il);
    q = wt_item(q, qe);
    let nl = wt_il;
    ws_nonce = wt_be(wt_mem(wt_ip, nl), nl);
    q = wt_item(q, qe);
    let bl = wt_il;
    if bl > 32 {
        exit(SV_HALT);
    }
    ws_align(ws_balp(), wt_ip, bl);
    q = wt_item(q, qe);
    mem_copy(ws_sroot, wt_ip, 32);
    q = wt_item(q, qe);
    mem_copy(ws_ch, wt_ip, 32);
    sv_zero(ws_ccp(), 32);
    if q < qe && ws_ext(q, qe) == 0 {
        ws_leaf_bad = 1;
        ws_ext_bad = wadd(ws_ext_bad, 1);
        ws_ext_bad_blk = 1;
        return 2;
    }
    return 1;
}

// The extension item at q (ending the leaf's list at qe) into ws_cc: 1 when
// Tempo decodes it (alloy-trie: one non-empty byte string; Tempo's
// decode_config_commitment: T14+, tag 0x00, 33 bytes, non-zero hash), 0
// otherwise. Only the canonical 0xa1 header carries a 33-byte string.
fn ws_ext(q: u64, qe: u64) -> u64 {
    if if_state_hf < IF_HF_T14 || wadd(q, 34) != qe {
        return 0;
    }
    let x = wt_mem(q, 34);
    if load8(x) != 0xa1 || load8(x + 1) != 0 {
        return 0;
    }
    let h = mem_sl(x, 34, 2, 32);
    if ws_is_zero(h, 32) == 1 {
        return 0;
    }
    mem_copy(ws_cc, h, 32);
    return 1;
}

// Adds addr20 to the table from the witness; SV_NONE when absent there.
@unspecced("sv_nonce[i] takes the decoded ws_nonce: no g[x] clause yet (its index or value is no parameter, or a call or loop ends the cell fact)") @span(addr20, 20) fn ws_load(addr20: u64) -> u64 {
    if ws_acct_leaf(addr20) != 1 {
        return SV_NONE;
    }
    sv_loading = 1;
    let i = sv_add(addr20);
    if i >= SV_MAXA {
        exit(SV_HALT);
    }
    sv_nonce[i] = ws_nonce;
    mem_copy(sv_bp(i), ws_bal, 32);
    mem_copy(sv_hp(i), ws_ch, 32);
    sv_loading = 0;
    return i;
}

// The parent storage word of addr20 at slot32 into out32 (zero when absent
// or not witnessed).
@span(addr20, 20, slot32, 32, out32, 32) fn ws_sload(addr20: u64, slot32: u64, out32: u64) -> u64 {
    sv_zero(out32, 32);
    if ws_acct_leaf(addr20) != 1 {
        return 0;
    }
    let st = wt_trie(ws_srootp());
    wt_hkey(slot32, 32, ws_skeyp());
    let r = wt_get(st, ws_skeyp(), 64, 0);
    if r == 2 && WS_DEBUG == 1 {
        put('n');
        put(' ');
        put_num(ws_num);
        put(' ');
        ws_hex(addr20, 20);
        put(' ');
        ws_hex(slot32, 32);
        put('\n');
        flush();
    }
    if r != 1 {
        return 0;
    }
    wt_item(wt_gv, wadd(wt_gv, wt_gvl));
    let il = wt_il;
    if il <= 32 {
        ws_align(out32, wt_ip, il);
    }
    return 1;
}

@unspecced("zeroes sv_nonce[i] of a destroyed account: no g[x] clause yet (its index or value is no parameter, or a call or loop ends the cell fact)") @span(addr20, 20) fn bk_state_destroy(addr20: u64) -> u64 {
    sv_init();
    let i = sv_get(addr20);
    if i >= SV_MAXA {
        exit(SV_HALT);
    }
    sv_save(i);
    sv_nonce[i] = 0;
    sv_zero(sv_bp(i), 32);
    mem_copy(sv_hp(i), sv_ecp(), 32);
    sv_code[i] = 0;
    sv_codelen[i] = 0;
    let s = 0;
    while s < ss_n fuel SV_MAXS {
        if ss_acct[s] == i && ws_is_zero(ss_vp(s), 32) == 0 {
            let j = sj_push(SvJournal.Slot, s);
            mem_copy(sj_1p(j), ss_vp(s), 32);
            sv_zero(ss_vp(s), 32);
        }
        s = s + 1;
    }
    sv_flag(i, SvStatus.Gone, 1);
    sv_set[i] = 1;   // journaled by sv_flag (restored on revert)
    sv_set_cc(i, ws_zero32);
    return IfRes.Ok;
}

// 1 when addr20 exists: in the parent state (witness leaf; without the
// witness node, a non-empty prestate entry) and not destroyed since, or
// written / created this block.
@span(addr20, 20) fn bk_state_exists(addr20: u64) -> u64 {
    sv_init();
    let i = sv_find(addr20);
    if i == SV_NONE && ws_live == 1 {
        i = ws_load(addr20);
        if i != SV_NONE {
            return 1;
        }
    }
    if i == SV_NONE {
        return 0;
    }
    if i >= SV_MAXA {
        exit(SV_HALT);
    }
    if sv_st[i] == SvStatus.Gone {
        return 0;
    }
    if sv_st[i] == SvStatus.Live {
        return 1;
    }
    if ws_live == 1 {
        let r = ws_acct_leaf(addr20);
        if r == 1 {
            return 1;
        }
        if r == 0 {
            return 0;
        }
    }
    if sv_nonce[i] != 0 || ws_is_zero(sv_bp(i), 32) == 0 || mem_eq(sv_hp(i), sv_ecp(), 32) == 0 {
        return 1;
    }
    return 0;
}

// 1 when addr20 has a non-zero storage slot now: the parent storage root
// is not the empty root (with this block's slot writes applied) unless the
// account was destroyed this block, or a slot written this block is
// non-zero. tl-exec asks it for a CREATE target whose slots it never
// loaded (EIP-7610). Without the account's witness node (prestate-only
// vectors, or a fresh address the trace never touched) the answer is 0:
// a derived CREATE address has no storage in practice, and the block's
// state root check still catches a wrong answer.
@span(addr20, 20) fn bk_state_has_storage(addr20: u64) -> u64 {
    sv_init();
    let i = sv_find(addr20);
    if i == SV_NONE && ws_live == 1 {
        i = ws_load(addr20);
    }
    let dirty = 0;
    if i != SV_NONE {
        if i >= SV_MAXA {
            exit(SV_HALT);
        }
        if sv_st[i] == SvStatus.Gone {
            return 0;
        }
        let s = 0;
        while s < ss_n fuel SV_MAXS {
            if ss_acct[s] == i {
                if ws_is_zero(ss_vp(s), 32) == 0 {
                    return 1;
                }
                dirty = wadd(dirty, ss_dirty[s]);
            }
            s = s + 1;
        }
        if sv_wiped[i] == 1 {
            return 0;
        }
    }
    if ws_live == 0 {
        return 0;
    }
    let r = ws_acct_leaf(addr20);
    if r != 1 || mem_eq(ws_srootp(), wt_emptyp(), 32) == 1 {
        return 0;
    }
    if dirty == 0 {
        return 1;
    }
    // every slot of it in the table is zero now: delete the written ones
    let m0 = wt_missing;
    let n0 = wt_need_n;
    let st = wt_trie(ws_srootp());
    let s = 0;
    while s < ss_n fuel SV_MAXS {
        if ss_acct[s] == i && ss_dirty[s] == 1 {
            wt_hkey(ss_kp(s), 32, ws_skeyp());
            st = wt_del(st, ws_skeyp(), 64, 0);
        }
        s = s + 1;
    }
    wt_root(st, ws_val);
    if wt_missing > m0 || wt_need_n > n0 {
        return 1;
    }
    if mem_eq(ws_valp(), wt_emptyp(), 32) == 1 {
        return 0;
    }
    return 1;
}

// Tags the collapse siblings wt_del recorded from index m0 on (account
// index * 2 + 1 for its storage trie, * 2 for the account trie).
@total fn ws_tag_needs(m0: u64, tag: u64) -> u64 {
    let k = m0;
    while k < wt_need_n && k < WT_NEEDS fuel WT_NEEDS {
        wt_need_t[k] = tag;
        k = k + 1;
    }
    return 0;
}

// Account i's leaf (its fields, written or the parent's) at v[0..192);
// returns its length.
@span(v, 192) fn ws_leaf(i: u64, f: u64, v: u64) -> u64 {
    if i >= SV_MAXA {
        exit(SV_HALT);
    }
    let fromw = 0;
    if sv_set[i] == 0 && f == 1 {
        fromw = 1;
    }
    let nonce = sv_nonce[i];
    if fromw == 1 {
        nonce = ws_nonce;
    }
    let bal = ws_pick(fromw, ws_balp(), sv_bp(i));
    let ch = ws_pick(fromw, ws_chp(), sv_hp(i));
    let pw = 0;
    if f == 1 && sv_wiped[i] == 0 {
        pw = 1;
    }
    let cw = 0;
    if sv_ccw[i] == 1 {
        cw = 1;
    }
    let cc = ws_pick(cw, sv_cp(i), ws_pick(pw, ws_ccp(), ws_zerop()));
    if nonce == 0 && ws_is_zero(bal, 32) == 1 && mem_eq(ch, sv_ecp(), 32) == 1 && mem_eq(ws_srootp(), wt_emptyp(), 32) == 1 && ws_is_zero(cc, 32) == 1 {
        return 0;
    }
    let b = ws_bufp();
    let p = rlp_put_u64_s(b, 256, 0, nonce);
    p = wadd(p, rlp_put_uint_be_s(b, 256, p, bal, 32));
    p = wadd(p, rlp_put_bytes_s(b, 256, p, ws_srootp(), 32));
    p = wadd(p, rlp_put_bytes_s(b, 256, p, ch, 32));
    if ws_is_zero(cc, 32) == 0 {
        // Tempo's extension item: 0x00 || commitment
        if p > 200 {
            exit(SV_HALT);
        }
        store8(b + p, 0xa1);
        store8(b + p + 1, 0);
        mem_copy(b + p + 2, cc, 32);
        p = p + 34;
    }
    let h = rlp_put_hdr_s(v, 192, 0, 0xc0, p);
    rlp_copy_from(v, 192, h, b, 256, 0, p);
    return wadd(h, p);
}

fn ws_root(out32: u64) -> u64 {
    ws_init();
    // Reads during execution may miss witness nodes (precompile accounts
    // warmed at tx start, slots native precompiles read: neither is in the
    // prestate trace); those reads see empty state and the header root
    // check below catches any that mattered. Only nodes the write-back
    // needs make the root unavailable.
    let m_reads = wt_missing;
    ws_read_miss = wadd(ws_read_miss, m_reads);
    let root = ws_ptrie;
    if ws_post_st == 0 {
        ws_post_st = rt_alloc(WS_POSTB);
    }
    ws_post_ok = 0;
    let i = 0;
    while i < sv_n fuel SV_MAXA {
        store64(ws_postp() + 8 * i, 0);
        let dirty = sv_set[i] + sv_wiped[i] + sv_st[i] + sv_ccw[i];
        let s = 0;
        while s < ss_n fuel SV_MAXS {
            if ss_acct[s] == i && ss_dirty[s] == 1 {
                dirty = wadd(dirty, 1);
            }
            s = s + 1;
        }
        if dirty > 0 {
            let a20 = sv_ap(i);
            let mm = wt_missing;
            let mm0 = wt_missing;
            let f = ws_acct_leaf(a20);
            if wt_missing > mm {
                ws_need_acct = i;
                ws_need_storage = 7;
            }
            wt_hkey(a20, 20, ws_keyp());
            if f != 1 || sv_wiped[i] == 1 {
                // absent, or destroyed this block: storage starts empty
                mem_copy(ws_sroot, wt_emptyp(), 32);
            }
            if sv_st[i] == SvStatus.Gone {
                let mg = wt_need_n;
                root = wt_del(root, ws_keyp(), 64, 0);
                ws_tag_needs(mg, i * 2);
            } else {
                let st = wt_trie(ws_srootp());
                let changed = 0;
                let wiped = sv_wiped[i];
                s = 0;
                while s < ss_n fuel SV_MAXS {
                    if ss_acct[s] == i && ss_dirty[s] == 1 && (wiped == 0 || ws_is_zero(ss_vp(s), 32) == 0) {
                        wt_hkey(ss_kp(s), 32, ws_skeyp());
                        if ws_is_zero(ss_vp(s), 32) == 1 {
                            let m0 = wt_need_n;
                            st = wt_del(st, ws_skeyp(), 64, 0);
                            if wt_need_n > m0 {
                                ws_need_acct = i;
                                ws_need_storage = 1;
                                ws_tag_needs(m0, i * 2 + 1);
                            }
                        } else {
                            let n = rlp_put_uint_be_s(ws_bufp(), 256, 0, ss_vp(s), 32);
                            st = wt_put(st, ws_skeyp(), 64, 0, ws_buf, n);
                        }
                        changed = 1;
                    }
                    s = s + 1;
                }
                if changed == 1 {
                    wt_root(st, ws_sroot);
                    store64(ws_postp() + 8 * i, wadd(st, 1));
                }
                if wt_missing > mm && ws_need_storage != 1 {
                    ws_need_acct = i;
                    ws_need_storage = 8;
                }
                let v = wt_alloc(192);
                let vl = ws_leaf(i, f, v);
                if vl == 0 {
                    let m1 = wt_need_n;
                    root = wt_del(root, ws_keyp(), 64, 0);
                    if wt_need_n > m1 {
                        ws_need_acct = i;
                        ws_need_storage = 0;
                        ws_tag_needs(m1, i * 2);
                    }
                } else {
                    root = wt_put(root, ws_keyp(), 64, 0, v, vl);
                }
            }
            if WS_DEBUG == 1 || wt_missing > mm0 {
                ws_dbg_acct(i, 'x', mm0);
            }
        }
        i = i + 1;
    }
    wt_root(root, out32);
    if ws_ext_bad_blk == 1 {
        ws_missing_blocks = wadd(ws_missing_blocks, 1);
        return IfRes.Unavailable;
    }
    if wt_missing > m_reads {
        ws_missing_blocks = wadd(ws_missing_blocks, 1);
        return IfRes.Unavailable;
    }
    ws_post = root;
    mem_copy(ws_post_root, out32, 32);
    ws_post_gen = ws_gen;
    ws_post_ok = 1;
    return IfRes.Ok;
}


@span(p, n) @pre(n <= 64) @total fn ws_hex(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 64 {
        let b = load8(p + i);
        let h = b >> 4;
        let l = b & 15;
        if h < 10 { put('0' + h); } else { put('a' + h - 10); }
        if l < 10 { put('0' + l); } else { put('a' + l - 10); }
        i = i + 1;
    }
    return 0;
}

// Debug: one line per written account / slot of account i.
fn ws_dbg_acct(i: u64, tag: u64, mm: u64) -> u64 {
    if i >= SV_MAXA {
        exit(SV_HALT);
    }
    put(tag);
    put(' ');
    put_num(ws_num);
    put(' ');
    ws_hex(sv_ap(i), 20);
    put(' ');
    put_num(sv_set[i]);
    put(sv_st[i] + '0');
    put(sv_wiped[i] + '0');
    put(' ');
    put_num(sv_nonce[i]);
    put(' ');
    ws_hex(sv_bp(i), 32);
    put(' ');
    ws_hex(sv_hp(i), 32);
    put(' ');
    put_num(wsub(wt_missing, mm));
    put('\n');
    let s = 0;
    while s < ss_n fuel SV_MAXS {
        if ss_acct[s] == i && ss_dirty[s] == 1 {
            put('y');
            put(' ');
            put_num(ws_num);
            put(' ');
            ws_hex(sv_ap(i), 20);
            put(' ');
            ws_hex(ss_kp(s), 32);
            put(' ');
            ws_hex(ss_vp(s), 32);
            put('\n');
        }
        s = s + 1;
    }
    flush();
    return 0;
}

// No candidate overlays on this state (node/state_full.tl keeps them):
// node/voter.tl applies a candidate's ancestors again instead.
@total fn ovl_on() -> u64 { return 0; }
fn ovl_has(d32: u64) -> u64 { return 0; }
@total fn ovl_max() -> u64 { return 0; }
@total fn ovl_nth(i: u64) -> u64 { return 0; }
fn ovl_dump(d32: u64, out: u64, cap: u64) -> u64 { return 18446744073709551615; }
fn ovl_load(p: u64, n: u64) -> u64 { return IfRes.Invalid; }
fn ovl_mirror(base: u64, cap: u64, w: u64, a: u64, nw: u64) -> u64 { return 0; }
@total fn ovl_mirror_bad() -> u64 { return 1; }
fn ovl_mirror_init() -> u64 { return 0; }
fn state_pool_prefault() -> u64 { return 0; }
fn st_pop_arm() -> u64 { return 0; }
fn st_pop_step() -> u64 { return 0; }
fn ovl_mirror_commits(on: u64) -> u64 { return 0; }
fn ovl_mirror_op(op: u64, d32: u64, par32: u64, num: u64, src: u64, wn: u64) -> u64 { return 0; }
fn ovl_mirror2(base: u64, cap: u64, w: u64, a: u64) -> u64 { return 0; }
@total fn ovl_mirror2_bad() -> u64 { return 1; }
@total fn ovl_mirror2_n() -> u64 { return 0; }
fn ovl_mirror2_op(op: u64, d32: u64, par32: u64, num: u64, src: u64, wn: u64) -> u64 { return 0; }
fn ovl_ws_apply(p: u64, n: u64) -> u64 { return IfRes.Invalid; }
fn ovl_home() -> u64 { return IfRes.Ok; }
fn ovl_home_lazy() -> u64 { return IfRes.Ok; }
@total fn ovl_settle() -> u64 { return IfRes.Ok; }
var bk_home_due: u64;              // node/state_full.tl's lazy head: never here
@total @span(addr20, 20) fn bk_state_home_a(addr20: u64, whole: u64) -> u64 { return 0; }
@total @span(addr20, 20, slot32, 32) fn bk_state_home_s(addr20: u64, slot32: u64) -> u64 { return 0; }
fn ovl_head(d32: u64) -> u64 { return IfRes.Ok; }
fn ovl_open(d32: u64) -> u64 { return IfRes.Invalid; }
fn ovl_seal(d32: u64) -> u64 { return IfRes.Invalid; }
fn ovl_drop(d32: u64) -> u64 { return IfRes.Invalid; }
fn ovl_commit(d32: u64) -> u64 { return IfRes.Invalid; }
@total fn state_nojr(v: u64) -> u64 { return 0; }
fn state_par_settle() -> u64 { return 1; }
fn state_dirty_drop() -> u64 { return 1; }

// No slots overlay table here (store/state.tl st_q_turn, st_q_step).
fn st_q_turn() -> u64 {
    return 0;
}

// No slots overlay for long-lived forks either (store/state.tl st_x_on).
fn st_x_on() -> u64 {
    return 0;
}

fn st_x_fresh() -> u64 {
    return 0;
}

@total fn st_x_count() -> u64 {
    return 0;
}

@total fn st_nocow_set(on: u64) -> u64 {
    return 0;
}

fn st_q_step(n: u64) -> u64 {
    return 0;
}

// The state tables' far probes since the last take (store/state.tl's; this
// backend has none).
@total fn bk_state_far_take() -> u64 {
    return 0;
}
