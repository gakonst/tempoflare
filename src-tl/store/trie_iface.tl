// The node's ordered-trie seam (src-tl/node/iface.tl: trie_begin, trie_put,
// trie_root) over mpt.tl, for transactions_root, receipts_root and
// withdrawals_root. Build after crypto/keccak.tl, crypto/keccak_f.tl,
// rlp.tl, store/mpt.tl, in place of iface.tl's trie_* stubs. Call
// trie_init() once at startup (it allocates); trie_begin exits 73 before it. Returns 0 (IfRes.Ok). trie_put copies key
// and value (mpt_put does), so callers may reuse their buffers. Values must
// be non-empty (an empty value is a delete in mpt.tl). Calls nest like marks:
// each trie_begin starts a trie that the next trie_root closes.

@deterministic;

const STI_DEPTH = 64;
var sti_marks: [u64; STI_DEPTH];
@capacity(STI_DEPTH, fatal) var sti_depth: u64;

// Roots of the last STI_MEMO one-entry tries, by their key and value bytes
// (at most STI_MEMO_MAX together): a block's receipts root, one receipt
// with no logs, is the same block after block, and its keccak is the cost.
// A trie of one entry has a root that is a function of those bytes alone.
const STI_MEMO = 4;
const STI_MEMO_MAX = 1024;
const STI_MBUF = STI_MEMO * STI_MEMO_MAX;
var sti_mkl: [u64; STI_MEMO];
var sti_mvl: [u64; STI_MEMO];
// slot j's key then value bytes at j * STI_MEMO_MAX, and its root at 32 j
var sti_mbuf: [u8; STI_MBUF];
var sti_mroot: [u8; STI_MEMO * 32];
@range(STI_MEMO - 1) var sti_mnext: u64;

// Startup only (mpt_init; a second call is a no-op).
fn trie_init() -> u64 {
    return mpt_init();
}

@span(a, n, b, n) fn sti_eq(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1024 {
        if load8(a + i) != load8(b + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// Slot j's kl key bytes, then its vl value bytes (callers keep kl + vl
// <= STI_MEMO_MAX; mpt_sl halts outside sti_mbuf).
@span(return, kl) @pre(j < STI_MEMO && kl <= STI_MEMO_MAX) fn sti_mk(j: u64, kl: u64) -> u64 {
    return mpt_sl(bufaddr(sti_mbuf), STI_MBUF, j * STI_MEMO_MAX, kl);
}

@span(return, vl) @pre(j < STI_MEMO && kl <= STI_MEMO_MAX) fn sti_mv(j: u64, kl: u64, vl: u64) -> u64 {
    return mpt_sl(bufaddr(sti_mbuf), STI_MBUF, j * STI_MEMO_MAX + kl, vl);
}

// The memo slot holding entry e's key and value, or STI_MEMO.
@span(k, kl, v, vl) @pre(kl <= STI_MEMO_MAX) fn sti_find(k: u64, kl: u64, v: u64, vl: u64) -> u64 {
    let j = 0;
    while j < STI_MEMO fuel STI_MEMO {
        if sti_mkl[j] == kl && sti_mvl[j] == vl {
            if sti_eq(sti_mk(j, kl), k, kl) == 1 && sti_eq(sti_mv(j, kl, vl), v, vl) == 1 {
                return j;
            }
        }
        j = j + 1;
    }
    return STI_MEMO;
}

fn trie_begin() -> u64 {
    if mpt_ready == 0 {
        exit(73);
    }
    if sti_depth == STI_DEPTH {
        exit(74);
    }
    sti_marks[sti_depth] = mpt_mark();
    sti_depth = sti_depth + 1;
    return 0;
}

@span(key, klen, val, vlen) fn trie_put(key: u64, klen: u64, val: u64, vlen: u64) -> u64 {
    if vlen == 0 {
        exit(75);
    }
    mpt_put(key, klen, val, vlen);
    return 0;
}

// trie_put of the value hd (hl bytes) followed by val (vlen bytes).
@span(key, klen, hd, hl, val, vlen) fn trie_put2(key: u64, klen: u64, hd: u64, hl: u64, val: u64, vlen: u64) -> u64 {
    if vlen == 0 {
        exit(75);
    }
    return mpt_put2(key, klen, hd, hl, val, vlen);
}

@span(out32, 32) fn trie_root(out32: u64) -> u64 {
    if sti_depth == 0 {
        exit(76);
    }
    sti_depth = sti_depth - 1;
    let m = sti_marks[sti_depth];
    if m < mpt_n && mpt_n - m == 1 {
        let kl = mpt_kl(m);
        let vl = mpt_vl(m);
        if kl <= STI_MEMO_MAX && vl <= STI_MEMO_MAX - kl {
            let k = mpt_kp(m, kl);
            let v = mpt_vp(m, vl);
            let j = sti_find(k, kl, v, vl);
            if j >= STI_MEMO {
                j = sti_mnext;
                sti_mnext = (sti_mnext + 1) % STI_MEMO;
                mpt_root(m, mpt_sl(bufaddr(sti_mroot), STI_MEMO * 32, 32 * j, 32));
                rlp_copy(sti_mk(j, kl), k, kl);
                rlp_copy(sti_mv(j, kl, vl), v, vl);
                sti_mkl[j] = kl;
                sti_mvl[j] = vl;
            }
            rlp_copy(out32, mpt_sl(bufaddr(sti_mroot), STI_MEMO * 32, 32 * j, 32), 32);
            mpt_truncate(m);
            return 0;
        }
    }
    mpt_root(m, out32);
    mpt_truncate(m);
    return 0;
}
