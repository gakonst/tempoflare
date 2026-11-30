// xe_r3p_mem.tl: the r3 root engine's provider (store/r3.tl's seam,
// docs/engine/r3.md "The provider seam") over the in-memory node's tries,
// prefix xpm_. xe's cold tier over the node's memory store
// (xe/xe_cold_mem.tl) links it with r3, so the workers reveal from the
// store's own tries and xe keeps no second copy of them.
//
// The tries are store/state.tl's: the account trie (st_atrie) and each
// account record's storage trie (ST_A_SNODE), store/mpt_mem.tl tries whose
// nodes cache their references once state_root has run. r3_start forks the
// workers; each one reads the private copy-on-write snapshot it inherited,
// which is r3's base when r3_start runs right after state_root (no write to
// the store in between: state.tl changes its tries only inside state_root,
// so they are the last root's at any other time). Writes the store takes
// after the fork are invisible to the workers, and r3 asks only about
// prefixes it never wrote, so a base snapshot answers every question. An
// inline engine (r3_start inline 1) runs the provider in the caller at each
// close and reads the live tries: a later state, which r3's consistency
// rule allows only while it holds no write r3 has not applied, so the
// caller closes each block before state_root takes the block's writes (a
// close after it reveals paths whose leaves the store already changed).
//
// Preconditions (the store's side, at r3_start): state_root has just run
// (every node on a walked path is clean; a dirty one halts the worker with
// R3Err.Prov); the node pool, the account slab and st_atrie are private
// mappings the workers inherit (no MADV_DONTFORK around r3_start:
// mpt_mem.tl mm_fork_skip / mm_fork_idle; no shared slab:
// state.tl st_share_slab); st_fetch is 0 (the tables are the whole state).
//
// Answers, for the first d nibbles of key (st 0: the account trie, st 1:
// the storage trie of the hashed owner), walking from the trie's root
// along the key's nibbles through extensions:
//   - the path leaves the trie: EMPTY;
//   - a leaf under the prefix: LEAF (its key and value bytes: the slot
//     value's RLP, or the account's RLP as state.tl encoded it);
//   - a branch at depth b >= d, or an extension whose branch is at b: NODE
//     (a sample key with the branch's first b nibbles, b, and the branch's
//     cached reference 0xa0 || hash);
//   - such a branch whose encoding is under 32 bytes (a deep cluster of
//     tiny leaves): its reference is the encoding itself, not a hash, which
//     a NODE answer cannot carry, so LEAVES (r3p_leaves lists them; a
//     subtrie that small holds a few leaves).
// No bucket records (r3p_depth 0).
//
// Hashed owner to storage trie. r3 names an owner by keccak(address); the
// account records hold it at ST_A_HKEY. Each process that answers (a
// worker, or the inline caller) builds a private index of the accounts with
// a storage trie at its first storage question: open addressing over
// XPM_IXCAP cells of BSS (untouched cells cost nothing), a cell holding the
// entry number + 1 and 24 more bits of the hashed key; an entry (xpm_dk,
// xpm_dn, xpm_dr: the hashed key, the storage trie's root node and the
// account record's number) is copied from the account record when the
// index is built, so a worker's question reads no account record
// (store/state_r3.tl builds the index in the node right before it forks the
// workers, xpm_ix_build, and forks them without the account slab). The
// index is of the base: an owner it lacks had no storage at the base, so
// every prefix r3 asks about there is EMPTY. Cost: two passes over the
// account slab (xpm_stat 6, 7).
//
// The inline engine reads the live tries, whose root nodes move: mpt_mem
// inserts and deletes in place, but a split or collapse at a trie's top
// gives it another root node (the old one then lies inside the trie, or
// elsewhere), and a rebuild (state.tl st_compact, mm_reset) reuses the whole
// pool. state_root moves them in a test that roots through mpt_mem;
// store/state_r3.tl's catch-up (sr3_catchup) and rebuild move them in the
// node. So inline, a storage trie's root is read from its account record at
// each question (xpm_live: ST_A_SNODE now), never the index's copy from
// the build, which a walk from the old node would follow into the wrong
// subtrie (xe_r3p's inline seeds 2..5 did, from block 4). Records keep their
// numbers (state.tl appends them; a load, which renumbers, halts an inline
// engine: state_r3.tl sr3_rebase).

@deterministic;

const XPM_IXCAP = 268435456;      // index cells (2 GiB of BSS, touched as used)
const XPM_IXLOW = 1099511627775;  // a cell's low 40 bits: entry number + 1
const XPM_DCAP = 16777216;        // index entries at most (accounts with a storage trie)
const XPM_LVB = 917504;           // R3_LVCAP * R3_LE
const XPM_REC = 140;              // r3p_leaves' recursion: a level per nibble and per extension

var xpm_ix: [u64; 268435456];
var xpm_dk: [u64; 67108864];      // entry e's hashed key: words 4e..4e+3 (BSS, touched as used)
var xpm_dn: [u64; 16777216];      // entry e's storage trie root node at the base
var xpm_dr: [u64; 16777216];      // entry e's account record number (the inline engine's live root: xpm_live)
var xpm_ixm: u64;                 // the built index's cells - 1
var xpm_ixon: u64;                // 1: built (in this process; see xpm_ix_ok)
var xpm_ixw: u64;                 // 1: built in a forked worker
var xpm_nb: [u8; 64];             // the key being answered, a nibble a byte
var xpm_fd: u64;                  // xpm_find: the depth its node starts at
var xpm_lvn: u64;                 // r3p_leaves: entries written
// The last walk (a reveal asks about the 16 children of one branch in a
// row, each from the trie's root): its trie (root node, st_tgen when taken:
// the inline caller's tries change at each state_root), its key and the
// deepest branch it passed above d, so the next walk under the same prefix
// starts there. xpm_cst: the trie's st, xpm_cown its owner (the root
// lookup's cache).
// A memory trie node's id (store/mpt_mem.tl's, mm_at's argument): here a
// trie's root node, never the address of a 32-byte root hash.
unit XpmNode;
var xpm_croot: XpmNode;
var xpm_cgen: u64;
var xpm_cok: u64;             // 1: the walk cache is set
var xpm_cn: u64;              // the branch
var xpm_cp: u64;              // its depth
var xpm_ck: [u8; 64];         // the key it was reached by, a nibble a byte
var xpm_rok: u64;             // 1: the root cache is set
var xpm_rst: u64;
var xpm_rgen: u64;
var xpm_rroot: XpmNode;
var xpm_rown: [u64; 4];
var xpm_canary: u64;              // tests: 1 a NODE answer's reference off by a bit, 2 a small branch answered as NODE (keccak of its inline encoding)
// counters of this process: 0 sums, 1 NODE answers, 2 LEAF, 3 EMPTY,
// 4 LEAVES answers, 5 leaves listed, 6 index entries, 7 index build ns
var xpm_n: [u64; 8];

@total fn xpm_count(i: u64, k: u64) -> u64 {
    if i < 8 {
        xpm_n[i] = wadd(xpm_n[i], k);
    }
    return 0;
}

@total fn xpm_stat(i: u64) -> u64 {
    if i < 8 {
        return xpm_n[i];
    }
    return 0;
}

@total fn xpm_config(canary: u64) -> u64 {
    xpm_canary = canary;
    return 0;
}

// A question the store cannot answer (a dirty node, a malformed trie): the
// worker stops with r3's provider error.
@halts("halt primitive: stops the process") fn xpm_bad() -> ! {
    r3_err = R3Err.Prov;
    return r3_halt(R3_HALT + R3Err.Prov);
}

// ---- the hashed-owner index ----

// The index answers in this process: built here, and in a worker only by
// the worker itself (an index an inline engine built in the parent before
// a fork is of another base).
@total fn xpm_ix_ok() -> u64 {
    if xpm_ixon == 0 {
        return 0;
    }
    if r3_inline == 0 && xpm_ixw == 0 {
        return 0;
    }
    return 1;
}

// Account record i has a storage trie at the base.
fn xpm_has(i: u64) -> u64 {
    let a = st_arec(i);
    if load64(a + ST_A_EXISTS) == 1 && load64(a + ST_A_SNODE) != 0 {
        return 1;
    }
    return 0;
}

fn xpm_ix_build() -> u64 {
    let t0 = r3s_now();
    let n = st_an;
    let c = 0;
    let i = 0;
    while i < n && i < ST_LIST_MAX fuel ST_LIST_MAX {
        c = wadd(c, xpm_has(i));
        i = i + 1;
    }
    let cap = 16;
    let c2 = wmul(c, 2);
    let g = 0;
    while cap < c2 && cap < XPM_IXCAP && g < 64 fuel 64 {
        cap = wmul(cap, 2);
        g = g + 1;
    }
    if c2 > cap || c > XPM_DCAP {
        return xpm_bad();
    }
    let m = wsub(cap, 1);
    i = 0;
    while i < cap && i < XPM_IXCAP fuel XPM_IXCAP {
        xpm_ix[i] = 0;
        i = i + 1;
    }
    let e = 0;
    i = 0;
    while i < n && i < ST_LIST_MAX fuel ST_LIST_MAX {
        if xpm_has(i) == 1 && e < XPM_DCAP {
            let a = st_arec(i);
            let k0 = load64(a + ST_A_HKEY);
            xpm_dk[4 * e] = k0;
            xpm_dk[4 * e + 1] = load64(a + ST_A_HKEY + 8);
            xpm_dk[4 * e + 2] = load64(a + ST_A_HKEY + 16);
            xpm_dk[4 * e + 3] = load64(a + ST_A_HKEY + 24);
            xpm_dn[e] = load64(a + ST_A_SNODE);
            xpm_dr[e] = i;
            let h = k0 & m;
            let cell = wadd(e, 1) | ((k0 >> 40) << 40);
            let it = 0;
            while it < cap && it < XPM_IXCAP && h < XPM_IXCAP fuel XPM_IXCAP {
                if xpm_ix[h] == 0 {
                    xpm_ix[h] = cell;
                    break;
                }
                h = (h + 1) & m;
                it = it + 1;
            }
            e = e + 1;
        }
        i = i + 1;
    }
    xpm_ixm = m;
    xpm_ixon = 1;
    xpm_ixw = 1 - (r3_inline & 1);
    xpm_count(6, c);
    xpm_count(7, wsub(r3s_now(), t0));
    return 0;
}

// The index, built unless this process has it (xpm_ix_ok). The build walks
// the account slab twice, once per process (its first storage question):
// not a per-question cost, so a question prices this call at its check.
@cost(40, "the index check (xpm_ix_ok); the build behind it runs once per process, on its first storage question, two passes over the account slab, not per question") fn xpm_ix_need() -> u64 {
    if xpm_ix_ok() == 0 {
        xpm_ix_build();
    }
    return 0;
}

// The account record whose hashed key is owner and that had a storage trie
// at the base, or 0.
// Budget: the static bound today; target 60 (est.): one index probe at the
// base's load (at most a half), where the bound counts every cell.
@insns(28454158425) @span(owner, 32) fn xpm_owner(owner: u64) -> u64 {
    xpm_ix_need();
    let m = xpm_ixm;
    let k0 = load64(owner);
    let h = k0 & m;
    let tag = k0 >> 40;
    let it = 0;
    while it <= m && it < XPM_IXCAP && h < XPM_IXCAP fuel XPM_IXCAP {
        let cell = xpm_ix[h];
        if cell == 0 {
            return 0;
        }
        if (cell >> 40) == tag {
            let e = wsub(cell & XPM_IXLOW, 1);
            if e < XPM_DCAP && xpm_dk[4 * e] == k0 && xpm_dk[4 * e + 1] == load64(owner + 8) && xpm_dk[4 * e + 2] == load64(owner + 16) && xpm_dk[4 * e + 3] == load64(owner + 24) {
                return wadd(e, 1);
            }
        }
        h = (h + 1) & m;
        it = it + 1;
    }
    return 0;
}

// The inline engine's storage trie root of account record i, whose hashed
// key is owner: its root node now (0: none, or the account is gone).
@span(owner, 32) fn xpm_live(i: u64, owner: u64) -> u64 {
    if i >= st_an {
        return xpm_bad();
    }
    let a = st_arec(i);
    if load64(a + ST_A_HKEY) != load64(owner) || load64(a + ST_A_HKEY + 8) != load64(owner + 8) || load64(a + ST_A_HKEY + 16) != load64(owner + 16) || load64(a + ST_A_HKEY + 24) != load64(owner + 24) {
        return xpm_bad();
    }
    if load64(a + ST_A_EXISTS) != 1 {
        return 0;
    }
    return load64(a + ST_A_SNODE);
}

// The root node of the trie asked about (0: empty).
// Budget: the static bound today; target 60 (est.): the last owner again,
// else xpm_owner.
@insns(28454158597) @span(owner, 32) fn xpm_root(st: u64, owner: u64) -> u64 {
    if st == 0 {
        return st_atrie;
    }
    if xpm_rok == 1 && xpm_rst == st && xpm_rgen == st_tgen && xpm_rown[0] == load64(owner) && xpm_rown[1] == load64(owner + 8) && xpm_rown[2] == load64(owner + 16) && xpm_rown[3] == load64(owner + 24) {
        return xpm_rroot;
    }
    let e = xpm_owner(owner);
    let n = 0;
    if e != 0 && e <= XPM_DCAP {
        n = xpm_dn[e - 1];
        if r3_inline == 1 {
            n = xpm_live(xpm_dr[e - 1], owner);
        }
    }
    xpm_rok = 1;
    xpm_rst = st;
    xpm_rgen = st_tgen;
    xpm_rroot = n;
    xpm_rown[0] = load64(owner);
    xpm_rown[1] = load64(owner + 8);
    xpm_rown[2] = load64(owner + 16);
    xpm_rown[3] = load64(owner + 24);
    return n;
}

// ---- keys as nibbles ----

@span(key, 32) fn xpm_unpack(key: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        let b = load8(key + i);
        xpm_nb[2 * i] = b >> 4;
        xpm_nb[2 * i + 1] = b & 15;
        i = i + 1;
    }
    return 0;
}

// xpm_nb as 32 key bytes at out[off..off + 32) of the span out[0..n).
@span(out, n) fn xpm_pack(out: u64, n: u64, off: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        pf_w8(out, n, wadd(off, i), (xpm_nb[2 * i] << 4) | (xpm_nb[2 * i + 1] & 15));
        i = i + 1;
    }
    return 0;
}

// 1 when the first m nibbles of the path p[0..pl) equal xpm_nb[pos..].
@span(p, pl) fn xpm_same(p: u64, pl: u64, pos: u64, m: u64) -> u64 {
    let j = 0;
    while j < m && j < pl && j < 64 fuel 64 {
        let q = wadd(pos, j);
        if q >= 64 || load8(p + j) != xpm_nb[q] {
            return 0;
        }
        j = j + 1;
    }
    if j < m {
        return 0;
    }
    return 1;
}

// The path p[0..pl) as xpm_nb[pos..pos + pl).
@span(p, pl) fn xpm_set(p: u64, pl: u64, pos: u64) -> u64 {
    if pl > 64 || pos > 64 - pl {
        return xpm_bad();
    }
    let j = 0;
    while j < pl && j < 64 fuel 64 {
        let q = wadd(pos, j);
        if q < 64 {
            xpm_nb[q] = load8(p + j) & 15;
        }
        j = j + 1;
    }
    return 0;
}

// Node n's bytes (MM_NB), clean (a dirty node's cached reference is stale:
// the store is not at a root).
@span(return, MM_NB) fn xpm_node(n: u64) -> u64 {
    let s = mm_at(n, MM_NB);
    if load64(s + 8 * MM_DIRTY) != 0 {
        xpm_bad();
    }
    return s;
}

var xpm_kn: u64;
var xpm_kp: u64;

// The node whose subtrie holds exactly the leaves under the first d nibbles
// of xpm_nb, walking from root n: a leaf, an extension (its branch at or
// below d) or a branch at depth d, starting at nibble depth xpm_fd; 0 when
// no key has the prefix.
// Budget: the static bound today; target 400 (est.): a walk of about ten
// nodes from the root or the cached branch.
// The last branch it passed is xpm_kn at depth xpm_kp (0: none), which the
// caller keeps for the walk cache (xpm_kept) once the walk ends.
// (Budgets in this file are the largest bound over the builds that link
// it: the xe tests', the in-memory node's and the xe node's with FULL_R3=1,
// whose link orders inline different helpers.)
@insns(325213) fn xpm_find(n: u64, d: u64) -> u64 {
    let root = n;
    let pos = 0;
    if xpm_cok == 1 && xpm_croot == root && xpm_cgen == st_tgen && xpm_cp < d && xpm_lcp(xpm_cp) == 1 {
        // the last walk passed this branch along the same first nibbles
        n = xpm_cn;
        pos = xpm_cp;
    }
    let it = 0;
    while n != 0 && it < 130 fuel 130 {
        it = it + 1;
        let s = xpm_node(n);
        let t = MmKind(load64(s));
        if t == MmKind.Branch {
            if pos >= d {
                xpm_fd = pos;
                return n;
            }
            if pos >= 64 {
                return xpm_bad();
            }
            xpm_kn = n;
            xpm_kp = pos;
            n = load64(s + 8 * (MM_CH + xpm_nb[pos]));
            pos = pos + 1;
        } else {
            let pl = load64(s + 8 * MM_PL);
            if pl > 64 || pos > 64 - pl {
                return xpm_bad();
            }
            let p = mm_at(load64(s + 8 * MM_PA), pl);
            let m = wsub(d, pos);
            if m > pl {
                m = pl;
            }
            if xpm_same(p, pl, pos, m) == 0 {
                return 0;
            }
            if t == MmKind.Leaf || wadd(pos, pl) >= d {
                xpm_fd = pos;
                return n;
            }
            if t != MmKind.Ext {
                return xpm_bad();
            }
            n = load64(s + 8 * MM_XC);
            pos = wadd(pos, pl);
        }
    }
    if n != 0 {
        return xpm_bad();
    }
    return 0;
}

// 1 when the first p nibbles of xpm_nb are the cached walk's.
fn xpm_lcp(p: u64) -> u64 {
    let j = 0;
    while j < p && j < 64 fuel 64 {
        if xpm_nb[j] != xpm_ck[j] {
            return 0;
        }
        j = j + 1;
    }
    return 1;
}

// Branch n (its bytes s) at depth p on the walk from root: the walk cache.
// A new branch's 16 children are loaded together once, so the misses of
// the questions about them that follow overlap here.
@span(s, MM_NB) fn xpm_keep(root: XpmNode, n: u64, p: u64, s: u64) -> u64 {
    if xpm_cok == 1 && xpm_cn == n && xpm_cgen == st_tgen {
        return 0;
    }
    xpm_cok = 1;
    xpm_croot = root;
    xpm_cgen = st_tgen;
    xpm_cn = n;
    xpm_cp = p;
    let j = 0;
    while j < 64 fuel 64 {
        xpm_ck[j] = xpm_nb[j];
        j = j + 1;
    }
    let i = 0;
    let touch = 0;
    while i < 16 fuel 16 {
        let c = load64(s + 8 * (MM_CH + i));
        if c != 0 {
            touch = wadd(touch, load64(mm_at(c, MM_NB)));
        }
        i = i + 1;
    }
    return touch & 0;
}

// The walk cache after xpm_find(root, ..): the last branch it passed.
fn xpm_kept(root: XpmNode) -> u64 {
    if xpm_kn != 0 {
        xpm_keep(root, xpm_kn, xpm_kp, xpm_node(xpm_kn));
        xpm_kn = 0;
    }
    return 0;
}

// d[0..n) = s[0..n) for a leaf value (n <= R3_VMAX): 8 bytes a step, then
// the last 8 again (n >= 8), or byte by byte (n < 8).
// Budget: the static bound today; target 30 (est.): a leaf value of 33 to
// 110 bytes.
@insns(744) @span(d, n, s, n) @pre(n <= R3_VMAX) fn xpm_vcopy(d: u64, s: u64, n: u64) -> u64 {
    if n < 8 {
        let j = 0;
        while j < n && j < 8 fuel 8 {
            store8(d + j, load8(s + j));
            j = j + 1;
        }
        return n;
    }
    let i = 0;
    while i < n && i < R3_VMAX fuel 22 {
        if n - i < 8 {
            break;
        }
        store64(d + i, load64(s + i));
        i = i + 8;
    }
    let e = n - 8;
    store64(mpt_sl(d, n, e, 8), load64(mpt_sl(s, n, e, 8)));
    return n;
}

// keccak256 of the n <= 33 bytes at a into h (canary 2's careless
// reference only): st_keccak256 runs keccak_jit's generated code through
// call2, which tl0c's count cannot follow.
@cost(350, "st_keccak256 of at most 33 bytes: one block, one Keccak-f[1600] permutation in keccak_jit's generated code, reached through call2; canary 2's path only") @span(a, n, h, 32) @pre(n <= 33) fn xpm_k(a: u64, n: u64, h: u64) -> u64 {
    st_keccak256(a, n, h);
    return 0;
}

// Leaf node s (its path from depth pos) as a LEAF answer.
// Budget: the static bound today; target 200 (est.): a LEAF answer: its key
// and value.
@insns(4501) @span(s, MM_NB, out, R3_SB) fn xpm_leaf_out(s: u64, pos: u64, out: u64) -> R3Sum {
    let pl = load64(s + 8 * MM_PL);
    if pl > 64 || wadd(pos, pl) != 64 {
        return R3Sum(xpm_bad());
    }
    xpm_set(mm_at(load64(s + 8 * MM_PA), pl), pl, pos);
    let vl = load64(s + 8 * MM_VL);
    if vl == 0 || vl > R3_VMAX {
        return R3Sum(xpm_bad());
    }
    xpm_pack(out, R3_SB, 0);
    pf_w64(out, R3_SB, 88, vl);
    xpm_vcopy(mpt_sl(out, R3_SB, 96, vl), mm_at(load64(s + 8 * MM_VA), vl), vl);
    xpm_count(2, 1);
    return R3Sum.Leaf;
}

// Budget: the static bound today; target 700 (est.): one question: the
// root, the key's nibbles, the walk and the answer.
@insns(28454481574) @span(owner, 32, key, 32, out, 288) fn r3p_sum(st: u64, owner: u64, key: u64, d: u64, out: u64) -> R3Sum {
    xpm_count(0, 1);
    if d == 0 || d > 64 {
        return R3Sum(xpm_bad());
    }
    let root = xpm_root(st, owner);
    xpm_unpack(key);
    let n = xpm_find(root, d);
    xpm_kept(root);
    if n == 0 {
        xpm_count(3, 1);
        return R3Sum.Empty;
    }
    let s = xpm_node(n);
    let t = MmKind(load64(s));
    let pos = xpm_fd;
    if t == MmKind.Leaf {
        return xpm_leaf_out(s, pos, out);
    }
    let c = n;
    let b = pos;
    if t == MmKind.Ext {
        // the sample takes the extension's nibbles; its branch is below
        let pl = load64(s + 8 * MM_PL);
        if pl > 64 {
            return R3Sum(xpm_bad());
        }
        xpm_set(mm_at(load64(s + 8 * MM_PA), pl), pl, pos);
        b = wadd(pos, pl);
        c = load64(s + 8 * MM_XC);
    }
    let cs = xpm_node(c);
    if load64(cs) != MmKind.Branch || b < d || b >= 64 {
        return R3Sum(xpm_bad());
    }
    let rl = load64(cs + 8 * MM_RL);
    if rl != 33 && xpm_canary != 2 {
        // an inline branch: its leaves, so r3 makes the reference itself
        xpm_count(4, 1);
        return R3Sum.Leaves;
    }
    xpm_pack(out, R3_SB, 0);
    pf_w64(out, R3_SB, 32, b);
    pf_w64(out, R3_SB, 40, 33);
    if rl == 33 {
        // the 33-byte reference as five words: the answer's bref field is 40 bytes
        let rd = mpt_sl(out, R3_SB, 48, 40);
        let rs = mpt_sl(cs, MM_NB, 8 * MM_REF, 40);
        store64(rd, load64(rs));
        store64(rd + 8, load64(rs + 8));
        store64(rd + 16, load64(rs + 16));
        store64(rd + 24, load64(rs + 24));
        store64(rd + 32, load64(rs + 32));
    } else {
        // canary 2: a hash of the inline encoding, as a careless store might
        if rl == 0 || rl > 33 {
            return R3Sum(xpm_bad());
        }
        pf_w8(out, R3_SB, 48, 0xa0);
        xpm_k(mpt_sl(cs, MM_NB, 8 * MM_REF, rl), rl, mpt_sl(out, R3_SB, 49, 32));
    }
    if xpm_canary == 1 {
        pf_w8(out, R3_SB, 49, pf_r8(out, R3_SB, 49) ^ 1);
    }
    xpm_count(1, 1);
    return R3Sum.Node;
}

// Every leaf under node n (its path starting at depth pos) into buf's
// entries from xpm_lvn on (key @0, value length @32, value @40).
@rec(XPM_REC) @span(buf, XPM_LVB) fn xpm_lv_r(r: u64, n: u64, pos: u64, buf: u64, cap: u64) -> u64 {
    if r == 0 || n == 0 {
        return xpm_bad();
    }
    let s = xpm_node(n);
    let t = MmKind(load64(s));
    if t == MmKind.Branch {
        if pos >= 64 {
            return xpm_bad();
        }
        let i = 0;
        while i < 16 fuel 16 {
            let c = load64(s + 8 * (MM_CH + i));
            if c != 0 {
                xpm_nb[pos] = i;
                xpm_lv_r(r - 1, c, pos + 1, buf, cap);
            }
            i = i + 1;
        }
        return 0;
    }
    let pl = load64(s + 8 * MM_PL);
    if pl > 64 {
        return xpm_bad();
    }
    xpm_set(mm_at(load64(s + 8 * MM_PA), pl), pl, pos);
    if t == MmKind.Ext {
        return xpm_lv_r(r - 1, load64(s + 8 * MM_XC), wadd(pos, pl), buf, cap);
    }
    if t != MmKind.Leaf || wadd(pos, pl) != 64 {
        return xpm_bad();
    }
    let k = xpm_lvn;
    if k >= cap || k >= R3_LVCAP {
        return xpm_bad();
    }
    let vl = load64(s + 8 * MM_VL);
    if vl == 0 || vl > R3_VMAX {
        return xpm_bad();
    }
    let e = k * R3_LE;
    xpm_pack(buf, XPM_LVB, e);
    pf_w64(buf, XPM_LVB, e + 32, vl);
    rlp_copy_from(buf, XPM_LVB, e + 40, mm_at(load64(s + 8 * MM_VA), vl), vl, 0, vl);
    xpm_lvn = k + 1;
    return 0;
}

@span(owner, 32, key, 32, buf, 917504) fn r3p_leaves(st: u64, owner: u64, key: u64, d: u64, buf: u64, cap: u64) -> u64 {
    if d == 0 || d > 64 {
        return xpm_bad();
    }
    let root = xpm_root(st, owner);
    xpm_unpack(key);
    let n = xpm_find(root, d);
    xpm_kept(root);
    xpm_lvn = 0;
    if n != 0 {
        xpm_lv_r(XPM_REC, n, xpm_fd, buf, cap);
    }
    xpm_count(5, xpm_lvn);
    return xpm_lvn;
}

// No v2 tries under the memory store: no bucket records.
@span(owner, 32) fn r3p_depth(st: u64, owner: u64) -> u64 {
    return 0;
}

@span(owner, 32, key, 32) fn r3p_cnt(st: u64, owner: u64, key: u64, d: u64) -> u64 {
    return 0;
}
unitless xpm_pack.off "a byte offset into out, left plain: its callers pass the literal 0 and tl0c folds that constant into the inlined body only for a u64 parameter, so an Off here changes the ELF";

// r3's eviction (store/r3.tl r3_evict): this provider keeps one view, so
// it refuses to move it and nothing is evicted.
@total fn r3p_advance(view: u64) -> u64 {
    return 1;
}
unitless r3p_advance.view "the provider's own view token (disk3: a store generation; the test driver: a slot index), not a quantity";
