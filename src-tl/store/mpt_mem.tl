// An in-memory Merkle Patricia Trie with in-place insert and delete and
// cached child references (the incremental shape a node keeps between
// blocks), in tl0. Prefix mm_. Needs crypto/keccak.tl, crypto/keccak_f.tl,
// rlp.tl and mpt.tl (for mpt_sl, mpt_ref and the scratch stack) before it.
// mm_init() once at startup maps the node pool; mm_reset() (no allocation)
// empties it and may run any time after.
//
// Nodes are word blocks in a pool (mm_reset() frees all of them), each on
// a 64-byte line whose first line holds what a parent's encoding reads:
//   0 type (MmKind.Leaf, MmKind.Ext, MmKind.Branch)   1 dirty   2 ref len
//   3..7 ref bytes (up to 33, the cached reference)
//   8 path nibbles   9 path addr   10 value addr   11 value len
//   12 ext child   13..28 branch children
//   29 branch: a mask of the children that may be dirty (bit i for child i)
// A leaf or extension takes 128 bytes, a branch 256. A leaf's value of
// at most MM_VIN bytes lies in the node itself (words 12..15, which a leaf
// does not otherwise use; its value address then points there): a
// storage leaf of a small value is its 128-byte node and its path, 192
// bytes in all on 64-byte lines, against 256 with the value apart.
// Keys are nibble arrays (one nibble per byte). Every node on the path of
// an insert or delete is marked dirty; mm_root re-encodes only dirty nodes.
// A dirty child's bit is always set in its branch's mask (a set bit on a
// clean child is harmless), so the flush walks only the changed paths and
// never loads a clean child's line; encoding a branch clears its mask. The
// mask only orders work: a dirty child it missed would still be encoded,
// by mm_ref from its parent's encoding, so roots never depend on it.
// Deletes keep the trie canonical: no branch with fewer than two members,
// no extension pointing at a leaf or extension.
//
// Checked: the pool is a span global of mm_cap bytes, and every node,
// path and value address read from a node goes through mm_at, which
// halts unless it lies in the pool: so a node's 256 bytes (mm_at(n,
// MM_NB), once per node visited) and a path's or value's bytes are spans
// the loads and stores below prove against. No allocation ends in the
// mapping's last MM_NB bytes (mm_alloc), so every node has MM_NB bytes
// mapped, a leaf's too.

enum MmKind {
    Leaf = 1,
    Ext,
    Branch,
}

@deterministic;

// node words (above)
const MM_DIRTY = 1;
const MM_RL = 2;
const MM_REF = 3;
const MM_PL = 8;
const MM_PA = 9;
const MM_VA = 10;
const MM_VL = 11;
const MM_XC = 12;
const MM_CH = 13;
const MM_DM = 29;
// a node's bytes as mm_at gives them (a branch's size)
const MM_NB = 256;
// recursion budget of mm_ins, mm_del, mm_col and mm_enc_in / mm_ref: a
// level per nibble of a key of MPT_KEY_MAX bytes, a branch made at the
// same depth as each, and two more (2 * 2 * MPT_KEY_MAX + 4)
const MM_REC = 4100;
// 8 GiB reserved (only touched pages cost memory): mainnet's state outgrew
// 256 MiB near block 9,897,000, where state_root's compaction stopped
// freeing enough and mm_alloc ran out (exit 80).
// 256 MiB in wasm's static memory (tl0c/parse.tl TL_WASM)
const MM_POOL = 8589934592 - TL_WASM * (8589934592 - 268435456);

// the pool: mm_cap mapped bytes (a span global sized once, in mm_init)
var mm_pool: u64;
var mm_cap: u64;
var mm_pp: u64;
var mm_root_node: u64;
var mm_hw: u64;        // the highest pool address ever allocated (zero above)
// The pool is mapped twice MM_POOL (MAP_NORESERVE: untouched pages cost
// nothing) so a parallel build (store/state.tl st_compact_par) can leave
// gaps between its workers' regions: mm_gap counts them, and the
// compaction trigger (state_root) counts only the bytes in use.
const MM_MAP = 2 * MM_POOL;
var mm_mapv: u64;      // the mapping's size (0: MM_MAP; mm_set_pool)
// The pool's mapping (twice its size), MM_MAP unless mm_set_pool changed it.
@total fn mm_map() -> u64 {
    if mm_mapv == 0 {
        return MM_MAP;
    }
    return mm_mapv;
}
// The pool size in bytes (MM_POOL unless mm_set_pool changed it).
@total fn mm_pool_size() -> u64 {
    return mm_map() / 2;
}
// Startup, before mm_init: a pool of bytes (at least MM_POOL; the mapping
// is twice that, MAP_NORESERVE, so only touched pages cost memory), for
// states larger than mainnet's (a state-bloat dump, node/state_full.tl).
@total fn mm_set_pool(bytes: u64) -> u64 {
    if mm_pool != 0 || bytes <= MM_POOL || bytes > 1099511627776 {
        return 0;
    }
    mm_mapv = (bytes + 1073741823) / 1073741824 * 2147483648;
    return 0;
}
var mm_lim: u64;       // allocations stop here (a worker: its region's end)
var mm_gap: u64;       // unused bytes below mm_pp (a parallel build's gaps)
var mm_fix_at: u64;    // mm_init maps the pool here when it can (0: anywhere)
var mm_cow_lim: u64;   // path copying below this address (mm_cow_mark; 0: off)
var mm_cow_pd: u64;    // path copying: pool pages below this one are populated

// The k bytes at pool address p (halts unless they lie in the pool).
@trusted("mm_pool maps mm_cap bytes once mm_init set it (mm_os_init halts unless it maps them; state.tl's pool sharing only remaps them MAP_FIXED, and mm_fork_skip's MADV_DONTFORK keeps them mapped in this process); p - mm_pool <= mm_cap and k <= mm_cap - (p - mm_pool) are checked (halts otherwise)") @span(return, k) fn mm_at(p: u64, k: u64) -> u64 {
    if mm_pool == 0 || p < mm_pool || p - mm_pool > mm_cap || k > mm_cap - (p - mm_pool) {
        exit(81);
    }
    return p;
}

@span(return, n) fn mm_alloc(n: u64) -> u64 {
    let p = mm_pp;
    let n8 = (n + 7) / 8 * 8;
    if n8 < n || n8 > mm_lim || p > mm_lim - n8 {
        exit(80);
    }
    if mm_pool == 0 || mm_cap < MM_NB {
        exit(80);
    }
    let room = mm_cap - MM_NB;
    if n8 > room {
        exit(80);
    }
    if wsub(p, mm_pool) > room - n8 {
        exit(80);
    }
    mm_pp = p + n8;
    if mm_pp > mm_hw {
        mm_hw = mm_pp;
    }
    if mm_pp > mm_cow_pd && mm_cow_lim != 0 {
        mm_cow_pop();
    }
    return mm_at(p, n);
}

// The node pool's system calls: mm_os_init maps the pool (anonymous mmap,
// MADV_HUGEPAGE, mprotect of the stub page) and mm_madv is madvise with
// advice that keeps contents (hints, populate, DONTFORK/DOFORK around
// forks); both are the syscalls with argument checks only.
world mpt_mem_os { spawn: mm_os_init, mm_madv; }

// The pool's mapping and the prefetch stubs' page (startup, once): maps
// n bytes (MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, at mm_fix_at when
// given with MAP_FIXED_NOREPLACE, else or when refused there anywhere;
// halts when it fails) with MADV_HUGEPAGE, and makes the page img (a
// mapping of its own that mm_pf_build assembled the stubs in, written no
// more after) read+exec: mm_pf_code.
@trusted("mmap(2) of n bytes for the pool (halts when it fails, so the result maps n bytes) and madvise(2) MADV_HUGEPAGE on them; mprotect(2) read+exec of img, a page mapped for the stubs alone (mm_pf_build) that nothing writes after: mm_pf_code") @span(return, n, img, 4096) fn mm_os_init(n: u64, img: u64) -> u64 {
    let p = wsub(0, 1);
    if mm_fix_at != 0 {
        p = syscall6(9, mm_fix_at, n, 3, 0x104022, wsub(0, 1), 0);
    }
    if slt(p, 0) == 1 {
        p = syscall6(9, 0, n, 3, 0x4022, wsub(0, 1), 0);
    }
    if slt(p, 0) == 1 {
        exit(80);
    }
    syscall6(28, p, n, 14, 0, 0, 0);
    mprotect(img, 4096, 5);
    mm_pf_code = img;
    if TL_WASM != 0 {
        // wasm: no prefetch stubs (call2 has no wasm form)
        mm_pf_code = 0;
    }
    return p;
}

// Startup only: maps the node pool once (a second call is a no-op).
var mm_ready: u64;
@once fn mm_init() -> u64 {
    if mm_ready != 0 {
        return mm_reset();
    }
    mm_ready = 1;
    mm_cap = mm_map();
    let img = mm_pf_build();
    mm_pool = mm_os_init(mm_cap, img);
    return mm_reset();
}

// Frees every node; never allocates (exit 81 before mm_init).
fn mm_reset() -> u64 {
    if mm_pool == 0 {
        exit(81);
    }
    mm_lim = wadd(mm_pool, mm_map());
    mm_gap = 0;
    mm_pp = mm_pool;
    mm_root_node = 0;
    // a rebuild reuses the pool from its start: no path copying after it
    mm_cow_lim = 0;
    return 0;
}

// Word i of node n (i < 32: halts otherwise).
fn mm_w(n: u64, i: u64) -> u64 {
    if i >= 32 {
        exit(81);
    }
    let s = mm_at(n, MM_NB);
    return load64(s + 8 * i);
}

fn mm_set(n: u64, i: u64, v: u64) -> u64 {
    if i >= 32 {
        exit(81);
    }
    let s = mm_at(n, MM_NB);
    store64(s + 8 * i, v);
    return 0;
}

// A node's bytes: 256 for a branch, 128 for a leaf or extension.
@total fn mm_nsz(t: MmKind) -> u64 {
    if t == MmKind.Branch {
        return 256;
    }
    return 128;
}

fn mm_node(t: MmKind) -> u64 {
    // on a line of its own; its words zeroed but the reference bytes
    // (written before they are read), and the pool past its high-water
    // mark is still zero from mmap
    let sz = mm_nsz(t);
    mm_pp = wadd(mm_pp, 63) / 64 * 64;
    let fresh = 0;
    if mm_pp >= mm_hw {
        fresh = 1;
    }
    let n = mm_alloc(sz);
    let s = mm_at(n, MM_NB);
    if fresh == 0 {
        store64(s + 8 * MM_RL, 0);
        let i = MM_PL;
        while i < sz / 8 && i < 32 fuel 32 {
            store64(s + 8 * i, 0);
            i = i + 1;
        }
    }
    store64(s, t);
    store64(s + 8 * MM_DIRTY, 1);
    return n;
}

// Copy nibbles a[0..len) (and optionally a prefix nibble pre < 16 first)
// as node n's path.
@span(a, len) fn mm_path(n: u64, pre: u64, a: u64, len: Len) -> u64 {
    let extra = 0;
    if pre < 16 {
        extra = 1;
    }
    let m = len + extra + 1;
    let p = mm_alloc(m);
    if extra == 1 {
        store8(p, pre);
    }
    rlp_copy_from(p, m, extra, a, len, 0, len);
    let s = mm_at(n, MM_NB);
    store64(s + 8 * MM_PL, len + extra);
    store64(s + 8 * MM_PA, p);
    return 0;
}

// A copy of v[0..vl) in the pool, as node n's value: in a leaf's own
// words 12..15 when it fits (MM_VIN bytes), else in a buffer of its own.
const MM_VIN = 32;
const MM_VIO = 96;      // the inline value's byte offset (word 12)
@span(v, vl) fn mm_val(n: u64, v: u64, vl: u64) -> u64 {
    if vl > MM_MAP {
        exit(80);
    }
    if vl <= MM_VIN {
        let s0 = mm_at(n, MM_NB);
        if MmKind(load64(s0)) == MmKind.Leaf {
            rlp_copy_from(s0, MM_NB, MM_VIO, v, vl, 0, vl);
            store64(s0 + 8 * MM_VA, wadd(n, MM_VIO));
            store64(s0 + 8 * MM_VL, vl);
            return 0;
        }
    }
    let vn = vl + 1;
    let vp = mm_alloc(vn);
    rlp_copy_from(vp, vn, 0, v, vl, 0, vl);
    let s = mm_at(n, MM_NB);
    store64(s + 8 * MM_VA, vp);
    store64(s + 8 * MM_VL, vl);
    return 0;
}

@span(a, len, v, vl) fn mm_leaf(pre: u64, a: u64, len: u64, v: u64, vl: u64) -> u64 {
    let n = mm_node(MmKind.Leaf);
    mm_path(n, pre, a, len);
    mm_val(n, v, vl);
    return n;
}

@span(a, len) fn mm_ext(pre: u64, a: u64, len: Len, child: u64) -> u64 {
    let n = mm_node(MmKind.Ext);
    mm_path(n, pre, a, len);
    mm_set(n, MM_XC, child);
    return n;
}

// Length of the common prefix of nibble arrays a[0..al) and b[0..bl):
// eight nibbles a word while both have them, then nibble by nibble.
@span(a, al, b, bl) fn mm_common(a: u64, al: u64, b: u64, bl: u64) -> u64 {
    let c = 0;
    while c + 8 <= al && c + 8 <= bl && c < MPT_DATA fuel MPT_DATA {
        if load64(a + c) != load64(b + c) {
            break;
        }
        c = c + 8;
    }
    while c < al && c < bl && c < MPT_DATA fuel MPT_DATA {
        if load8(a + c) != load8(b + c) {
            break;
        }
        c = c + 1;
    }
    return c;
}

// Insert key k[d..kl) -> value into the subtrie n; returns the new subtrie.
@span(k, kl, v, vl) fn mm_ins(n: u64, k: u64, kl: u64, d: u64, v: u64, vl: u64) -> u64 {
    return mm_ins_r(MM_REC, n, k, kl, d, v, vl);
}

@rec(MM_REC) @span(k, kl, v, vl) fn mm_ins_r(r: u64, n: u64, k: u64, kl: u64, d: u64, v: u64, vl: u64) -> u64 {
    if r == 0 || d > kl {
        exit(86);
    }
    if n == 0 {
        return mm_leaf(16, k + d, kl - d, v, vl);
    }
    n = mm_own(n);
    let s = mm_at(n, MM_NB);
    let t = MmKind(load64(s));
    store64(s + 8 * MM_DIRTY, 1);
    if t == MmKind.Branch {
        if d >= kl {
            mm_val(n, v, vl);
            return n;
        }
        let nb = load8(k + d) & 15;
        let c = mm_ins_r(r - 1, load64(s + 8 * (MM_CH + nb)), k, kl, d + 1, v, vl);
        store64(s + 8 * (MM_CH + nb), c);
        store64(s + 8 * MM_DM, load64(s + 8 * MM_DM) | (1 << nb));
        return n;
    }
    let pa = load64(s + 8 * MM_PA);
    let pl = load64(s + 8 * MM_PL);
    let p = mm_at(pa, pl);
    let c = mm_common(p, pl, k + d, kl - d);
    if t == MmKind.Leaf && c == pl && c == kl - d {
        // a new value of an existing leaf goes in its old buffer when it
        // fits there (mm_alloc rounded that to whole words): only this
        // leaf points at it, so updates take no fresh pool memory (but
        // not below mm_cow_lim: that buffer's page is shared)
        let vp = load64(s + 8 * MM_VA);
        if vp == wadd(n, MM_VIO) || wadd(vl, 8) / 8 > wadd(load64(s + 8 * MM_VL), 8) / 8 || vp < mm_cow_lim {
            mm_val(n, v, vl);
            return n;
        }
        rlp_copy(mm_at(vp, vl), v, vl);
        store64(s + 8 * MM_VL, vl);
        return n;
    }
    if t == MmKind.Ext && c == pl {
        let x = mm_ins_r(r - 1, load64(s + 8 * MM_XC), k, kl, d + c, v, vl);
        store64(s + 8 * MM_XC, x);
        return n;
    }
    if c > pl || (t == MmKind.Ext && c == pl) {
        exit(86);
    }
    let at = 0;
    if c < pl {
        at = load8(p + c) & 15;
    }
    // split at c into a branch. Path bytes are never written after they
    // are made, so the old node keeps its own path's tail (p + c + 1) and
    // its value, and a new extension takes the head (p, c), with nothing
    // allocated or copied for either.
    let b = mm_node(MmKind.Branch);
    let bs = mm_at(b, MM_NB);
    if t == MmKind.Leaf && c == pl {
        store64(bs + 8 * MM_VA, load64(s + 8 * MM_VA));
        store64(bs + 8 * MM_VL, load64(s + 8 * MM_VL));
    } else if t == MmKind.Leaf {
        store64(s + 8 * MM_PL, wsub(pl, c + 1));
        store64(s + 8 * MM_PA, wadd(pa, c + 1));
        store64(bs + 8 * (MM_CH + at), n);
        store64(bs + 8 * MM_DM, 1 << at);
    } else {
        // extension: pl > c
        if pl - c == 1 {
            store64(bs + 8 * (MM_CH + at), load64(s + 8 * MM_XC));
        } else {
            store64(s + 8 * MM_PL, wsub(pl, c + 1));
            store64(s + 8 * MM_PA, wadd(pa, c + 1));
            store64(bs + 8 * (MM_CH + at), n);
        }
        store64(bs + 8 * MM_DM, 1 << at);
    }
    b = mm_ins_r(r - 1, b, k, kl, d + c, v, vl);
    if c > 0 {
        let e = mm_node(MmKind.Ext);
        let es = mm_at(e, MM_NB);
        store64(es + 8 * MM_PL, c);
        store64(es + 8 * MM_PA, pa);
        store64(es + 8 * MM_XC, b);
        return e;
    }
    return b;
}

// 1 when pre is a nibble (a prefix nibble to write), else 0.
@total fn mm_pre1(pre: u64) -> u64 {
    if pre < 16 {
        return 1;
    }
    return 0;
}

// Merge nibble prefix (pre < 16 or none) + path a[0..al) onto child c.
@span(a, al) fn mm_join(pre: u64, a: u64, al: u64, c: u64) -> u64 {
    let cs = mm_at(c, MM_NB);
    let ct = MmKind(load64(cs));
    // a branch's path word is 0
    let cl = load64(cs + 8 * MM_PL);
    if al > MPT_DATA || cl > MPT_DATA {
        exit(86);
    }
    let save = mpt_sp;
    let m = al + cl + 2;
    let buf = mpt_alloc(m);
    let o = mm_pre1(pre);
    if o == 1 {
        store8(buf, pre & 15);
    }
    rlp_copy_from(buf, m, o, a, al, 0, al);
    let ko = o + al;
    let kn = ko + cl;
    let r = 0;
    if ct == MmKind.Branch {
        r = mm_ext(16, mpt_sl(buf, m, 0, ko), ko, c);
    } else {
        let cp = mm_at(load64(cs + 8 * MM_PA), cl);
        rlp_copy_from(buf, m, ko, cp, cl, 0, cl);
        let kb = mpt_sl(buf, m, 0, kn);
        if ct == MmKind.Leaf {
            let vl = load64(cs + 8 * MM_VL);
            let vp = mm_at(load64(cs + 8 * MM_VA), vl);
            r = mm_leaf(16, kb, kn, vp, vl);
        } else {
            r = mm_ext(16, kb, kn, load64(cs + 8 * MM_XC));
        }
    }
    mpt_sp = save;
    return r;
}

@span(k, kl) fn mm_del(n: u64, k: u64, kl: u64, d: u64) -> u64 {
    return mm_del_r(MM_REC, n, k, kl, d);
}

@rec(MM_REC) @span(k, kl) fn mm_del_r(r: u64, n: u64, k: u64, kl: u64, d: u64) -> u64 {
    if r == 0 || d > kl {
        exit(86);
    }
    if n == 0 {
        return 0;
    }
    n = mm_own(n);
    let s = mm_at(n, MM_NB);
    let t = MmKind(load64(s));
    store64(s + 8 * MM_DIRTY, 1);
    if t != MmKind.Branch {
        let pl = load64(s + 8 * MM_PL);
        let p = mm_at(load64(s + 8 * MM_PA), pl);
        let cm = mm_common(p, pl, k + d, kl - d);
        if t == MmKind.Leaf {
            if pl == kl - d && cm == pl {
                return 0;
            }
            return n;
        }
        if cm != pl {
            return n;
        }
        let x = mm_del_r(r - 1, load64(s + 8 * MM_XC), k, kl, d + pl);
        if x == 0 {
            return 0;
        }
        if mm_w(x, 0) == MmKind.Branch {
            store64(s + 8 * MM_XC, x);
            return n;
        }
        return mm_join(16, p, pl, x);
    }
    if d >= kl {
        store64(s + 8 * MM_VL, 0);
    } else {
        let nb = load8(k + d) & 15;
        let c = mm_del_r(r - 1, load64(s + 8 * (MM_CH + nb)), k, kl, d + 1);
        store64(s + 8 * (MM_CH + nb), c);
        store64(s + 8 * MM_DM, load64(s + 8 * MM_DM) | (1 << nb));
    }
    let cnt = 0;
    let last = 0;
    let i = 0;
    while i < 16 fuel 16 {
        if load64(s + 8 * (MM_CH + i)) != 0 {
            cnt = wadd(cnt, 1);
            last = i;
        }
        i = i + 1;
    }
    let vl = load64(s + 8 * MM_VL);
    if cnt == 0 && vl == 0 {
        return 0;
    }
    if cnt == 0 {
        let va = load64(s + 8 * MM_VA);
        let vp = mm_at(va, vl);
        return mm_leaf(16, k, 0, vp, vl);
    }
    if cnt == 1 && vl == 0 {
        return mm_join(last, k, 0, load64(s + 8 * (MM_CH + last)));
    }
    return n;
}

// RLP string of the hex-prefix encoding of nibbles a[0..n) at buf[off..]
// of the span buf[0..cap), encoded in place: the bytes at off + 1 and the
// one-byte header before them (a path of at most 108 nibbles is at most
// 55 bytes, and buf[off..off + 64) must lie in buf); longer paths go
// through scratch. Writes up to 8 bytes past its result.
@span(buf, cap, a, n) fn mm_hp(buf: u64, cap: u64, off: Off, a: u64, n: u64, leaf: u64) -> u64 {
    if n > 108 {
        return mm_hp_long(buf, cap, off, a, n, leaf);
    }
    let h = mpt_sl(buf, cap, off, 64);
    let flag = 0;
    if leaf == 1 {
        flag = 2;
    }
    let i = 0;
    let o = 1;
    if n % 2 == 1 && n > 0 {
        store8(h + 1, ((flag + 1) << 4) | load8(a));
        i = 1;
    } else {
        store8(h + 1, flag << 4);
    }
    while i + 8 <= n && o <= 54 fuel 16 {
        let x = load64(a + i);
        x = ((x << 4) | (x >> 8)) & 0x00ff00ff00ff00ff;
        x = (x | (x >> 8)) & 0x0000ffff0000ffff;
        x = (x | (x >> 16)) & 0xffffffff;
        store64(h + 1 + o, x);
        o = o + 4;
        i = i + 8;
    }
    while i + 1 < n && o < 62 fuel 64 {
        store8(h + 1 + o, ((load8(a + i) << 4) | load8(a + i + 1)) & 255);
        o = o + 1;
        i = i + 2;
    }
    if o == 1 && load8(h + 1) < 0x80 {
        store8(h, load8(h + 1));
        return 1;
    }
    store8(h, 0x80 + o);
    return o + 1;
}

@span(buf, cap, a, n) fn mm_hp_long(buf: u64, cap: u64, off: Off, a: u64, n: u64, leaf: u64) -> u64 {
    if n > MPT_DATA {
        exit(86);
    }
    let save = mpt_sp;
    let hn = n / 2 + 10;
    let hp = mpt_alloc(hn);
    let flag = 0;
    if leaf == 1 {
        flag = 2;
    }
    let i = 0;
    let o = 1;
    if n % 2 == 1 && n > 0 {
        store8(hp, ((flag + 1) << 4) | load8(a));
        i = 1;
    } else {
        store8(hp, flag << 4);
    }
    // eight nibbles (one per byte) to four bytes at a time
    while i + 8 <= n && o + 8 <= hn && o < MPT_DATA fuel MPT_DATA {
        let x = load64(a + i);
        x = ((x << 4) | (x >> 8)) & 0x00ff00ff00ff00ff;
        x = (x | (x >> 8)) & 0x0000ffff0000ffff;
        x = (x | (x >> 16)) & 0xffffffff;
        store64(hp + o, x);
        o = o + 4;
        i = i + 8;
    }
    while i + 1 < n && o < hn && o < MPT_DATA fuel MPT_DATA {
        store8(hp + o, ((load8(a + i) << 4) | load8(a + i + 1)) & 255);
        o = o + 1;
        i = i + 2;
    }
    if o > hn {
        exit(86);
    }
    // buf holds the string (mm_hp's contract): its header and o bytes
    let w = rlp_put_bytes_s(buf, cap, off, hp, o);
    mpt_sp = save;
    return w;
}

// An upper bound on node n's encoding: 16 references of 33 bytes, its
// value and path, and headers. Independent of mpt_node_max.
fn mm_bound(n: u64) -> u64 {
    let s = mm_at(n, MM_NB);
    return wadd(640, wadd(load64(s + 8 * MM_VL), load64(s + 8 * MM_PL)));
}

// Encode node n at out[0..cap) (cap at least mm_bound(n)); its length.
@span(out, cap) fn mm_enc(n: u64, out: u64, cap: u64) -> u64 {
    let w = mm_enc_in(n, out, cap);
    if mm_eo != 0 {
        rlp_copy_from(out, cap, 0, out, cap, mm_eo, w);
    }
    return w;
}

// mm_enc_in's encoding starts at out + mm_eo (0 to 2).
var mm_eo: u64;

// Encode node n into out[0..cap) (cap at least mm_bound(n)) in place: the
// payload is written at out + 3 and its list header just before it, so the
// encoding starts at out + mm_eo; returns its length. Nothing is copied.
@span(out, cap) fn mm_enc_in(n: u64, out: u64, cap: u64) -> u64 {
    return mm_enc_r(MM_REC, n, out, cap);
}

@rec(MM_REC) @span(out, cap) fn mm_enc_r(r: u64, n: u64, out: u64, cap: u64) -> u64 {
    if r == 0 {
        exit(86);
    }
    let s = mm_at(n, MM_NB);
    let t = MmKind(load64(s));
    let vl = load64(s + 8 * MM_VL);
    let pl = load64(s + 8 * MM_PL);
    if cap < wadd(640, wadd(vl, pl)) {
        exit(86);
    }
    let p = 3;
    if t == MmKind.Leaf {
        p = p + mm_hp(out, cap, p, mm_at(load64(s + 8 * MM_PA), pl), pl, 1);
        p = p + rlp_put_bytes_s(out, cap, p, mm_at(load64(s + 8 * MM_VA), vl), vl);
    } else if t == MmKind.Ext {
        p = p + mm_hp(out, cap, p, mm_at(load64(s + 8 * MM_PA), pl), pl, 0);
        p = wadd(p, mm_ref_r(r - 1, out, cap, p, load64(s + 8 * MM_XC)));
    } else {
        // the children's lines, loaded together first so their misses
        // overlap
        let i = 0;
        let touch = 0;
        while i < 16 fuel 16 {
            let c = load64(s + 8 * (MM_CH + i));
            if c != 0 {
                touch = wadd(touch, load64(mm_at(c, MM_NB) + 8 * MM_RL));
            }
            i = i + 1;
        }
        i = touch & 0;
        while i < 16 fuel 16 {
            let c = load64(s + 8 * (MM_CH + i));
            if c == 0 {
                if p >= cap {
                    exit(86);
                }
                store8(out + p, 0x80);
                p = p + 1;
            } else {
                let cs = mm_at(c, MM_NB);
                if load64(cs + 8 * MM_DIRTY) == 0 && load64(cs + 8 * MM_RL) == 33 {
                    // a clean hashed child: its 33-byte reference copied inline
                    if p > cap || cap - p < 40 {
                        exit(86);
                    }
                    let r8 = cs + 8 * MM_REF;
                    store64(out + p, load64(r8));
                    store64(out + p + 8, load64(r8 + 8));
                    store64(out + p + 16, load64(r8 + 16));
                    store64(out + p + 24, load64(r8 + 24));
                    store8(out + p + 32, load8(r8 + 32));
                    p = p + 33;
                } else {
                    p = wadd(p, mm_ref_r(r - 1, out, cap, p, c));
                }
            }
            i = i + 1;
        }
        if vl > 0 {
            let va = load64(s + 8 * MM_VA);
            p = wadd(p, rlp_put_bytes_s(out, cap, p, mm_at(va, vl), vl));
        } else {
            if p >= cap {
                exit(86);
            }
            store8(out + p, 0x80);
            p = p + 1;
        }
        store64(s + 8 * MM_DM, 0);
    }
    let pl2 = wsub(p, 3);
    let h = rlp_hlen(pl2);
    if h > 3 {
        exit(86);
    }
    mm_eo = 3 - h;
    rlp_put_hdr_s(out, cap, mm_eo, 0xc0, pl2);
    return wadd(h, pl2);
}

// The reference to child n written at out[off..] of out[0..cap), from its
// cache unless dirty; its length.
@rec(MM_REC) @span(out, cap) fn mm_ref_r(r: u64, out: u64, cap: u64, off: Off, n: u64) -> u64 {
    if r == 0 {
        exit(86);
    }
    let s = mm_at(n, MM_NB);
    if load64(s + 8 * MM_DIRTY) == 1 {
        let save = mpt_sp;
        let b = mm_bound(n);
        let e = mpt_alloc(b);
        let el = mm_enc_r(r - 1, n, e, b);
        let rl = mpt_ref(mpt_sl(s, MM_NB, 8 * MM_REF, 33), mpt_sl(e, b, mm_eo, el), el);
        store64(s + 8 * MM_RL, rl);
        store64(s + 8 * MM_DIRTY, 0);
        mpt_sp = save;
    }
    let rl = load64(s + 8 * MM_RL);
    rlp_copy_from(out, cap, off, s, MM_NB, 8 * MM_REF, rl);
    return rl;
}

@span(k, kl, v, vl) fn mm_put(k: u64, kl: u64, v: u64, vl: u64) -> u64 {
    if vl == 0 {
        mm_root_node = mm_del(mm_root_node, k, kl, 0);
    } else {
        mm_root_node = mm_ins(mm_root_node, k, kl, 0, v, vl);
    }
    return 0;
}

// Root hash into out[0..32): the dirty nodes are flushed (mm_flush_run),
// then the root's cached reference gives the hash.
@span(out, 32) fn mm_root(out: u64) -> u64 {
    return mm_root_at(mm_root_node, out);
}

// The same for the trie at node n.
@span(out, 32) fn mm_root_at(n: u64, out: u64) -> u64 {
    if n != 0 && mm_w(n, MM_DIRTY) == 1 {
        mm_flush_begin();
        mm_flush_add(n);
        mm_flush_run();
    }
    return mm_root_of(n, out);
}


// --- batched flush of dirty nodes -------------------------------------------
// mm_flush_begin(); mm_flush_add(root) for each trie; mm_flush_run() encodes
// every dirty node under the added roots and caches its reference, the
// deepest first: a node's height is the number of dirty levels below it, so
// all nodes of one height have clean children and are encoded together and
// hashed as one batch (mm_hash_batch). The result is the same as mm_ref's
// recursion; only the order of the hashing changes. Leaves are encoded as
// mm_col reaches them (they are in the cache then) and hashed in batches
// before the first height. Lists past MM_FL_CAP nodes fall back to that
// recursion. The tables are span globals of constant size.
const MM_FL_CAP = 33554432;      // nodes per flush (mmap, touched as used)
const MM_FL_H = 256;             // heights (a 64-nibble key has at most 65 levels)
const MM_FL_SCR = 67108864;      // encodings of one batch
const MM_FL_ROOTS = 1048576;
@capacity(MM_FL_CAP, drop) var mm_fl_n: u64;                // nodes collected
var mm_fl_node: u64;             // 8 per node, collection order
var mm_fl_ht: u64;               // 1 per node: its height
var mm_fl_sorted: u64;           // 8 per node, by height
var mm_fl_cnt: [u64; 257];
var mm_fl_over: u64;             // collection overflowed MM_FL_CAP
var mm_fl_maxh: u64;
var mm_fl_scr: u64;
var mm_fl_roots: u64;            // 8 per added root
@capacity(MM_FL_ROOTS, drop) var mm_fl_nr: u64;
var mm_fl_so: u64;               // next free byte of mm_fl_scr (an offset)
@capacity(MM_HB_CAP, fatal) var mm_hb_n: u64;                // queued hashes: src, len, dst
var mm_hb_src: u64;
var mm_hb_len: u64;
var mm_hb_dst: u64;
const MM_HB_CAP = 65536;
// the word tables' bytes (8 per entry)
const MM_FL_NB = 268435456;     // MM_FL_CAP * 8
const MM_FL_RB = 8388608;       // MM_FL_ROOTS * 8
const MM_HB_B = 524288;         // MM_HB_CAP * 8

// The tables as spans (halt before mm_flush_begin mapped them).
@span(return, MM_FL_NB) fn mm_fl_nodes() -> u64 {
    if mm_fl_node == 0 {
        exit(89);
    }
    return mm_fl_node;
}
@span(return, MM_FL_CAP) fn mm_fl_hts() -> u64 {
    if mm_fl_ht == 0 {
        exit(89);
    }
    return mm_fl_ht;
}
@span(return, MM_FL_NB) fn mm_fl_srt() -> u64 {
    if mm_fl_sorted == 0 {
        exit(89);
    }
    return mm_fl_sorted;
}
@span(return, MM_FL_SCR) fn mm_fl_buf() -> u64 {
    if mm_fl_scr == 0 {
        exit(89);
    }
    return mm_fl_scr;
}
@span(return, MM_FL_RB) fn mm_fl_rts() -> u64 {
    if mm_fl_roots == 0 {
        exit(89);
    }
    return mm_fl_roots;
}
@span(return, MM_HB_B) fn mm_hb_s() -> u64 {
    if mm_hb_src == 0 {
        exit(89);
    }
    return mm_hb_src;
}
@span(return, MM_HB_B) fn mm_hb_l() -> u64 {
    if mm_hb_len == 0 {
        exit(89);
    }
    return mm_hb_len;
}
@span(return, MM_HB_B) fn mm_hb_d() -> u64 {
    if mm_hb_dst == 0 {
        exit(89);
    }
    return mm_hb_dst;
}

var mm_fl_ready: u64;
@once fn mm_flush_begin() -> u64 {
    if mm_fl_ready == 0 {
        mm_fl_ready = 1;
        mm_fl_node = mpt_block(MM_FL_NB, 1);
        mm_fl_ht = mpt_block(MM_FL_CAP, 1);
        mm_fl_sorted = mpt_block(MM_FL_NB, 1);
        mm_fl_scr = mpt_block(MM_FL_SCR, 1);
        mm_fl_roots = mpt_block(MM_FL_RB, 1);
        mm_hb_src = mpt_block(MM_HB_B, 1);
        mm_hb_len = mpt_block(MM_HB_B, 1);
        mm_hb_dst = mpt_block(MM_HB_B, 1);
    }
    mm_hash_batch();
    mm_fl_n = 0;
    mm_fl_over = 0;
    mm_fl_maxh = 0;
    mm_fl_nr = 0;
    let i = 0;
    while i < MM_FL_H fuel MM_FL_H {
        mm_fl_cnt[i] = 0;
        i = i + 1;
    }
    return 0;
}

// Collects dirty node n and its dirty descendants; returns 1 + its height,
// or 0 when n is clean or empty.
fn mm_col(n: u64) -> u64 {
    return mm_col_r(MM_REC, n);
}

@rec(MM_REC) fn mm_col_r(r: u64, n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    if r == 0 {
        exit(86);
    }
    let s = mm_at(n, MM_NB);
    if load64(s + 8 * MM_DIRTY) == 0 {
        return 0;
    }
    let t = MmKind(load64(s));
    if t == MmKind.Leaf {
        // a leaf needs no child's hash: encoded now, while it is in the
        // cache, and its hash queued
        mm_fl_queue(n);
        return 1;
    }
    let h = 0;
    if t == MmKind.Ext {
        h = mm_col_r(r - 1, load64(s + 8 * MM_XC));
    } else if t == MmKind.Branch {
        let m = load64(s + 8 * MM_DM);
        let i = 0;
        let more = 0;
        if m != 0 {
            more = m & (m - 1);
        }
        if more != 0 && mm_pf_code != 0 {
            // two or more to walk: the later ones' lines are on their way
            // while the first one's subtrie is walked
            while i < 16 fuel 16 {
                if (m >> i) & 1 == 1 {
                    let c = load64(s + 8 * (MM_CH + i));
                    if c != 0 {
                        mm_pf(0, c, 0);
                    }
                }
                i = i + 1;
            }
            i = 0;
        }
        while m != 0 && i < 16 fuel 16 {
            let c = 0;
            if (m >> i) & 1 == 1 {
                c = load64(s + 8 * (MM_CH + i));
            }
            if c != 0 {
                let ch = mm_col_r(r - 1, c);
                if ch > h {
                    h = ch;
                }
            }
            i = i + 1;
        }
    }
    let k = mm_fl_n;
    if k >= MM_FL_CAP || h >= MM_FL_H {
        mm_fl_over = 1;
        return wadd(h, 1);
    }
    store64(mm_fl_nodes() + 8 * k, n);
    store8(mm_fl_hts() + k, h);
    mm_fl_n = k + 1;
    mm_fl_cnt[h] = wadd(mm_fl_cnt[h], 1);
    if h > mm_fl_maxh {
        mm_fl_maxh = h;
    }
    return h + 1;
}

fn mm_flush_add(root: u64) -> u64 {
    if root == 0 || mm_fl_over == 1 {
        return 0;
    }
    if mm_w(root, MM_DIRTY) == 0 {
        return 0;
    }
    let k = mm_fl_nr;
    if k >= MM_FL_ROOTS {
        mm_fl_over = 1;
        return 0;
    }
    store64(mm_fl_rts() + 8 * k, root);
    mm_fl_nr = k + 1;
    mm_col(root);
    return 0;
}

// Hashes the queued encodings into their nodes' reference caches through
// crypto/keccak.tl's keccak256_many (8 messages per pass on AVX-512, else
// one keccak256 each).
fn mm_hash_batch() -> u64 {
    if mm_hb_n > 0 {
        keccak256_many(mm_hb_n, mm_hb_src, mm_hb_len, mm_hb_dst);
    }
    mm_hb_n = 0;
    mm_fl_so = 0;
    return 0;
}

// Encodes node n (its children's references cached) into the batch
// scratch and caches its reference: inline when under 32 bytes, else its
// hash is queued for the next mm_hash_batch. n is clean afterwards.
fn mm_fl_queue(n: u64) -> u64 {
    let b = mm_bound(n);
    if mm_fl_so > MM_FL_SCR || b > MM_FL_SCR - mm_fl_so || mm_hb_n >= MM_HB_CAP {
        mm_hash_batch();
    }
    let scr = mm_fl_buf();
    let el = mm_enc_in(n, mpt_sl(scr, MM_FL_SCR, mm_fl_so, b), b);
    let so = wadd(mm_fl_so, mm_eo);
    let s = mm_at(n, MM_NB);
    if el < 32 {
        rlp_copy_from(s, MM_NB, 8 * MM_REF, scr, MM_FL_SCR, so, el);
        store64(s + 8 * MM_RL, el);
    } else {
        store8(s + 8 * MM_REF, 0xa0);
        store64(s + 8 * MM_RL, 33);
        let k = mm_hb_n;
        if k >= MM_HB_CAP {
            exit(89);
        }
        store64(mm_hb_s() + 8 * k, wadd(scr, so));
        store64(mm_hb_l() + 8 * k, el);
        store64(mm_hb_d() + 8 * k, s + 8 * MM_REF + 1);
        mm_hb_n = k + 1;
        mm_fl_so = wadd(wadd(so, el), 7) / 8 * 8;
    }
    store64(s + 8 * MM_DIRTY, 0);
    return 0;
}

// Prefetches (prefetcht0) ahead of the flush: stubs mm_pf_build assembles
// and mm_os_init puts in a page of their own, called through mm_pf.
// mm_pf_code + 0 (node n) asks for n's four lines; mm_pf_code + 64 (branch
// n) for the reference line of each of n's children; mm_pf_code + 512 is
// mm_pw_add's walk. A prefetch never faults and writes nothing, so no root
// depends on them; mm_pf_code 0 (not built) skips them.
const MM_PF_NODE = 8;            // mm_flush_run: lines of the node 8 ahead
const MM_PF_KIDS = 4;            // and children of the one 4 ahead
var mm_pf_code: u64;

// The stub at mm_pf_code + off (0, 64 or 512) on a and b.
@trusted("call2 of a stub mm_pf_build assembled (mm_os_init sealed it read+exec): + 0 and + 64 only prefetch (never fault, write nothing); + 512 reads node words of the trie its cursor a (in mm_pw) names, and the cursor's 32-byte key, and writes only the cursor") fn mm_pf(off: u64, a: u64, b: u64) -> u64 {
    if mm_pf_code != 0 && (off == 0 || off == 64 || off == 512) {
        call2(mm_pf_code + off, a, b);
    }
    return 0;
}

// madvise(2) of [at, at + len) with advice adv.
@trusted("madvise(2): 14 (MADV_HUGEPAGE), 22 (MADV_POPULATE_READ) and 23 (MADV_POPULATE_WRITE) of pool pages, and of store/state.tl's tables, slabs and overlay, keep them mapped with their contents (a hint, or the pages faulted in); 10/11 (MADV_DONTFORK/DOFORK) of the pool around forks of workers that never touch the trie (node/import.tl imp_px_start), and of the pool, tables and slabs store/state.tl mapped at its fixed range around forks of processes that read no state (mm_fork_idle), and of the whole private mappings store/state_r3.tl sr3_scan found in /proc/self/maps (start and length as listed) around forks of r3's workers, which never read them (sr3_fork_skip), so they stay mapped in every process that reads them") fn mm_madv(at: u64, len: Len, adv: u64) -> u64 {
    if adv != 10 && adv != 11 && adv != 14 && adv != 22 && adv != 23 {
        exit(81);
    }
    return syscall6(28, at, len, adv, 0, 0, 0);
}

// Around the forks of workers that never touch the trie (node/import.tl
// imp_px_start): on 1 makes the pool MADV_DONTFORK, so the fork copies no
// page table of it and leaves its pages writable in the parent (a fork
// that kept them would make the parent's first write to every pool page
// in state_root a copy-on-write fault); on 0 makes it MADV_DOFORK again.
// The regions mm_fork_add registered (other memory only the committer
// touches, such as node/state_full.tl's capture set) go with it.
var mm_fk_at: [u64; 4];
var mm_fk_len: [Len; 4];
var mm_fk_n: u64;

@total fn mm_fork_add(at: u64, len: u64) -> u64 {
    if mm_fk_n < 4 {
        mm_fk_at[mm_fk_n] = at;
        mm_fk_len[mm_fk_n] = len;
        mm_fk_n = mm_fk_n + 1;
    }
    return 0;
}

fn mm_fork_skip(on: u64) -> u64 {
    let adv = 11;
    if on == 1 {
        adv = 10;
    }
    let i = 0;
    while i < mm_fk_n && i < 4 fuel 4 {
        mm_madv(mm_fk_at[i], mm_fk_len[i], adv);
        i = i + 1;
    }
    if mm_pool == 0 {
        return 0;
    }
    mm_madv(mm_pool, mm_map(), adv);
    return 0;
}

// Around the forks of processes that read no state at all (node/val_harness.tl
// vh_fork_idle): on 1 makes [at, at + len) MADV_DONTFORK, the range
// store/state.tl's st_init mapped the pool, the tables and the slabs in,
// on 0 MADV_DOFORK again; len 0 (no such range) the pool alone, as
// mm_fork_skip. madvise(2) advises every mapping in the range and answers
// ENOMEM for the holes between st_init's 1 GiB-aligned mappings.
fn mm_fork_idle(on: u64, at: u64, len: Len) -> u64 {
    if len == 0 {
        return mm_fork_skip(on);
    }
    let adv = 11;
    if on == 1 {
        adv = 10;
    }
    mm_madv(at, len, adv);
    return 0;
}

// Before a batch of inserts that may allocate up to n bytes: the pool
// pages from the high-water mark to n past it are faulted in by one
// MADV_POPULATE_WRITE, at least MM_POP_MIN at a time, instead of one
// fault for each page that an insert first touches. They stay zero, as
// mm_node expects above mm_hw; a kernel without the advice leaves them
// to fault one by one as before.
const MM_POP_MIN = 2097152;
var mm_popd: u64;      // pool pages below this one are populated

// Path copying, for a process forked with the pool (store/trie_async.tl's
// state root processes): every pool page it had touched is shared with
// the parent (and with siblings forked beside it), so writing a node there
// costs a copy-on-write fault and a 4 KiB copy of its page. mm_cow_mark(),
// called in each such process after the fork, moves allocation past all of
// those pages (mm_cow_lim); mm_ins and mm_del then copy a node below
// mm_cow_lim into a fresh one before they change it (mm_own: the parent's
// pointer is replaced by their result, as for any subtrie they return),
// and a leaf's new value takes a fresh buffer there instead of its old one.
// So such a process never writes a page it shares: only the nodes on the
// paths it changes are copied, each once, into pages populated MM_POP_MIN
// at a time (mm_cow_pop) instead of faulted one by one. The roots are the
// same: a copy has the same words, and the old node is no longer reached.
fn mm_cow_mark() -> u64 {
    if mm_pool == 0 || mm_lim != wadd(mm_pool, mm_map()) {
        return 0;
    }
    let lim = mm_pp;
    if mm_hw > lim {
        lim = mm_hw;
    }
    if mm_popd > lim {
        lim = mm_popd;
    }
    lim = wadd(lim, 4095) / 4096 * 4096;
    if wadd(lim, MM_POP_MIN) > mm_lim {
        return 0;
    }
    // the skipped bytes are a gap (as a parallel build's): compaction
    // counts only the bytes in use
    mm_gap = wadd(mm_gap, wsub(lim, mm_pp));
    mm_pp = lim;
    mm_hw = lim;
    mm_popd = lim;
    mm_cow_pd = lim;
    mm_cow_lim = lim;
    return 0;
}

// Node n, or its fresh copy when n is below mm_cow_lim (see above).
fn mm_own(n: u64) -> u64 {
    if n >= mm_cow_lim {
        return n;
    }
    let s = mm_at(n, MM_NB);
    let sz = mm_nsz(MmKind(load64(s)));
    mm_pp = wadd(mm_pp, 63) / 64 * 64;
    let c = mm_alloc(sz);
    rlp_copy_from(c, sz, 0, s, MM_NB, 0, sz);
    // a value in the old node's own words moves with it
    let cs = mm_at(c, MM_NB);
    if MmKind(load64(cs)) == MmKind.Leaf && load64(cs + 8 * MM_VA) == wadd(n, MM_VIO) {
        store64(cs + 8 * MM_VA, wadd(c, MM_VIO));
    }
    return c;
}

// Path copying's allocations past mm_cow_pd: the pages up to MM_POP_MIN
// past the high-water mark populated by one MADV_POPULATE_WRITE (they stay
// zero, as mm_node expects above mm_hw).
fn mm_cow_pop() -> u64 {
    // mm_prefault (st_sync) may have populated past mm_cow_pd already
    let lo = mm_cow_pd;
    if mm_popd > lo {
        lo = mm_popd;
    }
    let hi = wadd(wadd(mm_hw, MM_POP_MIN), 4095) / 4096 * 4096;
    if hi > mm_lim {
        hi = mm_lim;
    }
    if hi > lo {
        mm_madv(lo, hi - lo, 23);
        lo = hi;
    }
    mm_cow_pd = lo;
    mm_popd = lo;
    return 0;
}

fn mm_prefault(n: u64) -> u64 {
    if mm_pool == 0 || mm_lim != wadd(mm_pool, mm_map()) {
        return 0;
    }
    let want = wadd(mm_hw, n);
    if want <= mm_popd {
        return 0;
    }
    let lo = wadd(mm_hw, 4095) / 4096 * 4096;
    if mm_popd > lo {
        lo = mm_popd;
    }
    let hi = wadd(wadd(want, MM_POP_MIN), 4095) / 4096 * 4096;
    if hi > mm_lim {
        hi = mm_lim;
    }
    if hi <= lo {
        return 0;
    }
    mm_madv(lo, hi - lo, 23);
    mm_popd = hi;
    return 0;
}

// The prefetch stubs, assembled into a fresh page (mm_os_init seals a
// copy of it read+exec as mm_pf_code); also maps mm_pw's cursors.
//   + 0: prefetcht0 [rdi], [rdi+64], [rdi+128], [rdi+192]; ret
//   + 64: 16 times: mov rax, [rdi + 8 (MM_CH + i)]; prefetcht0 [rax + 8 MM_RL];
//         ret
//   + 512 (cursor c, steps s): mm_pw_add's walk, s times:
//     n = [c]; if n == 0: done; d = [c + 8]
//     branch: if d >= 64: n = 0, else nib = nibble d of key [c + 16],
//             n = [n + 8 (MM_CH + nib)], d += 1
//     extension: d += [n + 8 MM_PL]; n = [n + 8 MM_XC]
//     leaf: prefetcht0 [[n + 8 MM_PA]] (its path); n = 0
//     [c] = n; [c + 8] = d; if n != 0: prefetcht0 n's four lines
//   (it reads only node words and the key, and writes only the cursor)
@span(return, 4096) fn mm_pf_build() -> u64 {
    let img = mpt_block(4096, 1);
    if mm_pw == 0 {
        mm_pw = mpt_block(4096, 1);
    }
    store64(img + 0, 0x0f404f180f0f180f);
    store64(img + 8, 0x180f000000808f18);
    store64(img + 16, 0x0000c3000000c08f);
    store64(img + 64, 0x0f00000068878b48);
    store64(img + 72, 0x0070878b48104818);
    store64(img + 80, 0x8b481048180f0000);
    store64(img + 88, 0x48180f0000007887);
    store64(img + 96, 0x00000080878b4810);
    store64(img + 104, 0x88878b481048180f);
    store64(img + 112, 0x481048180f000000);
    store64(img + 120, 0x180f00000090878b);
    store64(img + 128, 0x000098878b481048);
    store64(img + 136, 0x878b481048180f00);
    store64(img + 144, 0x1048180f000000a0);
    store64(img + 152, 0x0f000000a8878b48);
    store64(img + 160, 0x00b0878b48104818);
    store64(img + 168, 0x8b481048180f0000);
    store64(img + 176, 0x48180f000000b887);
    store64(img + 184, 0x000000c0878b4810);
    store64(img + 192, 0xc8878b481048180f);
    store64(img + 200, 0x481048180f000000);
    store64(img + 208, 0x180f000000d0878b);
    store64(img + 216, 0x0000d8878b481048);
    store64(img + 224, 0x878b481048180f00);
    store64(img + 232, 0x1048180f000000e0);
    store64(img + 240, 0x00000000000000c3);
    store64(img + 512, 0x000083840ff68548);
    store64(img + 520, 0x74c08548078b4800);
    store64(img + 528, 0x08578b48088b487b);
    store64(img + 536, 0x83482c7503f98348);
    store64(img + 544, 0x10478b4c3d7340fa);
    store64(img + 552, 0x0f47e9d149d18949);
    store64(img + 560, 0x047501c2f60814b6);
    store64(img + 568, 0x0fe2834104eac141);
    store64(img + 576, 0xc2ff4868d0448b4a);
    store64(img + 584, 0x0a7502f9834819eb);
    store64(img + 592, 0x60408b4840500348);
    store64(img + 600, 0x180f48408b4809eb);
    store64(img + 608, 0x8948078948c03108);
    store64(img + 616, 0x0f1d74c085480857);
    store64(img + 624, 0x180f4048180f0818);
    store64(img + 632, 0x88180f0000008088);
    store64(img + 640, 0xe9ceff48000000c0);
    store64(img + 648, 0x000000c3ffffff74);
    return img;
}

// Prefetch node n's lines.
fn mm_pf_node(n: u64) -> u64 {
    mm_pf(0, n, 0);
    return 0;
}

// Prefetch walks ahead of a run of inserts in key order (store/state.tl
// st_sync): mm_pw_add(root, key) starts a cursor for an insert that comes
// MM_PW_D - 1 inserts later. It walks MM_PW_HOT levels at once (the top
// of the trie, which the inserts before it keep in the cache) and then,
// at every later mm_pw_add, each live cursor goes one level deeper and
// prefetches the node it reached, whose line the prefetch one call before
// brought in. A cursor reads only node words (child, path length and
// address), skips extension paths without comparing them, and a cursor an
// insert made stale still walks nodes, since no node is freed during a
// run: the walk changes nothing, so no root depends on it. key is the
// 32-byte key (two nibbles a byte); mm_pw 0 (not built) skips it all.
const MM_PW_D = 4;               // cursors (a power of two)
const MM_PW_HOT = 2;             // levels a new cursor walks at once (3 measured 10% slower)
var mm_pw: u64;                  // MM_PW_D cursors: node, nibble depth, key
var mm_pw_i: u64;

fn mm_pw_reset() -> u64 {
    if mm_pw == 0 {
        return 0;
    }
    let j = 0;
    while j < MM_PW_D fuel MM_PW_D {
        store64(mm_pw + 24 * j, 0);
        j = j + 1;
    }
    mm_pw_i = 0;
    return 0;
}

// The walk is the stub at mm_pf_code + 512 (mm_pf_build).
fn mm_pw_add(root: u64, key: u64) -> u64 {
    if mm_pw == 0 {
        return 0;
    }
    let j = 0;
    while j < MM_PW_D fuel MM_PW_D {
        mm_pf(512, mm_pw + 24 * j, 1);
        j = j + 1;
    }
    if mm_pw == 0 {
        return 0;
    }
    let i = mm_pw_i & (MM_PW_D - 1);
    let c = mm_pw + 24 * i;
    store64(c, root);
    store64(c + 8, 0);
    store64(c + 16, key);
    mm_pf(512, c, MM_PW_HOT);
    mm_pw_i = (i + 1) & (MM_PW_D - 1);
    return 0;
}

fn mm_pf_kids(n: u64) -> u64 {
    if mm_pf_code != 0 && mm_w(n, 0) == MmKind.Branch {
        mm_pf(64, n, 0);
    }
    return 0;
}

fn mm_flush_run() -> u64 {
    // the leaves mm_col encoded
    mm_hash_batch();
    if mm_fl_over == 1 {
        // too many: the recursion (every collected node but the leaves,
        // hashed above, is still dirty)
        let save = mpt_sp;
        let e = mpt_alloc(64);
        let r = 0;
        let rts = mm_fl_rts();
        while r < mm_fl_nr && r < MM_FL_ROOTS fuel MM_FL_ROOTS {
            mm_ref_r(MM_REC, e, 64, 0, load64(rts + 8 * r));
            r = r + 1;
        }
        mpt_sp = save;
        mm_flush_begin();
        return 0;
    }
    let nodes = mm_fl_nodes();
    let hts = mm_fl_hts();
    let srt = mm_fl_srt();
    // counting sort by height
    let h = 0;
    let acc = 0;
    while h <= mm_fl_maxh && h < MM_FL_H fuel MM_FL_H {
        let c = mm_fl_cnt[h];
        mm_fl_cnt[h] = acc;
        acc = wadd(acc, c);
        h = h + 1;
    }
    let i = 0;
    while i < mm_fl_n && i < MM_FL_CAP fuel MM_FL_CAP {
        let ht = load8(hts + i);
        let at = mm_fl_cnt[ht];
        if at >= MM_FL_CAP {
            exit(89);
        }
        store64(srt + 8 * at, load64(nodes + 8 * i));
        mm_fl_cnt[ht] = at + 1;
        i = i + 1;
    }
    // height by height: encode into the batch scratch, hash, mark clean
    let lo = 0;
    h = 0;
    while h <= mm_fl_maxh && h < MM_FL_H fuel MM_FL_H {
        let hi = mm_fl_cnt[h];
        if hi > MM_FL_CAP {
            exit(89);
        }
        let j = lo;
        while j < hi fuel MM_FL_CAP {
            if j + MM_PF_NODE < hi {
                mm_pf_node(load64(srt + 8 * (j + MM_PF_NODE)));
            }
            if j + MM_PF_KIDS < hi {
                mm_pf_kids(load64(srt + 8 * (j + MM_PF_KIDS)));
            }
            mm_fl_queue(load64(srt + 8 * j));
            j = j + 1;
        }
        mm_hash_batch();
        lo = hi;
        h = h + 1;
    }
    mm_flush_begin();
    return 0;
}

// The root hash of the trie at node n into out[0..32) from its cached
// reference (n flushed: not dirty).
@span(out, 32) fn mm_root_of(n: u64, out: u64) -> u64 {
    if n == 0 {
        store8(out, 0x80);
        st_keccak256(out, 1, out);
        return 0;
    }
    let s = mm_at(n, MM_NB);
    let rl = load64(s + 8 * MM_RL);
    if rl == 33 {
        rlp_copy_from(out, 32, 0, s, MM_NB, 8 * MM_REF + 1, 32);
        return 0;
    }
    st_keccak256(mpt_sl(s, MM_NB, 8 * MM_REF, rl), rl, out);
    return 0;
}


// --- prefetched descents ------------------------------------------------------
// mm_pfw_add(root, key32) queues a descent of trie root along the 64 nibbles
// of the 32-byte key key32 (up to MM_PFW at once; more are dropped; the
// key is copied) and mm_pfw_go() walks them together, a level at a time:
// each round reads every walk's node (asked for in the previous round) and
// asks for the child its key's nibble names, so the cache misses of up to
// MM_PFW paths overlap instead of coming one after another when the
// inserts reach them. Read only (extensions are skipped by length, not
// compared): the tries and their roots never depend on it; mm_pf_code 0
// skips it.
const MM_PFW = 16;
var mm_pfw_n: [u64; 16];         // a walk's node (0: done)
var mm_pfw_k: [u64; 64];         // its key, four words a walk
var mm_pfw_d: [u64; 16];         // its depth in nibbles
@capacity(MM_PFW, drop) var mm_pfwn: u64;

@span(key32, 32) fn mm_pfw_add(root: u64, key32: u64) -> u64 {
    if root == 0 || mm_pf_code == 0 {
        return 0;
    }
    let c = mm_pfwn;
    if c < MM_PFW {
        mm_pfw_n[c] = root;
        mm_pfw_k[4 * c] = load64(key32);
        mm_pfw_k[4 * c + 1] = load64(key32 + 8);
        mm_pfw_k[4 * c + 2] = load64(key32 + 16);
        mm_pfw_k[4 * c + 3] = load64(key32 + 24);
        mm_pfw_d[c] = 0;
        mm_pfwn = c + 1;
        mm_pf(0, root, 0);
    }
    return 0;
}

fn mm_pfw_go() -> u64 {
    let more = 1;
    let lvl = 0;
    while more == 1 && lvl < 66 fuel 66 {
        more = 0;
        let c = 0;
        while c < mm_pfwn && c < MM_PFW fuel MM_PFW {
            let n = mm_pfw_n[c];
            if n != 0 {
                let s = mm_at(n, MM_NB);
                let t = MmKind(load64(s));
                let d = mm_pfw_d[c];
                let ch = 0;
                if t == MmKind.Ext {
                    d = wadd(d, load64(s + 8 * MM_PL));
                    ch = load64(s + 8 * MM_XC);
                } else if t == MmKind.Branch && d < 64 {
                    // byte d / 2 of the key: word d / 16, little-endian
                    let b = (mm_pfw_k[4 * c + d / 16] >> (8 * ((d / 2) % 8))) & 255;
                    if d % 2 == 0 {
                        b = b >> 4;
                    }
                    ch = load64(s + 8 * (MM_CH + (b & 15)));
                    d = d + 1;
                }
                mm_pfw_n[c] = ch;
                mm_pfw_d[c] = d;
                if ch != 0 {
                    mm_pf(0, ch, 0);
                    more = 1;
                }
            }
            c = c + 1;
        }
        lvl = lvl + 1;
    }
    mm_pfwn = 0;
    return 0;
}

unitless mm_root_node "the trie's root node id in the pool, not a hash";
unitless mm_fl_roots "the base of the flush list of added root node ids (8 bytes each), not a root";
unitless mm_hb_len "the base of the hash batch's array of input lengths (keccak256_many), not a length";
unitless mm_flush_add.root "a trie node id to flush, not a hash";
unitless mm_pw_add.root "a trie node id the prefetch walk starts at, not a hash";
unitless mm_pfw_add.root "a trie node id the prefetch walk starts at, not a hash";
unitless mm_leaf.len "a length, kept u64: callers pass it constants, which the inliner binds only to a parameter spelled u64 (gen.tl il_pu64), so a unit would change the node code";
unitless mm_pf.off "an offset, kept u64: callers pass it constants, which the inliner binds only to a parameter spelled u64 (gen.tl il_pu64), so a unit would change the node code";
unitless mm_fork_add.len "a length, kept u64: callers pass it constants, which the inliner binds only to a parameter spelled u64 (gen.tl il_pu64), so a unit would change the node code";
