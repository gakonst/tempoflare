// Sparse Merkle Patricia trie over witness nodes, for
// the stateless state root: trie nodes arrive as RLP (vector W lines from
// eth_getProof at the parent block) into a content-addressed table; a trie
// is a node id whose unresolved children are hash nodes, resolved from the
// table on demand. put / del are functional (new nodes along the path, the
// rest shared), del collapses a branch left with one child (which needs
// that child's node in the witness), and wt_root rehashes only new nodes:
// a node decoded from hash H keeps H as its reference.
// Prefix wt_. Needs keccak256(src, n, dst), rt_alloc, mem_copy, mem_eq,
// rlp.tl's decoder (rlp_hdr) and span writers (rlp_put_*_s).
//
// Checked (no @legacy): every byte the trie reads or writes lies in one of
// three blocks wt_init allocates once (span globals: the per-block data
// wt_data, the encoding scratch wt_scr, the witness table's bytes wt_tdata);
// a node's stored address is turned back into a span by wt_mem, which halts
// unless the bytes lie inside one of them. The walks (get, put, del, the
// decoder and the encoder) carry a @rec(WT_REC) depth: a 64-nibble key's
// path has at most 130 nodes, so WT_REC halts only on a corrupt trie.

@deterministic;

const WT_MAXN = 4194304;      // nodes per block
const WT_DATA = 268435456;    // per-block bytes (paths, values, child arrays)
const WT_TCAP = 4194304;      // witness table slots (power of two)
const WT_TMASK = 4194303;
const WT_THALF = 2097152;     // the table stays at most half full
const WT_TDATA = 1073741824;  // witness node bytes, kept across blocks
const WT_TDMAX = 1073741784;  // WT_TDATA - 40: a node's hash, bytes and padding fit below it
const WT_SCR = 16777216;      // encoding scratch
const WT_REC = 512;           // depth budget of the recursive walks
const WT_ENCN = 1300;         // a node's RLP (wt_enc's output)
const WT_PAYN = 1200;         // its payload
const WT_HALT = 91;           // a corrupt trie (a nibble above 15, a path past its key, too deep)

enum WtKind {
    Empty,
    Leaf,
    Ext,
    Branch,
    Hash,
}

var wt_ready: u64;
@capacity(WT_MAXN, fatal) var wn_n: u64;
var wn_kind: [u8; WT_MAXN];
var wn_a: [u64; WT_MAXN];     // leaf/ext: path (one nibble per byte); branch: 16 child ids; hash: 32 bytes
var wn_b: [u64; WT_MAXN];     // leaf/ext: path length
var wn_c: [u64; WT_MAXN];     // leaf/branch: value; ext: child id
var wn_d: [u64; WT_MAXN];     // leaf/branch: value length
var wn_h: [u64; WT_MAXN];     // the node's hash when known (decoded from a hash node), else 0
var wt_data: u64;             // WT_DATA bytes
var wt_dp: u64;               // bytes of wt_data in use this block
var wt_scr: u64;              // WT_SCR bytes
var wt_sp: u64;               // bytes of wt_scr in use
var wt_tkey: [u64; WT_TCAP];  // per slot: address of the 32-byte hash, 0 = free
var wt_tval: [u64; WT_TCAP];  // per slot: rlp address
var wt_tlen: [u64; WT_TCAP];  // per slot: rlp length
var wt_tdata: u64;            // WT_TDATA bytes
var wt_tdo: u64;              // bytes of wt_tdata in use
@capacity(WT_THALF, fatal) var wt_tn: u64;   // witness table entries
var wt_missing: u64;          // a needed node was not in the witness
var wt_empty_root: u64;       // 32: keccak(0x80)
unitless wt_empty_root "the address of keccak(0x80), the empty root of every trie, state and storage alike";
const WT_NEEDS = 256;         // missing collapse siblings kept per block
const WT_NEEDB = 16384;       // WT_NEEDS x 64 nibbles
var wt_need: u64;             // WT_NEEDB: paths of the missing collapse siblings
var wt_need_l: [u64; WT_NEEDS];   // their path lengths
var wt_need_t: [u64; WT_NEEDS];   // a tag the caller sets (state_store: account index * 2 + storage)
var wt_need_len: Len;         // the last one's path length (at wt_need + 64 * (wt_need_n - 1))
@capacity(WT_NEEDS, trusted) var wt_need_n: u64;           // missing collapse siblings this block (may exceed WT_NEEDS) // trusted: counts misses past WT_NEEDS on purpose; only the first WT_NEEDS get a slot, guarded at the store
var wt_debug: u64;
var wt_gv: u64;               // wt_get result value
var wt_gvl: u64;

fn wt_init() -> u64 {
    if wt_ready == 1 {
        return 0;
    }
    wt_data = rt_alloc(WT_DATA);
    wt_scr = rt_alloc(WT_SCR);
    wt_tdata = rt_alloc(WT_TDATA);
    wt_tdo = 0;
    wt_need = rt_alloc(WT_NEEDB);
    wt_empty_root = rt_alloc(32);
    let er = wt_emptyp();
    store8(er, 0x80);
    keccak256(er, 1, er);
    wt_ready = 1;
    wt_reset();
    return 0;
}

// Drops every node (a new block); the witness table stays.
@total fn wt_reset() -> u64 {
    wn_n = 1;                 // node 0 = the empty trie
    wn_kind[0] = WtKind.Empty;
    wn_h[0] = 0;
    wt_dp = 0;
    wt_sp = 0;
    wt_missing = 0;
    wt_need_n = 0;
    return 0;
}

// The blocks wt_init allocates (each global's only assignment; halts before it).
@halts("unreviewed") @span(return, WT_DATA) fn wt_datap() -> u64 {
    if wt_data == 0 {
        exit(81);
    }
    return wt_data;
}

@halts("unreviewed") @span(return, WT_SCR) fn wt_scrp() -> u64 {
    if wt_scr == 0 {
        exit(82);
    }
    return wt_scr;
}

@halts("unreviewed") @span(return, WT_TDATA) fn wt_tdatap() -> u64 {
    if wt_tdata == 0 {
        exit(85);
    }
    return wt_tdata;
}

@halts("unreviewed") @span(return, 32) fn wt_emptyp() -> u64 {
    if wt_empty_root == 0 {
        exit(81);
    }
    return wt_empty_root;
}

@halts("unreviewed") @span(return, WT_NEEDB) fn wt_needp() -> u64 {
    if wt_need == 0 {
        exit(81);
    }
    return wt_need;
}

// The k bytes at p, an address inside the witness table's bytes or this
// block's data, as a span; halts unless all k lie inside one of them. No
// bytes (an empty value, whose address may be 0) are any address.
@span(return, k) fn wt_mem(p: u64, k: u64) -> u64 {
    if k == 0 {
        return mem_sl(wt_datap(), WT_DATA, 0, k);
    }
    let t = wsub(p, wt_tdata);
    if wt_tdata != 0 && t < WT_TDATA {
        return mem_sl(wt_tdatap(), WT_TDATA, t, k);
    }
    return mem_sl(wt_datap(), WT_DATA, wsub(p, wt_data), k);
}

@span(return, n) fn wt_alloc(n: u64) -> u64 {
    let p = wt_dp;
    if n > WT_DATA || p > WT_DATA {
        exit(81);
    }
    let r = ((n + 7) / 8) * 8;
    if r > WT_DATA - p {
        exit(81);
    }
    wt_dp = p + r;
    return mem_sl(wt_datap(), WT_DATA, p, n);
}

@span(return, n) fn wt_salloc(n: u64) -> u64 {
    let p = wt_sp;
    if n > WT_SCR || p > WT_SCR {
        exit(82);
    }
    let r = ((n + 7) / 8) * 8;
    if r > WT_SCR - p {
        exit(82);
    }
    wt_sp = p + r;
    return mem_sl(wt_scrp(), WT_SCR, p, n);
}

// A copy of the n bytes at src (one spare byte after them).
fn wt_dup(src: u64, n: u64) -> u64 {
    if n >= WT_DATA {
        exit(81);
    }
    let p = wt_alloc(n + 1);
    mem_copy(p, src, n);
    return p;
}

@pre(k <= 255) fn wt_node(k: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
    if wn_n >= WT_MAXN {
        exit(83);
    }
    let i = wn_n;
    wn_kind[i] = k;
    wn_a[i] = a;
    wn_b[i] = b;
    wn_c[i] = c;
    wn_d[i] = d;
    wn_h[i] = 0;
    wn_n = i + 1;
    return i;
}

// Child nib of a branch's 16-id array.
@halts("unreviewed") @span(ch, 128) fn wt_chld(ch: u64, nib: u64) -> u64 {
    if nib > 15 {
        exit(WT_HALT);
    }
    return load64(ch + 8 * nib);
}

@halts("unreviewed") @span(ch, 128) fn wt_chst(ch: u64, nib: u64, v: u64) -> u64 {
    if nib > 15 {
        exit(WT_HALT);
    }
    store64(ch + 8 * nib, v);
    return 0;
}

// Nibble i of the n-nibble path at p.
@halts("unreviewed") @span(p, n) fn wt_nib(p: u64, n: u64, i: u64) -> u64 {
    if i >= n {
        exit(WT_HALT);
    }
    return load8(p + i);
}

// ---- witness table ----

@span(h32, 32) fn wt_slot(h32: u64) -> u64 {
    let s = load64(h32) & WT_TMASK;
    let it = 0;
    while it < WT_TCAP fuel WT_TCAP {
        let k = wt_tkey[s];
        if k == 0 {
            return s;
        }
        if mem_eq(wt_mem(k, 32), h32, 32) == 1 {
            return s;
        }
        s = (s + 1) & WT_TMASK;
        it = it + 1;
    }
    exit(84);
    return 0;
}

// Adds an RLP trie node (n bytes at p) to the table under its keccak.
fn wt_add(p: u64, n: u64) -> u64 {
    wt_init();
    let o = wt_tdo;
    if n > WT_TDMAX {
        exit(85);
    }
    let lim = WT_TDMAX - n;
    if o > lim || o > WT_TDMAX {
        exit(85);
    }
    let h = mem_sl(wt_tdatap(), WT_TDATA, o, 32);
    keccak256(p, n, h);
    let s = wt_slot(h);
    if s >= WT_TCAP {
        exit(84);
    }
    if wt_tkey[s] != 0 {
        return h;
    }
    if wt_tn >= WT_THALF {
        exit(86);
    }
    let d = mem_sl(wt_tdatap(), WT_TDATA, o + 32, n);
    mem_copy(d, p, n);
    wt_tkey[s] = h;
    wt_tval[s] = d;
    wt_tlen[s] = n;
    wt_tdo = o + ((n + 39) / 8) * 8;
    wt_tn = wt_tn + 1;
    return h;
}

// ---- RLP ----

var wt_ip: u64;   // rlp item payload start
var wt_il: u64;   // payload length
var wt_ilist: u64; // 1 when the item is a list

// Parses the item at p (bounded by end; rlp.tl's strict decoder, halting on
// a malformed item); returns the address past it.
fn wt_item(p: u64, end: u64) -> u64 {
    if rlp_hdr(p, end) != 0 {
        exit(88);
    }
    wt_ip = rd_off;
    wt_il = rd_len;
    wt_ilist = rd_list;
    return rd_end;
}

// The n <= 8 big-endian bytes at p.
@untrusted @span(p, n) fn wt_be(p: u64, n: u64) -> u64 {
    if n > 8 {
        exit(WT_HALT);
    }
    let v = 0;
    let i = 0;
    while i < n fuel 8 {
        v = (v << 8) | load8(p + i);
        i = i + 1;
    }
    return v;
}

// ---- decoding nodes ----

// A child reference item (wt_ip/wt_il/wt_ilist set) to a node id.
@rec(WT_REC) fn wt_child(d: u64) -> u64 {
    let il = wt_il;
    if wt_ilist == 1 {
        if d == 0 || il > WT_TDATA {
            exit(87);
        }
        let hl = wt_hl(il);
        return wt_decode(d - 1, wsub(wt_ip, hl), hl + il);
    }
    if il == 0 {
        return 0;
    }
    if il == 32 {
        let h = wt_alloc(32);
        mem_copy(h, wt_ip, 32);
        return wt_node(WtKind.Hash, h, 0, 0, 0);
    }
    exit(87);
    return 0;
}

// Header length of a list whose payload is n bytes.
@total fn wt_hl(n: u64) -> u64 {
    if n < 56 {
        return 1;
    }
    // a u64 has at most 8 bytes: t reaches 0 by k = 9
    let k = 1;
    let t = n;
    while k < 10 && t > 0 fuel 9 {
        k = k + 1;
        t = t / 256;
    }
    return k;
}

// Decodes the RLP node (n bytes at p) into a node id.
@rec(WT_REC) fn wt_decode(d: u64, p: u64, n: u64) -> u64 {
    wt_item(p, wadd(p, n));
    if wt_ilist == 0 || d == 0 {
        exit(88);
    }
    let q = wt_ip;
    let qend = wadd(wt_ip, wt_il);
    // count items
    let cnt = 0;
    let r = q;
    while r < qend && cnt < 32 fuel 32 {
        r = wt_item(r, qend);
        cnt = cnt + 1;
    }
    if cnt == 17 {
        let ch = wt_alloc(128);
        let k = 0;
        r = q;
        while k < 16 fuel 16 {
            let nx = wt_item(r, qend);
            store64(ch + 8 * k, wt_child(d - 1));
            r = nx;
            k = k + 1;
        }
        wt_item(r, qend);
        let v = 0;
        let vl = wt_il;
        if vl > 0 {
            v = wt_alloc(vl);
            mem_copy(v, wt_ip, vl);
        }
        return wt_node(WtKind.Branch, ch, 0, v, vl);
    }
    if cnt != 2 {
        exit(89);
    }
    let nx = wt_item(q, qend);
    let hpl = wt_il;
    if hpl == 0 || hpl > 64 {
        exit(89);
    }
    let hp = wt_mem(wt_ip, hpl);
    let f = load8(hp) >> 4;
    let odd = f & 1;
    let leaf = f >> 1;
    let pl = (hpl - 1) * 2 + odd;
    let pn = pl + 1;
    let path = wt_alloc(pn);
    if odd == 1 {
        store8(path, load8(hp) & 15);
    }
    let j = 1;
    while j < hpl fuel 64 {
        let b = load8(hp + j);
        let i = 2 * j + odd - 2;
        let i1 = i + 1;
        if i >= pn || i1 >= pn {
            exit(89);
        }
        mem_st8(path, pn, i, b >> 4);
        mem_st8(path, pn, i1, b & 15);
        j = j + 1;
    }
    wt_item(nx, qend);
    if leaf == 1 {
        return wt_node(WtKind.Leaf, path, pl, wt_dup(wt_ip, wt_il), wt_il);
    }
    let c = wt_child(d - 1);
    return wt_node(WtKind.Ext, path, pl, c, 0);
}

// A hash node's id resolved to its decoded node (from the witness table),
// or the id itself (other kinds, or wt_missing set when not in the table).
fn wt_resolve(id: u64) -> u64 {
    if id >= WT_MAXN {
        exit(83);
    }
    if wn_kind[id] != WtKind.Hash {
        return id;
    }
    let h = wt_mem(wn_a[id], 32);
    let s = wt_slot(h);
    if s >= WT_TCAP {
        exit(84);
    }
    let key = wt_tkey[s];
    if key == 0 {
        wt_missing = wadd(wt_missing, 1);
        if wt_debug == 1 {
            put('?');
            let z = 0;
            while z < 8 fuel 8 {
                put_num(load8(h + z));
                put('.');
                z = z + 1;
            }
            put('\n');
        }
        return id;
    }
    let dn = wt_decode(WT_REC, wt_tval[s], wt_tlen[s]);
    if dn >= WT_MAXN {
        exit(83);
    }
    wn_h[dn] = key;
    return dn;
}

// A trie by its root hash (the empty root gives node 0).
@span(root32, 32) fn wt_trie(root32: u64) -> u64 {
    wt_init();
    if mem_eq(root32, wt_emptyp(), 32) == 1 {
        return 0;
    }
    let h = wt_alloc(32);
    mem_copy(h, root32, 32);
    return wt_node(WtKind.Hash, h, 0, 0, 0);
}

// ---- lookup ----
unitless wt_trie.root32 "the address of any trie's 32-byte root: the state trie's or an account's storage trie's";

// Value at key (kl nibbles at key, from pos): 1 found (wt_gv, wt_gvl),
// 0 absent, 2 a node on the path is missing from the witness.
@span(key, kl) @pre(kl <= 64) fn wt_get(id: u64, key: u64, kl: u64, pos: u64) -> u64 {
    return wt_get_d(WT_REC, id, key, kl, pos);
}

@span(key, kl) @rec(WT_REC) @pre(kl <= 64) fn wt_get_d(d: u64, id: u64, key: u64, kl: u64, pos: u64) -> u64 {
    let n = wt_resolve(id);
    if n >= WT_MAXN || pos > kl || d == 0 {
        exit(WT_HALT);
    }
    let k = WtKind(wn_kind[n]);
    if k == WtKind.Empty {
        return 0;
    }
    if k == WtKind.Hash {
        return 2;
    }
    let rest = kl - pos;
    if k == WtKind.Leaf {
        if wn_b[n] == rest && mem_eq(wt_mem(wn_a[n], rest), mem_sl(key, kl, pos, rest), rest) == 1 {
            wt_gv = wn_c[n];
            wt_gvl = wn_d[n];
            return 1;
        }
        return 0;
    }
    if k == WtKind.Ext {
        let pl = wn_b[n];
        if pl > rest || mem_eq(wt_mem(wn_a[n], pl), mem_sl(key, kl, pos, pl), pl) == 0 {
            return 0;
        }
        return wt_get_d(d - 1, wn_c[n], key, kl, pos + pl);
    }
    if pos >= kl {
        if wn_d[n] == 0 {
            return 0;
        }
        wt_gv = wn_c[n];
        wt_gvl = wn_d[n];
        return 1;
    }
    return wt_get_d(d - 1, wt_chld(wt_mem(wn_a[n], 128), wt_nib(key, kl, pos)), key, kl, pos + 1);
}

// ---- update ----

fn wt_leaf(path: u64, pl: u64, v: u64, vl: u64) -> u64 {
    let vv = wt_dup(v, vl);
    return wt_node(WtKind.Leaf, wt_dup(path, pl), pl, vv, vl);
}

// Two nibble paths' common prefix length; b is the rest of a 64-nibble key.
@total @span(a, al, b, bl) @pre(bl <= 64) fn wt_common(a: u64, al: u64, b: u64, bl: u64) -> u64 {
    let i = 0;
    while i < al && i < bl fuel 128 {
        if load8(a + i) != load8(b + i) {
            return i;
        }
        i = i + 1;
    }
    return i;
}

fn wt_branch0() -> u64 {
    let ch = wt_alloc(128);
    let k = 0;
    while k < 16 fuel 16 {
        store64(ch + 8 * k, 0);
        k = k + 1;
    }
    return wt_node(WtKind.Branch, ch, 0, 0, 0);
}

// The ext over path (pl nibbles) to child c, merged with c when c is a leaf
// or an extension (resolving a hash child from the witness).
fn wt_mkext(path: u64, pl: u64, c: u64) -> u64 {
    if pl == 0 {
        return c;
    }
    let r = wt_resolve(c);
    if r >= WT_MAXN {
        exit(83);
    }
    let k = WtKind(wn_kind[r]);
    if k == WtKind.Leaf || k == WtKind.Ext {
        let rl = wn_b[r];
        if pl >= WT_DATA || rl >= WT_DATA {
            exit(81);
        }
        let tot = pl + rl + 1;
        let np = wt_alloc(tot);
        mem_copy(np, path, pl);
        mem_copy(mem_sl(np, tot, pl, rl), wn_a[r], rl);
        return wt_node(k, np, pl + rl, wn_c[r], wn_d[r]);
    }
    return wt_node(WtKind.Ext, wt_dup(path, pl), pl, c, 0);
}

// Sets key (kl nibbles at key, from pos) to the vl bytes at v; returns the
// new node id.
@span(key, kl) @pre(kl <= 64) fn wt_put(id: u64, key: u64, kl: u64, pos: u64, v: u64, vl: u64) -> u64 {
    return wt_put_d(WT_REC, id, key, kl, pos, v, vl);
}

@span(key, kl) @rec(WT_REC) @pre(kl <= 64) fn wt_put_d(d: u64, id: u64, key: u64, kl: u64, pos: u64, v: u64, vl: u64) -> u64 {
    let n = wt_resolve(id);
    if n >= WT_MAXN || pos > kl || d == 0 {
        exit(WT_HALT);
    }
    let rest = kl - pos;
    let k = WtKind(wn_kind[n]);
    if k == WtKind.Empty {
        return wt_leaf(mem_sl(key, kl, pos, rest), rest, v, vl);
    }
    if k == WtKind.Hash {
        return id;
    }
    if k == WtKind.Branch {
        let ch = wt_alloc(128);
        mem_copy(ch, wn_a[n], 128);
        if pos >= kl {
            return wt_node(WtKind.Branch, ch, 0, wt_dup(v, vl), vl);
        }
        let nib = wt_nib(key, kl, pos);
        wt_chst(ch, nib, wt_put_d(d - 1, wt_chld(ch, nib), key, kl, pos + 1, v, vl));
        return wt_node(WtKind.Branch, ch, 0, wn_c[n], wn_d[n]);
    }
    let path = wn_a[n];
    let pl = wn_b[n];
    if pl > 64 {
        exit(WT_HALT);
    }
    let ps = wt_mem(path, pl);
    let c = wt_common(ps, pl, mem_sl(key, kl, pos, rest), rest);
    if c > pl || c > rest {
        exit(WT_HALT);
    }
    if k == WtKind.Leaf && c == pl && c == rest {
        return wt_leaf(ps, pl, v, vl);
    }
    if k == WtKind.Ext && c == pl {
        return wt_node(WtKind.Ext, path, pl, wt_put_d(d - 1, wn_c[n], key, kl, pos + pl, v, vl), 0);
    }
    // split at c: a branch with the old node's rest and the new leaf
    let b = wt_branch0();
    if b >= WT_MAXN {
        exit(83);
    }
    let bch = wt_mem(wn_a[b], 128);
    let c1 = c + 1;
    if c >= pl {
        // a leaf whose path ends here: its value moves to the branch
        wn_c[b] = wn_c[n];
        wn_d[b] = wn_d[n];
    } else {
        if c1 > pl {
            exit(WT_HALT);
        }
        let tl = pl - c1;
        let nib = wt_nib(ps, pl, c);
        if k == WtKind.Leaf {
            wt_chst(bch, nib, wt_leaf(mem_sl(ps, pl, c1, tl), tl, wn_c[n], wn_d[n]));
        } else if tl == 0 {
            wt_chst(bch, nib, wn_c[n]);
        } else {
            wt_chst(bch, nib, wt_node(WtKind.Ext, wt_dup(mem_sl(ps, pl, c1, tl), tl), tl, wn_c[n], 0));
        }
    }
    if c >= rest {
        wn_c[b] = wt_dup(v, vl);
        wn_d[b] = vl;
    } else {
        if c1 > rest {
            exit(WT_HALT);
        }
        let tk = rest - c1;
        wt_chst(bch, wt_nib(key, kl, pos + c), wt_leaf(mem_sl(key, kl, pos + c1, tk), tk, v, vl));
    }
    if c == 0 {
        return b;
    }
    return wt_node(WtKind.Ext, wt_dup(path, c), c, b, 0);
}

// Deletes key; returns the new node id (0 for an empty trie).
@span(key, kl) @pre(kl <= 64) fn wt_del(id: u64, key: u64, kl: u64, pos: u64) -> u64 {
    return wt_del_d(WT_REC, id, key, kl, pos);
}

@span(key, kl) @rec(WT_REC) @pre(kl <= 64) fn wt_del_d(d: u64, id: u64, key: u64, kl: u64, pos: u64) -> u64 {
    let n = wt_resolve(id);
    if n >= WT_MAXN || pos > kl || d == 0 {
        exit(WT_HALT);
    }
    let k = WtKind(wn_kind[n]);
    if k == WtKind.Empty || k == WtKind.Hash {
        return id;
    }
    let rest = kl - pos;
    if k == WtKind.Leaf {
        if wn_b[n] == rest && mem_eq(wt_mem(wn_a[n], rest), mem_sl(key, kl, pos, rest), rest) == 1 {
            return 0;
        }
        return n;
    }
    if k == WtKind.Ext {
        let pl = wn_b[n];
        if pl > rest || mem_eq(wt_mem(wn_a[n], pl), mem_sl(key, kl, pos, pl), pl) == 0 {
            return n;
        }
        let nc = wt_del_d(d - 1, wn_c[n], key, kl, pos + pl);
        if nc == wn_c[n] {
            return n;
        }
        if nc == 0 {
            return 0;
        }
        return wt_mkext(wn_a[n], pl, nc);
    }
    let ch = wt_alloc(128);
    mem_copy(ch, wn_a[n], 128);
    let vv = wn_c[n];
    let vl = wn_d[n];
    if pos >= kl {
        if vl == 0 {
            return n;
        }
        vv = 0;
        vl = 0;
    } else {
        let nib = wt_nib(key, kl, pos);
        let old = wt_chld(ch, nib);
        let nc = wt_del_d(d - 1, old, key, kl, pos + 1);
        if nc == old {
            return n;
        }
        wt_chst(ch, nib, nc);
    }
    let cnt = 0;
    let last = 0;
    let j = 0;
    while j < 16 fuel 16 {
        if load64(ch + 8 * j) != 0 {
            cnt = wadd(cnt, 1);
            last = j;
        }
        j = j + 1;
    }
    if cnt >= 2 || (cnt == 1 && vl > 0) {
        return wt_node(WtKind.Branch, ch, 0, vv, vl);
    }
    if cnt == 0 {
        if vl == 0 {
            return 0;
        }
        return wt_node(WtKind.Leaf, wt_alloc(1), 0, vv, vl);
    }
    let p1 = wt_alloc(1);
    store8(p1, last);
    let only = load64(ch + 8 * last);
    let m0 = wt_missing;
    let r = wt_mkext(p1, 1, only);
    if wt_missing > m0 {
        // the sibling left alone is not witnessed: remember its path
        let nn = wt_need_n;
        if nn < WT_NEEDS && pos < 64 {
            let np = mem_sl(wt_needp(), WT_NEEDB, 64 * nn, 64);
            mem_copy(np, key, pos);
            store8(np + pos, last);
            wt_need_l[nn] = pos + 1;
            wt_need_t[nn] = 0;
        }
        wt_need_len = pos + 1;
        wt_need_n = wadd(nn, 1);
    }
    return r;
}

// ---- hashing ----

// HP-encoded path (pl <= 64 nibbles at path) as an RLP string at buf[off..].
@span(buf, cap) fn wt_hp(buf: u64, cap: u64, off: Off, path: u64, pl: u64, leaf: u64) -> u64 {
    if pl > 64 || leaf > 1 {
        exit(90);
    }
    let save = wt_sp;
    let s = wt_salloc(66);
    mem_copy(s, path, pl);
    let t = wt_salloc(40);
    let f = leaf * 2;
    let o = pl % 2;
    if o == 1 {
        store8(t, (f + 1) * 16 + (load8(s) & 15));
    } else {
        store8(t, f * 16);
    }
    let half = pl / 2;
    let m = 0;
    while m < half fuel 32 {
        let i = o + 2 * m;
        store8(t + 1 + m, ((load8(s + i) & 15) << 4) | (load8(s + i + 1) & 15));
        m = m + 1;
    }
    let w = rlp_put_bytes_s(buf, cap, off, t, 1 + half);
    wt_sp = save;
    return w;
}

// The node's RLP at buf[0..cap); returns its length.
@span(buf, cap) @rec(WT_REC) fn wt_enc_d(d: u64, id: u64, buf: u64, cap: u64) -> u64 {
    if id >= WT_MAXN || d == 0 {
        exit(90);
    }
    let save = wt_sp;
    let pay = wt_salloc(WT_PAYN);
    let p = 0;
    let k = WtKind(wn_kind[id]);
    if k == WtKind.Leaf {
        let lvl = wn_d[id];
        p = wt_hp(pay, WT_PAYN, p, wn_a[id], wn_b[id], 1);
        p = wadd(p, rlp_put_bytes_s(pay, WT_PAYN, p, wt_mem(wn_c[id], lvl), lvl));
    } else if k == WtKind.Ext {
        p = wt_hp(pay, WT_PAYN, p, wn_a[id], wn_b[id], 0);
        p = wadd(p, wt_ref_d(d - 1, wn_c[id], pay, WT_PAYN, p));
    } else if k == WtKind.Branch {
        let ch = wt_mem(wn_a[id], 128);
        let j = 0;
        while j < 16 fuel 16 {
            p = wadd(p, wt_ref_d(d - 1, load64(ch + 8 * j), pay, WT_PAYN, p));
            j = j + 1;
        }
        let vl = wn_d[id];
        p = wadd(p, rlp_put_bytes_s(pay, WT_PAYN, p, wt_mem(wn_c[id], vl), vl));
    } else {
        exit(90);
    }
    let h = rlp_put_hdr_s(buf, cap, 0, 0xc0, p);
    rlp_copy_from(buf, cap, h, pay, WT_PAYN, 0, p);
    wt_sp = save;
    return wadd(h, p);
}

// The node's RLP at out (WT_ENCN bytes); returns its length.
fn wt_enc(id: u64, out: u64) -> u64 {
    let save = wt_sp;
    let e = wt_salloc(WT_ENCN);
    let n = wt_enc_d(WT_REC, id, e, WT_ENCN);
    mem_copy(out, e, n);
    wt_sp = save;
    return n;
}

// The reference to node id (embedded RLP under 32 bytes, else 0xa0 ++ keccak)
// at buf[off..]; returns its length. 0x80 for the empty node.
@span(buf, cap) @rec(WT_REC) fn wt_ref_d(d: u64, id: u64, buf: u64, cap: u64, off: Off) -> u64 {
    if id >= WT_MAXN || d == 0 {
        exit(90);
    }
    let k = WtKind(wn_kind[id]);
    if k == WtKind.Empty {
        if off >= cap {
            exit(90);
        }
        store8(buf + off, 0x80);
        return 1;
    }
    if k == WtKind.Hash {
        return rlp_put_bytes_s(buf, cap, off, wt_mem(wn_a[id], 32), 32);
    }
    if wn_h[id] != 0 {
        return rlp_put_bytes_s(buf, cap, off, wt_mem(wn_h[id], 32), 32);
    }
    let save = wt_sp;
    let e = wt_salloc(WT_ENCN);
    let n = wt_enc_d(d - 1, id, e, WT_ENCN);
    if n < 32 {
        rlp_copy_from(buf, cap, off, e, WT_ENCN, 0, n);
        wt_sp = save;
        return n;
    }
    let h = wt_alloc(32);
    keccak256(e, n, h);
    wn_h[id] = h;
    let w = rlp_put_bytes_s(buf, cap, off, h, 32);
    wt_sp = save;
    return w;
}

// The root hash of trie id into out32.
fn wt_root(id: u64, out32: u64) -> u64 {
    if id >= WT_MAXN {
        exit(90);
    }
    let k = WtKind(wn_kind[id]);
    if k == WtKind.Empty {
        mem_copy(out32, wt_emptyp(), 32);
        return 0;
    }
    if k == WtKind.Hash {
        mem_copy(out32, wn_a[id], 32);
        return 0;
    }
    if wn_h[id] != 0 {
        mem_copy(out32, wn_h[id], 32);
        return 0;
    }
    let save = wt_sp;
    let e = wt_salloc(WT_ENCN);
    let n = wt_enc_d(WT_REC, id, e, WT_ENCN);
    keccak256(e, n, out32);
    wt_sp = save;
    return 0;
}

// The 64 nibbles of keccak(n bytes at src) into out64.
@span(out64, 64) fn wt_hkey(src: u64, n: u64, out64: u64) -> u64 {
    let save = wt_sp;
    let h = wt_salloc(32);
    keccak256(src, n, h);
    let i = 0;
    while i < 32 fuel 32 {
        store8(out64 + 2 * i, load8(h + i) >> 4);
        store8(out64 + 2 * i + 1, load8(h + i) & 15);
        i = i + 1;
    }
    wt_sp = save;
    return 0;
}
