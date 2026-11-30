// v2_index.tl: datadir v2's page index (docs/DISK_NODE.md 2.5), prefix
// v2x_. Two indexes, x = V2Idx.Fa (account pages, keyed by keccak(addr)) and
// x = V2Idx.Fs (slot pages, keyed by keccak(owner) then keccak(slot)). An
// index is a sorted run of 24-byte entries, one per data page:
//   k1 u64 | k2 u64 | page id u32 | checksum u32
// k1 is the owner's first 8 bytes big-endian (0 for accounts), k2 the
// page's first key's first 8 bytes. Strict fences (store/pages.tl
// pf_fence8) make (k1, k2) unique per page and let one page answer a
// lookup: the key's page is the last entry <= (k1, k2) of the key.
//
// The run is cut into chunks of at most V2X_ICAP entries, each a 4 KiB
// page image in RAM (PageKind.Ix: the pages.tl header, entries from byte 48) that
// is the page written to disk, so a commit writes only the chunks it
// changed (copy-on-write: a new page id, the old one freed). The directory
// holds one 48-byte record per chunk, in key order:
//   k1 | k2 (the chunk's first entry) | buffer u64 | page id u32 |
//   checksum u32 | entries u32 | dirty u32
// It stays in RAM and is written whole with the meta chain (store/v2.tl).
// A position is ci * 256 + i: entry i of chunk ci.
//
// Checked: the directory, the chunk buffers and the op lists are span
// globals of constant size (v2x_init), read through accessors that halt
// outside them.

enum V2Idx {
    Fa,
    Fs,
}

@deterministic;

const V2X_IE = 24;
const V2X_ICAP = 168;
const V2X_IFILL = 126;           // a bulk build and a split fill chunks to 3/4
const V2X_DCAP = 1048576;        // chunks per index
const V2X_DE = 48;
const V2X_DIRB = 100663296;      // 2 * V2X_DCAP * V2X_DE
const V2X_DTB = 50331648;        // V2X_DCAP * V2X_DE
const V2X_CBCAP = 1048576;       // chunk buffers, both indexes
const V2X_CBB = 4294967296;      // V2X_CBCAP * 4096
const V2X_FREEB = 4194304;       // V2X_CBCAP u32 free buffer ids
const V2X_OCAP = 4194304;        // ops per commit
const V2X_OE = 32;               // op: pos | kind | first entry | count
const V2X_OPB = 134217728;       // V2X_OCAP * V2X_OE
const V2X_ECAP = 16777216;       // entries the ops carry
const V2X_EPB = 402653184;       // V2X_ECAP * V2X_IE
const V2X_GCAP = 16777216;       // a chunk's entries while it is rebuilt
const V2X_GB = 402653184;        // V2X_GCAP * V2X_IE
const V2X_NONE = 18446744073709551615;
const V2X_HALT = 92;
// op kinds
enum V2xOp {
    Insert,                      // insert the list before pos
    Replace,                     // replace entry pos by the list
}

var v2x_dir: u64;                // V2X_DIRB: index x's chunk ci at (x * V2X_DCAP + ci) * V2X_DE
var v2x_cb: u64;                 // V2X_CBB: chunk buffer b at b * 4096
var v2x_free: u64;               // V2X_FREEB
var v2x_ops: u64;                // V2X_OPB
var v2x_ope: u64;                // V2X_EPB
var v2x_g: u64;                  // V2X_GB
var v2x_dtmp: u64;               // V2X_DTB: a directory being rebuilt
@range(1048577) var v2x_nfree: u64;
@range(1048577) var v2x_cbhw: u64;    // buffers ever handed out
var v2x_nch: [u64; 2];            // chunks per index
@range(V2X_OCAP) var v2x_nops: u64;
@range(16777217) var v2x_nope: u64;
var v2x_opx: V2Idx;               // the index the open op list is for
var v2x_ready: u64;
// chunk pages a commit replaced or removed (store/v2.tl frees them once
// its superblock is durable): their page ids
var v2x_gone: u64;               // V2X_FREEB
@range(1048577) var v2x_ngone: u64;

@halts("halt primitive: stops the process") fn v2x_halt(code: u64) -> ! {
    exit(code);
    return 0;
}

@once fn v2x_init() -> u64 {
    if v2x_ready == 1 {
        return 0;
    }
    v2x_dir = mpt_block(V2X_DIRB, 1);
    v2x_dtmp = mpt_block(V2X_DTB, 1);
    v2x_cb = mpt_block(V2X_CBB, 1);
    v2x_free = mpt_block(V2X_FREEB, 1);
    v2x_gone = mpt_block(V2X_FREEB, 1);
    v2x_ops = mpt_block(V2X_OPB, 1);
    v2x_ope = mpt_block(V2X_EPB, 1);
    v2x_g = mpt_block(V2X_GB, 1);
    v2x_ready = 1;
    return 0;
}

// --- accessors ------------------------------------------------------------------

@span(return, V2X_DE) fn v2x_de(x: u64, ci: u64) -> u64 {
    if v2x_dir == 0 || x > V2Idx.Fs || ci >= V2X_DCAP {
        exit(V2X_HALT);
    }
    return mpt_sl(v2x_dir, V2X_DIRB, (x * V2X_DCAP + ci) * V2X_DE, V2X_DE);
}

@span(return, V2X_DE) fn v2x_dt(ci: u64) -> u64 {
    if v2x_dtmp == 0 || ci >= V2X_DCAP {
        exit(V2X_HALT);
    }
    return mpt_sl(v2x_dtmp, V2X_DTB, ci * V2X_DE, V2X_DE);
}

@span(return, 4096) fn v2x_buf(b: u64) -> u64 {
    if v2x_cb == 0 || b >= V2X_CBCAP {
        exit(V2X_HALT);
    }
    return mpt_sl(v2x_cb, V2X_CBB, b * 4096, 4096);
}

@span(return, V2X_OE) fn v2x_op(i: u64) -> u64 {
    if v2x_ops == 0 || i >= V2X_OCAP {
        exit(V2X_HALT);
    }
    return mpt_sl(v2x_ops, V2X_OPB, i * V2X_OE, V2X_OE);
}

@span(return, V2X_IE) fn v2x_oe(i: u64) -> u64 {
    if v2x_ope == 0 || i >= V2X_ECAP {
        exit(V2X_HALT);
    }
    return mpt_sl(v2x_ope, V2X_EPB, i * V2X_IE, V2X_IE);
}

@span(return, V2X_IE) fn v2x_ge(i: u64) -> u64 {
    if v2x_g == 0 || i >= V2X_GCAP {
        exit(V2X_HALT);
    }
    return mpt_sl(v2x_g, V2X_GB, i * V2X_IE, V2X_IE);
}

@halts("unreviewed") fn v2x_nchunks(x: u64) -> u64 {
    if x > 1 {
        return v2x_halt(V2X_HALT);
    }
    return v2x_nch[x];
}

// The chunk buffer of chunk ci of index x, as its page image.
@span(return, 4096) fn v2x_cpage(x: u64, ci: u64) -> u64 {
    let d = v2x_de(x, ci);
    return v2x_buf(pf_r64(d, V2X_DE, 16));
}

@total @span(d, V2X_DE) fn v2x_dn(d: u64) -> u64 {
    return pf_r32(d, V2X_DE, 32);
}

// Entry i of a chunk page: its address (24 bytes).
@span(pg, 4096, return, V2X_IE) fn v2x_ent(pg: u64, i: u64) -> u64 {
    if i >= V2X_ICAP {
        exit(V2X_HALT);
    }
    return mpt_sl(pg, 4096, PF_HDR + i * V2X_IE, V2X_IE);
}

@total @span(e, V2X_IE) fn v2x_k1(e: u64) -> u64 {
    return pf_r64(e, V2X_IE, 0);
}

@total @span(e, V2X_IE) fn v2x_k2(e: u64) -> u64 {
    return pf_r64(e, V2X_IE, 8);
}

@total @span(e, V2X_IE) fn v2x_pid(e: u64) -> u64 {
    return pf_r32(e, V2X_IE, 16);
}

@total @span(e, V2X_IE) fn v2x_cs(e: u64) -> u64 {
    return pf_r32(e, V2X_IE, 20);
}

@total @span(e, V2X_IE) fn v2x_eset(e: u64, k1: u64, k2: u64, pid: u64, cs: u64) -> u64 {
    pf_w64(e, V2X_IE, 0, k1);
    pf_w64(e, V2X_IE, 8, k2);
    pf_w32(e, V2X_IE, 16, pid & 0xFFFFFFFF);
    pf_w32(e, V2X_IE, 20, cs & 0xFFFFFFFF);
    return 0;
}

@total @span(d, V2X_IE, s, V2X_IE) fn v2x_ecp(d: u64, s: u64) -> u64 {
    pf_w64(d, V2X_IE, 0, pf_r64(s, V2X_IE, 0));
    pf_w64(d, V2X_IE, 8, pf_r64(s, V2X_IE, 8));
    pf_w64(d, V2X_IE, 16, pf_r64(s, V2X_IE, 16));
    return 0;
}

// (a1, a2) <= (b1, b2)
@total fn v2x_le(a1: u64, a2: u64, b1: u64, b2: u64) -> u64 {
    if a1 < b1 {
        return 1;
    }
    if a1 == b1 && a2 <= b2 {
        return 1;
    }
    return 0;
}

// The entry at position pos of index x.
@span(return, V2X_IE) fn v2x_at(x: V2Idx, pos: u64) -> u64 {
    let ci = pos / 256;
    let i = pos % 256;
    if ci >= v2x_nchunks(x) {
        exit(V2X_HALT);
    }
    if i >= v2x_dn(v2x_de(x, ci)) {
        exit(V2X_HALT);
    }
    return v2x_ent(v2x_cpage(x, ci), i);
}

// --- buffers --------------------------------------------------------------------

fn v2x_balloc() -> u64 {
    if v2x_free == 0 {
        exit(V2X_HALT);
    }
    if v2x_nfree > 0 {
        v2x_nfree = v2x_nfree - 1;
        let b = pf_r32(v2x_free, V2X_FREEB, 4 * v2x_nfree);
        pf_zero(v2x_buf(b), 4096);
        return b;
    }
    if v2x_cbhw >= V2X_CBCAP {
        return v2x_halt(V2X_HALT + 1);
    }
    let b = v2x_cbhw;
    v2x_cbhw = v2x_cbhw + 1;
    return b;
}

fn v2x_bfree(b: u64) -> u64 {
    if v2x_free == 0 {
        exit(V2X_HALT);
    }
    if v2x_nfree >= V2X_CBCAP || b >= V2X_CBCAP {
        return v2x_halt(V2X_HALT);
    }
    pf_w32(v2x_free, V2X_FREEB, 4 * v2x_nfree, b);
    v2x_nfree = v2x_nfree + 1;
    return 0;
}

// A chunk page that a commit dropped: its page id waits for the superblock.
fn v2x_gone_add(pid: u64) -> u64 {
    if pid == 0 {
        return 0;
    }
    if v2x_gone == 0 {
        exit(V2X_HALT);
    }
    if v2x_ngone >= V2X_CBCAP {
        return v2x_halt(V2X_HALT + 2);
    }
    pf_w32(v2x_gone, V2X_FREEB, 4 * v2x_ngone, pid);
    v2x_ngone = v2x_ngone + 1;
    return 0;
}

@total fn v2x_gone_n() -> u64 {
    return v2x_ngone;
}

fn v2x_gone_pid(i: u64) -> u64 {
    if v2x_gone == 0 {
        exit(V2X_HALT);
    }
    if i >= v2x_ngone {
        return v2x_halt(V2X_HALT);
    }
    return pf_r32(v2x_gone, V2X_FREEB, 4 * i);
}

fn v2x_gone_clear() -> u64 {
    v2x_ngone = 0;
    return 0;
}

// Empty both indexes.
fn v2x_reset() -> u64 {
    v2x_nch[0] = 0;
    v2x_nch[1] = 0;
    v2x_nfree = 0;
    v2x_cbhw = 0;
    v2x_nops = 0;
    v2x_nope = 0;
    v2x_ngone = 0;
    return 0;
}

// --- lookup ---------------------------------------------------------------------

// The position of the last entry of index x that is <= (k1, k2), or
// V2X_NONE when every entry is greater (or the index is empty).
fn v2x_find(x: V2Idx, k1: u64, k2: u64) -> u64 {
    let nc = v2x_nchunks(x);
    if nc == 0 {
        return V2X_NONE;
    }
    // the last chunk whose first key is <= the key
    let lo = 0;
    let hi = nc;
    let it = 0;
    while lo < hi && it < 64 fuel 64 {
        it = it + 1;
        let mid = wadd(lo, wsub(hi, lo) / 2);
        let d = v2x_de(x, mid);
        if v2x_le(pf_r64(d, V2X_DE, 0), pf_r64(d, V2X_DE, 8), k1, k2) == 1 {
            lo = wadd(mid, 1);
        } else {
            hi = mid;
        }
    }
    if lo == 0 {
        return V2X_NONE;
    }
    let ci = lo - 1;
    let pg = v2x_cpage(x, ci);
    let n = v2x_dn(v2x_de(x, ci));
    if n == 0 || n > V2X_ICAP {
        return v2x_halt(V2X_HALT);
    }
    lo = 0;
    hi = n;
    it = 0;
    while lo < hi && it < 64 fuel 64 {
        it = it + 1;
        let mid = wadd(lo, wsub(hi, lo) / 2);
        let e = v2x_ent(pg, mid);
        if v2x_le(v2x_k1(e), v2x_k2(e), k1, k2) == 1 {
            lo = wadd(mid, 1);
        } else {
            hi = mid;
        }
    }
    if lo == 0 || ci >= V2X_DCAP || lo > V2X_ICAP {
        return v2x_halt(V2X_HALT);
    }
    let i = lo - 1;
    return ci * 256 + i;
}

// The position after pos, or V2X_NONE at the end; V2X_NONE's successor is
// the first entry.
fn v2x_next(x: V2Idx, pos: u64) -> u64 {
    let nc = v2x_nchunks(x);
    if pos == V2X_NONE {
        if nc == 0 {
            return V2X_NONE;
        }
        return 0;
    }
    let ci = pos / 256;
    let i = pos % 256;
    if ci >= nc {
        return v2x_halt(V2X_HALT);
    }
    if wadd(i, 1) < v2x_dn(v2x_de(x, ci)) {
        return pos + 1;
    }
    if wadd(ci, 1) >= nc || ci >= V2X_DCAP {
        return V2X_NONE;
    }
    return (ci + 1) * 256;
}

// The number of entries of index x (pages it names).
fn v2x_count(x: V2Idx) -> u64 {
    let nc = v2x_nchunks(x);
    let s = 0;
    let ci = 0;
    while ci < nc && ci < V2X_DCAP fuel V2X_DCAP {
        s = wadd(s, v2x_dn(v2x_de(x, ci)));
        ci = ci + 1;
    }
    return s;
}

// --- bulk build -----------------------------------------------------------------

// Append an entry to index x, whose entries so far are all < (k1, k2)
// (halts otherwise): the import's sorted stream. Chunks fill to V2X_IFILL.
fn v2x_bulk_add(x: V2Idx, k1: u64, k2: u64, pid: u64, cs: u64) -> u64 {
    let nc = v2x_nchunks(x);
    let ci = nc;
    if nc > 0 {
        let dl = v2x_de(x, nc - 1);
        let n = v2x_dn(dl);
        let pl = v2x_buf(pf_r64(dl, V2X_DE, 16));
        if n == 0 || n > V2X_ICAP {
            return v2x_halt(V2X_HALT);
        }
        let last = v2x_ent(pl, n - 1);
        if v2x_le(k1, k2, v2x_k1(last), v2x_k2(last)) == 1 {
            return v2x_halt(V2X_HALT + 3);
        }
        if n < V2X_IFILL {
            v2x_eset(v2x_ent(pl, n), k1, k2, pid, cs);
            pf_w32(dl, V2X_DE, 32, n + 1);
            return 0;
        }
    }
    if ci >= V2X_DCAP || x > V2Idx.Fs {
        return v2x_halt(V2X_HALT + 4);
    }
    let b = v2x_balloc();
    let pg = v2x_buf(b);
    v2x_eset(v2x_ent(pg, 0), k1, k2, pid, cs);
    let d = v2x_de(x, ci);
    pf_w64(d, V2X_DE, 0, k1);
    pf_w64(d, V2X_DE, 8, k2);
    pf_w64(d, V2X_DE, 16, b);
    pf_w32(d, V2X_DE, 24, 0);
    pf_w32(d, V2X_DE, 28, 0);
    pf_w32(d, V2X_DE, 32, 1);
    pf_w32(d, V2X_DE, 36, 1);
    v2x_nch[x] = ci + 1;
    return 0;
}

// Directory record ci of index x as the meta chain stores it (k1, k2, page
// id, checksum); the chunk itself is loaded after (v2x_load_chunk).
fn v2x_load_dir(x: u64, ci: u64, k1: u64, k2: u64, pid: u64, cs: u64) -> u64 {
    if ci >= V2X_DCAP || x > V2Idx.Fs {
        return v2x_halt(V2X_HALT);
    }
    let d = v2x_de(x, ci);
    pf_w64(d, V2X_DE, 0, k1);
    pf_w64(d, V2X_DE, 8, k2);
    pf_w64(d, V2X_DE, 16, 0);
    pf_w32(d, V2X_DE, 24, pid);
    pf_w32(d, V2X_DE, 28, cs);
    pf_w32(d, V2X_DE, 32, 0);
    pf_w32(d, V2X_DE, 36, 0);
    v2x_nch[x] = ci + 1;
    return 0;
}

// Chunk ci of index x from its page image pg (read from disk, its checksum
// already checked against the directory record v2x_load_dir set): 0, or 1
// when it does not match the record.
@span(pg, 4096) fn v2x_load_chunk(x: u64, ci: u64, pg: u64) -> u64 {
    let d = v2x_de(x, ci);
    let n = pf_n(pg, 4096);
    if n == 0 || n > V2X_ICAP {
        return 1;
    }
    let b = v2x_balloc();
    rlp_copy_from(v2x_buf(b), 4096, 0, pg, 4096, 0, 4096);
    pf_w64(d, V2X_DE, 16, b);
    pf_w32(d, V2X_DE, 32, n);
    pf_w32(d, V2X_DE, 36, 0);
    let e = v2x_ent(v2x_buf(b), 0);
    if v2x_k1(e) != pf_r64(d, V2X_DE, 0) || v2x_k2(e) != pf_r64(d, V2X_DE, 8) {
        return 1;
    }
    return 0;
}

// --- ops: a commit's changes to one index ---------------------------------------

fn v2x_ops_begin(x: V2Idx) -> u64 {
    v2x_nops = 0;
    v2x_nope = 0;
    v2x_opx = x;
    return 0;
}

// Start an op at pos: replace that entry (V2xOp.Replace) or insert before it
// (V2xOp.Insert; pos may be one past a chunk's last entry, or V2X_NONE: before
// the first entry, or into an empty index). Ops come in position order (a
// V2X_NONE op first), an insert before a replace of the same position.
// Its entries follow (v2x_op_ent).
fn v2x_op_begin(pos: u64, kind: V2xOp) -> u64 {
    if v2x_nops >= V2X_OCAP {
        return v2x_halt(V2X_HALT + 5);
    }
    if v2x_nops > 0 {
        let p = v2x_op(v2x_nops - 1);
        let pp = pf_r64(p, V2X_OE, 0);
        let pk = V2xOp(pf_r64(p, V2X_OE, 8));
        // consecutive inserts at one position: one op, entries in order
        if pos == pp && pk == V2xOp.Insert && kind == V2xOp.Insert {
            return 0;
        }
        if pos == V2X_NONE {
            if pp != V2X_NONE {
                return v2x_halt(V2X_HALT + 6);
            }
        } else if pp != V2X_NONE && (pos < pp || (pos == pp && (pk == V2xOp.Replace || kind == V2xOp.Insert))) {
            return v2x_halt(V2X_HALT + 6);
        }
    }
    let o = v2x_op(v2x_nops);
    pf_w64(o, V2X_OE, 0, pos);
    pf_w64(o, V2X_OE, 8, kind);
    pf_w64(o, V2X_OE, 16, v2x_nope);
    pf_w64(o, V2X_OE, 24, 0);
    v2x_nops = v2x_nops + 1;
    return 0;
}

fn v2x_op_ent(k1: u64, k2: u64, pid: u64, cs: u64) -> u64 {
    if v2x_nops == 0 || v2x_nope >= V2X_ECAP {
        return v2x_halt(V2X_HALT + 7);
    }
    v2x_eset(v2x_oe(v2x_nope), k1, k2, pid, cs);
    v2x_nope = v2x_nope + 1;
    let o = v2x_op(v2x_nops - 1);
    pf_w64(o, V2X_OE, 24, wadd(pf_r64(o, V2X_OE, 24), 1));
    return 0;
}

@total @span(d, V2X_DE, s, V2X_DE) fn v2x_dcp(d: u64, s: u64) -> u64 {
    let i = 0;
    while i < V2X_DE fuel 6 {
        pf_w64(d, V2X_DE, i, pf_r64(s, V2X_DE, i));
        i = i + 8;
    }
    return 0;
}

// Op oi's entries appended to v2x_g from ng: the new count.
fn v2x_gather_op(oi: u64, ng: u64) -> u64 {
    let o = v2x_op(oi);
    let f = pf_r64(o, V2X_OE, 16);
    let k = pf_r64(o, V2X_OE, 24);
    let j = 0;
    let g = ng;
    while j < k && j < V2X_ECAP fuel V2X_ECAP {
        if g >= V2X_GCAP {
            return v2x_halt(V2X_HALT + 9);
        }
        v2x_ecp(v2x_ge(g), v2x_oe(wadd(f, j)));
        g = g + 1;
        j = j + 1;
    }
    return g;
}

// The ng gathered entries as new chunks (V2X_IFILL each, the last up to
// V2X_ICAP) appended to the directory being built: its new length. Checks
// the entries' order.
fn v2x_emit(nd: u64, ng: u64) -> u64 {
    let i = 1;
    while i < ng && i < V2X_GCAP fuel V2X_GCAP {
        let ea = v2x_ge(wsub(i, 1));
        let eb = v2x_ge(i);
        if v2x_le(v2x_k1(eb), v2x_k2(eb), v2x_k1(ea), v2x_k2(ea)) == 1 {
            return v2x_halt(V2X_HALT + 11);
        }
        i = i + 1;
    }
    let s = 0;
    let out = nd;
    let it = 0;
    while s < ng && it < V2X_GCAP fuel V2X_GCAP {
        it = it + 1;
        let m = wsub(ng, s);
        if m > V2X_ICAP {
            m = V2X_IFILL;
        }
        if out >= V2X_DCAP {
            return v2x_halt(V2X_HALT + 4);
        }
        let b = v2x_balloc();
        let pg = v2x_buf(b);
        let j = 0;
        while j < m && j < V2X_ICAP fuel V2X_ICAP {
            v2x_ecp(v2x_ent(pg, j), v2x_ge(wadd(s, j)));
            j = j + 1;
        }
        let e0 = v2x_ent(pg, 0);
        let d = v2x_dt(out);
        pf_w64(d, V2X_DE, 0, v2x_k1(e0));
        pf_w64(d, V2X_DE, 8, v2x_k2(e0));
        pf_w64(d, V2X_DE, 16, b);
        pf_w32(d, V2X_DE, 24, 0);
        pf_w32(d, V2X_DE, 28, 0);
        pf_w32(d, V2X_DE, 32, m);
        pf_w32(d, V2X_DE, 36, 1);
        out = out + 1;
        s = wadd(s, m);
    }
    return out;
}

// The rebuilt directory (nd records in v2x_dtmp) becomes index x's; checks
// that chunks stay in key order.
fn v2x_dir_swap(x: V2Idx, nd: u64) -> u64 {
    if x > V2Idx.Fs {
        return v2x_halt(V2X_HALT);
    }
    let i = 0;
    while i < nd && i < V2X_DCAP fuel V2X_DCAP {
        let s = v2x_dt(i);
        if i > 0 {
            let p = v2x_dt(i - 1);
            if v2x_le(pf_r64(s, V2X_DE, 0), pf_r64(s, V2X_DE, 8), pf_r64(p, V2X_DE, 0), pf_r64(p, V2X_DE, 8)) == 1 {
                return v2x_halt(V2X_HALT + 12);
            }
        }
        v2x_dcp(v2x_de(x, i), s);
        i = i + 1;
    }
    v2x_nch[x] = nd;
    v2x_nops = 0;
    v2x_nope = 0;
    return 0;
}

// The open op list applied to its index: every touched chunk rebuilt from
// its entries (split past V2X_ICAP, removed when empty), the directory
// rebuilt once. Dropped chunks' page ids go to the gone list.
fn v2x_ops_apply() -> u64 {
    let x = v2x_opx;
    let nc = v2x_nchunks(x);
    if v2x_nops == 0 {
        return 0;
    }
    let nd = 0;
    let oi = 0;
    if nc == 0 {
        let o = v2x_op(0);
        if v2x_nops != 1 || pf_r64(o, V2X_OE, 8) != V2xOp.Insert {
            return v2x_halt(V2X_HALT + 8);
        }
        let ng0 = v2x_gather_op(0, 0);
        nd = v2x_emit(0, ng0);
        return v2x_dir_swap(x, nd);
    }
    let ci = 0;
    while ci < nc && ci < V2X_DCAP fuel V2X_DCAP {
        let d = v2x_de(x, ci);
        let n = v2x_dn(d);
        let touched = 0;
        if oi < v2x_nops {
            let opos = pf_r64(v2x_op(oi), V2X_OE, 0);
            if opos == V2X_NONE || opos / 256 == ci {
                touched = 1;
            }
        }
        if touched == 0 {
            if nd >= V2X_DCAP {
                return v2x_halt(V2X_HALT + 4);
            }
            v2x_dcp(v2x_dt(nd), d);
            nd = nd + 1;
        } else {
            let ng = 0;
            let pg = v2x_buf(pf_r64(d, V2X_DE, 16));
            // inserts before the first entry (V2X_NONE) land first
            while oi < v2x_nops && pf_r64(v2x_op(oi), V2X_OE, 0) == V2X_NONE fuel V2X_OCAP {
                ng = v2x_gather_op(oi, ng);
                oi = oi + 1;
            }
            let i = 0;
            while i <= n && i <= V2X_ICAP fuel 169 {
                let pos = ci * 256 + i;
                let rep = 0;
                while oi < v2x_nops && pf_r64(v2x_op(oi), V2X_OE, 0) == pos fuel V2X_OCAP {
                    if pf_r64(v2x_op(oi), V2X_OE, 8) == V2xOp.Replace {
                        rep = 1;
                    }
                    ng = v2x_gather_op(oi, ng);
                    oi = oi + 1;
                }
                if i < n && rep == 0 {
                    if ng >= V2X_GCAP {
                        return v2x_halt(V2X_HALT + 9);
                    }
                    v2x_ecp(v2x_ge(ng), v2x_ent(pg, i));
                    ng = ng + 1;
                }
                i = i + 1;
            }
            v2x_bfree(pf_r64(d, V2X_DE, 16));
            v2x_gone_add(pf_r32(d, V2X_DE, 24));
            nd = v2x_emit(nd, ng);
        }
        ci = ci + 1;
    }
    if oi != v2x_nops {
        return v2x_halt(V2X_HALT + 10);
    }
    return v2x_dir_swap(x, nd);
}

// Chunk ci of index x written: its page id and checksum, clean.
fn v2x_set_written(x: u64, ci: u64, pid: u64, cs: u64) -> u64 {
    let d = v2x_de(x, ci);
    pf_w32(d, V2X_DE, 24, pid & 0xFFFFFFFF);
    pf_w32(d, V2X_DE, 28, cs & 0xFFFFFFFF);
    pf_w32(d, V2X_DE, 36, 0);
    return 0;
}

fn v2x_dirty(x: u64, ci: u64) -> u64 {
    return pf_r32(v2x_de(x, ci), V2X_DE, 36);
}
