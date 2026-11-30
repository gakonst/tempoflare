// pages.tl: the compact page format of docs/STORAGE.md 3.1 (prefix pf_), a
// prototype, not yet the engine: encoders, decoders and in-page lookups for
// flat storage (FS), flat account (FA), slot preimage (FP) and trie (TP)
// pages, a page index entry, and a trie builder and verifier over them.
// Every function is checked (no @legacy): spans are declared with @span and
// every offset read from a page is checked against the page before use, so
// a corrupt page decodes to PF_BAD, never out of bounds.
//
// Page (psz bytes, PF_PMIN..PF_PMAX, a multiple of 8), little-endian:
//   0 kind u8 | 1 flags u8 | 2 n u16 | 4 end u16 | 6 0 u16 | 8 gen u32 |
//   12 checksum u32 | 16 owner 32  (PF_HDR = 48 bytes)
// The checksum (pf_csum) covers the whole page with its own field as zero.
//
// FS (kind 1), one owner's run sorted by hslot: entries from PF_HDR up to
// end, each  sp u8 | hslot[sp..32) | vl u8 | value's last vl bytes  (the
// value with its leading zeros stripped), and a directory of n u16 entry
// offsets growing down from the page's end (entry i's at psz - 2 (i + 1)).
// flags bit 0 clear: sp is shared with the previous entry's hslot (lookup
// scans); set: sp is shared with the page's first hslot (lookup bisects).
// flags bit 1 (PF_FS_PRE, datadir v2's optional slot preimages): each entry
// carries its raw slot after the value,  rl u8 | raw's last rl bytes  (the
// raw key with its leading zeros stripped), so a put lands on the page the
// write already dirtied.
// Strict fences (datadir v2): a writer never cuts between two entries whose
// keys share their first 8 bytes (pf_fence8), so the page an index entry's
// 8-byte prefix names answers every lookup alone.
//
// FA (kind 2), accounts sorted by haddr: as FS with entries
//   sp u8 | haddr[sp..32) | nonce LEB128 | bl u8 | balance's last bl bytes |
//   fl u8 | code hash 32 if fl & 1 | storage root 32 if fl & 2 |
//   TIP-1108 commitment 32 if fl & 4 | address preimage 20 if fl & 8
// (an absent code hash is keccak of empty code, an absent root the empty
// trie's). The record pf_fa_add takes and pf_fa_decode writes is PF_AR
// bytes: haddr 0 | nonce u64 LE 32 | balance 40 | fl 72 | code hash 80 |
// root 112 | commitment 144 | address 176 (20 bytes, datadir v2 keeps it
// always) | 196 zero.
//
// FP (kind 3), the raw slot keys of an FS run in the same order, keyless:
// header, the run's first hslot at 48 (PF_FPH = 80), then  rl u8 | raw's last
// rl bytes  per slot; read only in sequence (db state --format json).
//
// TP (kind 4; pages of at least 1024 bytes, to hold a full branch), one
// trie's branch nodes in DFS pre-order (owner zero and
// flags 1 for the account trie): header, the depth of the first node's
// position at 48 and its path, packed nibbles, at 49 (PF_TPH = 88), then
// nodes  state u16 | branch u16 | el u8 | el ext nibbles packed |
// 32-byte hash per branch child  (state: children present; branch: children
// that are branch nodes, the rest are leaves; a branch child under 32 bytes,
// never with hashed keys, is stored itself, zero-padded). Leaf hashes and a node's own
// hash are not stored: leaves are rehashed from FS or FA, and a node's hash
// is in its parent (the root's in the superblock).
//
// Index entry (PF_IE = 16 bytes): key8 u64 LE | page id u32 | checksum u32,
// sorted by key8: FS and FP owner[0..4) hslot[0..4), FA haddr[0..8), TP
// owner[0..4) path[0..4); a lookup bisects to the last key8 <= the key's and
// reads that page (equal key8s step back by the page's own first key).

enum PageKind {
    Fs = 1,
    Fa,
    Fp,
    Tp,
    // datadir v2 page kinds (store/v2.tl): code chunks, top-table summaries,
    // index chunks and the meta chain. Their payload is the v2 engine's; a page
    // of any kind has the same header, seal and checksum.
    Code,
    Tt,
    Ix,
    Meta,
}

@deterministic;

const PF_HDR = 48;
const PF_FPH = 80;
const PF_TPH = 88;
const PF_PMIN = 512;
const PF_PMAX = 32768;
const PF_PFUEL = 32769;
const PF_BAD = 18446744073709551615;
const PF_HALT = 91;
const PF_AR = 208;
const PF_SR = 96;
const PF_DE = 64;
const PF_IE = 16;
const PF_REC = 70;
const PF_PAY = 560;
const PF_LMAX = 1099511627776;
const PF_FS_BIS = 1;
const PF_FS_PRE = 2;

// --- bytes --------------------------------------------------------------------

@halts("halt primitive: stops the process") fn pf_halt(code: u64) -> ! {
    exit(code);
    return 0;
}

@halts("unreviewed") @span(p, n) fn pf_r8(p: u64, n: u64, i: u64) -> u64 {
    if i >= n {
        return pf_halt(PF_HALT);
    }
    return load8(p + i);
}

@halts("unreviewed") @span(p, n) fn pf_w8(p: u64, n: u64, i: u64, v: u64) -> u64 {
    if i >= n {
        return pf_halt(PF_HALT);
    }
    store8(p + i, v & 255);
    return 0;
}

@halts("unreviewed") @span(p, n) fn pf_r16(p: u64, n: u64, i: u64) -> u64 {
    if i >= n || n - i < 2 {
        return pf_halt(PF_HALT);
    }
    return load8(p + i) | (load8(p + i + 1) << 8);
}

@halts("unreviewed") @span(p, n) fn pf_w16(p: u64, n: u64, i: u64, v: u64) -> u64 {
    if i >= n || n - i < 2 {
        return pf_halt(PF_HALT);
    }
    store8(p + i, v & 255);
    store8(p + i + 1, (v >> 8) & 255);
    return 0;
}

// p[i..i + 4) as a little-endian u32: one word load when 8 bytes from i
// are inside the span (x86-64 is little-endian), else the bytes.
@halts("unreviewed") @span(p, n) fn pf_r32(p: u64, n: u64, i: u64) -> u64 {
    if i >= n || n - i < 4 {
        return pf_halt(PF_HALT);
    }
    if n - i >= 8 {
        return load64(p + i) & 0xFFFFFFFF;
    }
    return load8(p + i) | (load8(p + i + 1) << 8) | (load8(p + i + 2) << 16) | (load8(p + i + 3) << 24);
}

@halts("unreviewed") @span(p, n) fn pf_w32(p: u64, n: u64, i: u64, v: u64) -> u64 {
    if i >= n || n - i < 4 {
        return pf_halt(PF_HALT);
    }
    store8(p + i, v & 255);
    store8(p + i + 1, (v >> 8) & 255);
    store8(p + i + 2, (v >> 16) & 255);
    store8(p + i + 3, (v >> 24) & 255);
    return 0;
}

// v as 8 little-endian bytes at p[i..i + 8).
@halts("unreviewed") @span(p, n) fn pf_w64(p: u64, n: u64, i: u64, v: u64) -> u64 {
    if i > n || n - i < 8 {
        if i < n && n - i >= 4 {
            pf_w32(p, n, i, v & 0xFFFFFFFF);
        }
        return pf_halt(PF_HALT);
    }
    store64(p + i, v);
    return 0;
}

// p[i..i + 8) as a little-endian u64: one word load.
@halts("unreviewed") @span(p, n) fn pf_r64(p: u64, n: u64, i: u64) -> u64 {
    if i > n || n - i < 8 {
        return pf_halt(PF_HALT);
    }
    return load64(p + i);
}

// n zero bytes at p[0..n): words, then the tail bytes.
@total @span(p, n) fn pf_zero(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && n - i >= 8 && i < PF_LMAX fuel PF_LMAX {
        store64(p + i, 0);
        i = i + 8;
    }
    while i < n && i < PF_LMAX fuel PF_LMAX {
        store8(p + i, 0);
        i = i + 1;
    }
    return 0;
}

// The number of leading zero bytes of p[0..32).
@total @span(p, 32) fn pf_lz(p: u64) -> u64 {
    let w = 0;
    while w < 4 fuel 4 {
        let x = load64(p + 8 * w);
        if x != 0 {
            return 8 * w + pf_lzb(bswap(x));
        }
        w = w + 1;
    }
    return 32;
}

// The leading zero bytes of v (big-endian; v != 0 gives at most 7).
@total fn pf_lzb(v: u64) -> u64 {
    let n = 0;
    let x = v;
    if (x >> 32) == 0 {
        n = 4;
        x = x << 32;
    }
    if (x >> 48) == 0 {
        n = n + 2;
        x = x << 16;
    }
    if (x >> 56) == 0 {
        n = n + 1;
    }
    return n;
}

// The common prefix of a[0..32) and b[0..32), in bytes.
@total @span(a, 32, b, 32) fn pf_lcp(a: u64, b: u64) -> u64 {
    let w = 0;
    while w < 4 fuel 4 {
        let x = load64(a + 8 * w) ^ load64(b + 8 * w);
        if x != 0 {
            return 8 * w + pf_lzb(bswap(x));
        }
        w = w + 1;
    }
    return 32;
}

// n bytes from s to d (regions apart): up to 32 by words, the last word
// overlapping when n is not a multiple of 8, below 8 bytewise (the pages'
// short copies: key suffixes, values); longer ones by rlp_copy_s.
@span(d, n, s, n) fn pf_cpn(d: u64, s: u64, n: u64) -> u64 {
    if n > 32 {
        return rlp_copy_s(d, s, n);
    }
    if n >= 8 {
        // the last 8 bytes first (they overlap the words below when n is
        // not a multiple of 8: the same source bytes)
        pf_w64(d, n, n - 8, pf_r64(s, n, n - 8));
        let i = 0;
        while i < n fuel 4 {
            if n - i < 8 {
                break;
            }
            store64(d + i, load64(s + i));
            i = i + 8;
        }
        return n;
    }
    let j = 0;
    while j < n fuel 8 {
        store8(d + j, load8(s + j));
        j = j + 1;
    }
    return n;
}

// src[i..i + n) to buf[o..o + n) through pf_cpn, both ranges checked
// (mpt_sl halts outside them).
@span(buf, cap, src, sn) fn pf_cpf(buf: u64, cap: u64, o: u64, src: u64, sn: u64, i: u64, n: u64) -> u64 {
    return pf_cpn(mpt_sl(buf, cap, o, n), mpt_sl(src, sn, i, n), n);
}

// 0 if a < b, 1 if equal, 2 if a > b (32-byte keys, big-endian order).
@total @span(a, 32, b, 32) fn pf_cmp(a: u64, b: u64) -> u64 {
    // the first unequal word, its bytes compared as one big-endian number
    let w = 0;
    while w < 4 fuel 4 {
        let x = load64(a + 8 * w);
        let y = load64(b + 8 * w);
        if x != y {
            if bswap(x) < bswap(y) {
                return 0;
            }
            return 2;
        }
        w = w + 1;
    }
    return 1;
}

// Nibble i (< 64) of the 32-byte key k.
@halts("unreviewed") @span(k, 32) fn pf_nib(k: u64, i: u64) -> u64 {
    if i >= 64 {
        return pf_halt(PF_HALT);
    }
    let b = load8(k + i / 2);
    if i % 2 == 0 {
        return b >> 4;
    }
    return b & 15;
}

// The common prefix of keys a and b, in nibbles.
@total @span(a, 32, b, 32) fn pf_lcpn(a: u64, b: u64) -> u64 {
    let c = pf_lcp(a, b);
    if c >= 32 {
        return 64;
    }
    if (load8(a + c) >> 4) == (load8(b + c) >> 4) {
        return 2 * c + 1;
    }
    return 2 * c;
}

// --- page header ----------------------------------------------------------------

// The page's checksum: a 64-bit multiply-xorshift over its words, the
// checksum field (bytes 12..16) read as zero, folded to 32 bits.
@total @span(pg, psz) fn pf_csum(pg: u64, psz: u64) -> u64 {
    let s = 0x6A09E667F3BCC909;
    let i = 0;
    while i < psz && psz - i >= 8 && i < PF_PMAX fuel 4097 {
        let w = load64(pg + i);
        if i == 8 {
            w = w & 0xFFFFFFFF;
        }
        s = wmul(s ^ w, 0x9E3779B97F4A7C15);
        s = s ^ (s >> 29);
        i = i + 8;
    }
    return (s ^ (s >> 32)) & 0xFFFFFFFF;
}

@total fn pf_psz_ok(psz: u64) -> u64 {
    if psz < PF_PMIN || psz > PF_PMAX || psz % 8 != 0 {
        return 0;
    }
    return 1;
}

// A fresh page of kind k: zeroed, n = 0, end = e, owner (32 bytes) at 16.
@span(pg, psz, owner, 32) fn pf_page_init(pg: u64, psz: u64, k: u64, flags: u64, e: u64, owner: u64) -> u64 {
    if pf_psz_ok(psz) == 0 {
        return pf_halt(PF_HALT);
    }
    pf_zero(pg, psz);
    pf_w8(pg, psz, 0, k);
    pf_w8(pg, psz, 1, flags);
    pf_w16(pg, psz, 4, e);
    rlp_copy_from(pg, psz, 16, owner, 32, 0, 32);
    return 0;
}

// Seal: generation and checksum.
@halts("unreviewed") @span(pg, psz) fn pf_seal(pg: u64, psz: u64, gen: u64) -> u64 {
    if pf_psz_ok(psz) == 0 {
        return pf_halt(PF_HALT);
    }
    pf_w32(pg, psz, 8, gen & 0xFFFFFFFF);
    pf_w32(pg, psz, 12, pf_csum(pg, psz));
    return 0;
}

// 1 when the page has kind k, a valid size and its checksum.
@total @span(pg, psz) fn pf_page_ok(pg: u64, psz: u64, k: u64) -> u64 {
    if pf_psz_ok(psz) == 0 {
        return 0;
    }
    if pf_r8(pg, psz, 0) != k {
        return 0;
    }
    if pf_r32(pg, psz, 12) != pf_csum(pg, psz) {
        return 0;
    }
    return 1;
}

@total @span(pg, psz) fn pf_n(pg: u64, psz: u64) -> u64 {
    return pf_r16(pg, psz, 2);
}

@total @span(pg, psz) fn pf_end(pg: u64, psz: u64) -> u64 {
    return pf_r16(pg, psz, 4);
}

// Bytes in use: header, entries and directory (FS, FA) or nodes (TP, FP).
@total @span(pg, psz) fn pf_used(pg: u64, psz: u64) -> u64 {
    let k = PageKind(pf_r8(pg, psz, 0));
    let u = pf_end(pg, psz);
    if k == PageKind.Fs || k == PageKind.Fa {
        u = u + 2 * pf_n(pg, psz);
    }
    return u;
}

// --- FS -------------------------------------------------------------------------

var pf_prev: [u8; 32];
var pf_first: [u8; 32];
var pf_dk: [u8; 32];
var pf_dp: [u8; 32];
var pf_df: [u8; 32];
var pf_dv: [u8; 32];
var pf_dr: [u8; 32];         // the last decoded entry's raw slot (PF_FS_PRE pages; zero otherwise)
var pf_raw0: [u8; 32];       // zero: pf_fs_add's raw slot

// mode: PF_FS_BIS and PF_FS_PRE bits (page flags).
@span(pg, psz, owner, 32) fn pf_fs_init(pg: u64, psz: u64, owner: u64, mode: u64) -> u64 {
    if mode > 3 {
        return pf_halt(PF_HALT);
    }
    pf_page_init(pg, psz, PageKind.Fs, mode, PF_HDR, owner);
    return 0;
}

// Room for an entry of esz bytes and its directory slot in a page holding n
// entries up to end.
@total fn pf_room(psz: u64, n: u64, end: u64, esz: u64) -> u64 {
    if n >= PF_PMAX || 2 * (n + 1) > psz {
        return 0;
    }
    let lim = wsub(psz, 2 * (n + 1));
    if end > lim || esz > lim - end {
        return 0;
    }
    return 1;
}

// Append (key, val) to the open FS page: 1, or 0 when it does not fit. Keys
// must increase (halts otherwise).
@span(pg, psz, key, 32, val, 32) fn pf_fs_add(pg: u64, psz: u64, key: u64, val: u64) -> u64 {
    return pf_fs_addp(pg, psz, key, val, bufaddr(pf_raw0));
}

// 1 when 32-byte keys a and b differ in their first 8 bytes: a strict fence
// may fall between them.
@total @span(a, 32, b, 32) fn pf_fence8(a: u64, b: u64) -> u64 {
    if pf_lcp(a, b) < 8 {
        return 1;
    }
    return 0;
}

// pf_fs_add with the raw slot raw, stored after the value on a PF_FS_PRE
// page (ignored on others).
@span(pg, psz, key, 32, val, 32, raw, 32) fn pf_fs_addp(pg: u64, psz: u64, key: u64, val: u64, raw: u64) -> u64 {
    let n = pf_n(pg, psz);
    let end = pf_end(pg, psz);
    let fl = pf_r8(pg, psz, 1);
    let mode = fl & PF_FS_BIS;
    let pre = fl & PF_FS_PRE;
    let sp = 0;
    if n > 0 {
        if pf_cmp(bufaddr(pf_prev), key) != 0 {
            return pf_halt(PF_HALT);
        }
        if mode == 0 {
            sp = pf_lcp(bufaddr(pf_prev), key);
        } else {
            sp = pf_lcp(bufaddr(pf_first), key);
        }
        if sp > 31 {
            return pf_halt(PF_HALT);
        }
    }
    let vz = pf_lz(val);
    let vl = 32 - vz;
    let rz = pf_lz(raw);
    let rl = 32 - rz;
    let esz = 2 + (32 - sp) + vl;
    if pre != 0 {
        esz = esz + 1 + rl;
    }
    if pf_room(psz, n, end, esz) == 0 {
        return 0;
    }
    pf_w8(pg, psz, end, sp);
    pf_cpf(pg, psz, end + 1, key, 32, sp, 32 - sp);
    pf_w8(pg, psz, end + 33 - sp, vl);
    pf_cpf(pg, psz, end + 34 - sp, val, 32, vz, vl);
    if pre != 0 {
        pf_w8(pg, psz, end + 34 - sp + vl, rl);
        pf_cpf(pg, psz, end + 35 - sp + vl, raw, 32, rz, rl);
    }
    pf_w16(pg, psz, wsub(psz, 2 * (n + 1)), end);
    pf_w16(pg, psz, 2, n + 1);
    pf_w16(pg, psz, 4, end + esz);
    pf_cpn(bufaddr(pf_prev), key, 32);
    if n == 0 {
        pf_cpn(bufaddr(pf_first), key, 32);
    }
    return 1;
}

// Decode the FS entry at off against base (the previous or first key, by
// the page's mode) to key and val (32 bytes each): its size, or PF_BAD.
@total @span(pg, psz, base, 32, key, 32, val, 32) fn pf_fs_ent(pg: u64, psz: u64, off: Off, end: u64, base: u64, key: u64, val: u64) -> u64 {
    if end > psz || off >= end {
        return PF_BAD;
    }
    let sp = pf_r8(pg, psz, off);
    if sp > 31 {
        return PF_BAD;
    }
    let kl = 32 - sp;
    if end - off < 2 + kl {
        return PF_BAD;
    }
    let vl = pf_r8(pg, psz, off + 1 + kl);
    if vl > 32 || wsub(wsub(end, off), 2 + kl) < vl {
        return PF_BAD;
    }
    // the base's 32 bytes (words; base may be key), then the suffix over them
    pf_cpn(key, base, 32);
    pf_cpf(key, 32, sp, pg, psz, off + 1, kl);
    pf_zero(val, 32);
    pf_cpf(val, 32, 32 - vl, pg, psz, off + 2 + kl, vl);
    pf_zero(bufaddr(pf_dr), 32);
    if (pf_r8(pg, psz, 1) & PF_FS_PRE) == 0 {
        return 2 + kl + vl;
    }
    let ro = off + 2 + kl + vl;
    if ro >= end {
        return PF_BAD;
    }
    let rl = pf_r8(pg, psz, ro);
    if rl > 32 || wsub(wsub(end, ro), 1) < rl {
        return PF_BAD;
    }
    pf_cpf(bufaddr(pf_dr), 32, 32 - rl, pg, psz, ro + 1, rl);
    return 3 + kl + vl + rl;
}

// Decode every entry of FS page pg to out (PF_DE-byte records: hslot 32 |
// value 32, left-padded), checking checksum, layout, directory and order:
// the entry count, or PF_BAD.
@span(pg, psz, out, ocap) fn pf_fs_decode(pg: u64, psz: u64, out: u64, ocap: u64) -> u64 {
    return pf_fs_decode_r(pg, psz, out, ocap, PF_DE);
}

// pf_fs_decode to rsz-byte records (64, or 96: the raw slot at 64, zero on
// a page without preimages).
@span(pg, psz, out, ocap) fn pf_fs_decode_r(pg: u64, psz: u64, out: u64, ocap: u64, rsz: u64) -> u64 {
    if pf_page_ok(pg, psz, PageKind.Fs) == 0 {
        return PF_BAD;
    }
    return pf_fs_decode_v(pg, psz, out, ocap, rsz);
}

// pf_fs_decode_r of a page whose kind and checksum the caller checked
// (store/v2.tl v2_pget): every layout, directory and order check, not the
// checksum again. Entries decode straight into their records; the order
// check compares each key with the previous record's.
@span(pg, psz, out, ocap) fn pf_fs_decode_v(pg: u64, psz: u64, out: u64, ocap: u64, rsz: u64) -> u64 {
    if pf_psz_ok(psz) == 0 || pf_r8(pg, psz, 0) != PageKind.Fs {
        return PF_BAD;
    }
    if rsz != PF_DE && rsz != 96 {
        return pf_halt(PF_HALT);
    }
    let n = pf_n(pg, psz);
    let end = pf_end(pg, psz);
    let fl = pf_r8(pg, psz, 1);
    let mode = fl & PF_FS_BIS;
    if fl > 3 || end < PF_HDR || 2 * n > psz || end > wsub(psz, 2 * n) {
        return PF_BAD;
    }
    if n > ocap / rsz {
        return PF_BAD;
    }
    let pos = PF_HDR;
    let i = 0;
    while i < n && i < PF_PMAX fuel PF_PFUEL {
        let off = pf_r16(pg, psz, wsub(psz, 2 * (i + 1)));
        if off != pos {
            return PF_BAD;
        }
        let r = mpt_sl(out, ocap, i * rsz, rsz);
        let k = mpt_sl(r, rsz, 0, 32);
        // the base: mode 1 the first key (record 0), mode 0 the previous key
        let sz = 0;
        if i == 0 {
            sz = pf_fs_ent(pg, psz, off, end, bufaddr(pf_df), k, mpt_sl(r, rsz, 32, 32));
        } else if mode == 1 {
            sz = pf_fs_ent(pg, psz, off, end, mpt_sl(out, ocap, 0, 32), k, mpt_sl(r, rsz, 32, 32));
        } else {
            sz = pf_fs_ent(pg, psz, off, end, mpt_sl(out, ocap, (i - 1) * rsz, 32), k, mpt_sl(r, rsz, 32, 32));
        }
        if sz == PF_BAD {
            return PF_BAD;
        }
        if i == 0 {
            if pf_r8(pg, psz, off) != 0 {
                return PF_BAD;
            }
        } else if pf_cmp(mpt_sl(out, ocap, (i - 1) * rsz, 32), k) != 0 {
            return PF_BAD;
        }
        if rsz == 96 {
            pf_cpf(r, rsz, 64, bufaddr(pf_dr), 32, 0, 32);
        }
        pos = wadd(pos, sz);
        i = i + 1;
    }
    if pos != end {
        return PF_BAD;
    }
    // as the byte-wise decode left them: pf_df the first key, pf_dp the last
    if n > 0 {
        rlp_copy_from(bufaddr(pf_df), 32, 0, out, ocap, 0, 32);
        rlp_copy_from(bufaddr(pf_dp), 32, 0, out, ocap, (n - 1) * rsz, 32);
    }
    return n;
}

// Entry i's key (mode 1 pages: against the first key) to pf_dk, value to
// pf_dv; 0 or PF_BAD.
@total @span(pg, psz) fn pf_fs_at(pg: u64, psz: u64, i: u64, end: u64) -> u64 {
    if i >= PF_PMAX || 2 * (i + 1) > psz {
        return PF_BAD;
    }
    let off = pf_r16(pg, psz, wsub(psz, 2 * (i + 1)));
    if pf_fs_ent(pg, psz, off, end, bufaddr(pf_df), bufaddr(pf_dk), bufaddr(pf_dv)) == PF_BAD {
        return PF_BAD;
    }
    return 0;
}

// Look key up in FS page pg (checksum already checked): 1 and its value at
// val, 0 when absent, PF_BAD when the page is malformed. Mode 1 pages
// bisect the directory; mode 0 pages scan.
@span(pg, psz, key, 32, val, 32) fn pf_fs_find(pg: u64, psz: u64, key: u64, val: u64) -> u64 {
    let n = pf_n(pg, psz);
    let end = pf_end(pg, psz);
    if n == 0 || end > psz {
        return 0;
    }
    let mode = pf_r8(pg, psz, 1) & PF_FS_BIS;
    if mode == 1 {
        let off0 = pf_r16(pg, psz, wsub(psz, 2));
        if pf_fs_ent(pg, psz, off0, end, bufaddr(pf_df), bufaddr(pf_df), bufaddr(pf_dv)) == PF_BAD {
            return PF_BAD;
        }
        let lo = 0;
        let hi = n;
        let it = 0;
        while lo < hi && it < 17 fuel 17 {
            it = it + 1;
            let mid = wadd(lo, wsub(hi, lo) / 2);
            if pf_fs_at(pg, psz, mid, end) == PF_BAD {
                return PF_BAD;
            }
            let c = pf_cmp(bufaddr(pf_dk), key);
            if c == 1 {
                rlp_copy_from(val, 32, 0, bufaddr(pf_dv), 32, 0, 32);
                return 1;
            }
            if c == 0 {
                lo = wadd(mid, 1);
            } else {
                hi = mid;
            }
        }
        return 0;
    }
    let pos = PF_HDR;
    let i = 0;
    while i < n && i < PF_PMAX fuel PF_PFUEL {
        let sz = pf_fs_ent(pg, psz, pos, end, bufaddr(pf_dp), bufaddr(pf_dk), bufaddr(pf_dv));
        if sz == PF_BAD {
            return PF_BAD;
        }
        let c = pf_cmp(bufaddr(pf_dk), key);
        if c == 1 {
            rlp_copy_from(val, 32, 0, bufaddr(pf_dv), 32, 0, 32);
            return 1;
        }
        if c == 2 {
            return 0;
        }
        rlp_copy_from(bufaddr(pf_dp), 32, 0, bufaddr(pf_dk), 32, 0, 32);
        pos = wadd(pos, sz);
        i = i + 1;
    }
    return 0;
}

// --- FP -------------------------------------------------------------------------

@span(pg, psz, owner, 32, first, 32) fn pf_fp_init(pg: u64, psz: u64, owner: u64, first: u64) -> u64 {
    pf_page_init(pg, psz, PageKind.Fp, 0, PF_FPH, owner);
    rlp_copy_from(pg, psz, PF_HDR, first, 32, 0, 32);
    return 0;
}

// Append the raw slot key raw (32 bytes): 1, or 0 when it does not fit.
@span(pg, psz, raw, 32) fn pf_fp_add(pg: u64, psz: u64, raw: u64) -> u64 {
    let n = pf_n(pg, psz);
    let end = pf_end(pg, psz);
    let z = pf_lz(raw);
    let rl = 32 - z;
    if n >= PF_PMAX - 1 || end > psz || 1 + rl > psz - end {
        return 0;
    }
    pf_w8(pg, psz, end, rl);
    rlp_copy_from(pg, psz, end + 1, raw, 32, z, rl);
    pf_w16(pg, psz, 2, n + 1);
    pf_w16(pg, psz, 4, end + 1 + rl);
    return 1;
}

// Decode FP page pg to out (32-byte raw keys, left-padded): the count, or
// PF_BAD.
@span(pg, psz, out, ocap) fn pf_fp_decode(pg: u64, psz: u64, out: u64, ocap: u64) -> u64 {
    if pf_page_ok(pg, psz, PageKind.Fp) == 0 {
        return PF_BAD;
    }
    let n = pf_n(pg, psz);
    let end = pf_end(pg, psz);
    if end < PF_FPH || end > psz || n > ocap / 32 {
        return PF_BAD;
    }
    let pos = PF_FPH;
    let i = 0;
    while i < n && i < PF_PMAX fuel PF_PFUEL {
        if pos >= end {
            return PF_BAD;
        }
        let rl = pf_r8(pg, psz, pos);
        if rl > 32 || wsub(wsub(end, pos), 1) < rl {
            return PF_BAD;
        }
        let r = mpt_sl(out, ocap, i * 32, 32);
        pf_zero(r, 32 - rl);
        rlp_copy_from(r, 32, 32 - rl, pg, psz, pos + 1, rl);
        pos = pos + 1 + rl;
        i = i + 1;
    }
    if pos != end {
        return PF_BAD;
    }
    return n;
}

// --- FA -------------------------------------------------------------------------

var pf_ab: [u8; 32];

@span(pg, psz) fn pf_fa_init(pg: u64, psz: u64) -> u64 {
    pf_zero(bufaddr(pf_ab), 32);
    pf_page_init(pg, psz, PageKind.Fa, 0, PF_HDR, bufaddr(pf_ab));
    return 0;
}

// The LEB128 size of v.
@total fn pf_leb_n(v: u64) -> u64 {
    let n = 1;
    let x = v >> 7;
    while x != 0 && n < 10 fuel 10 {
        n = n + 1;
        x = x >> 7;
    }
    return n;
}

// The size of the FA entry for record a after sp shared key bytes.
@halts("unreviewed") @span(a, PF_AR) fn pf_fa_esz(a: u64, sp: u64) -> u64 {
    if sp > 32 {
        return pf_halt(PF_HALT);
    }
    let fl = pf_r8(a, PF_AR, 72);
    let s = 1 + (32 - sp) + pf_leb_n(pf_r64(a, PF_AR, 32)) + 1 + (32 - pf_lz(a + 40)) + 1;
    if fl & 1 != 0 {
        s = s + 32;
    }
    if fl & 2 != 0 {
        s = s + 32;
    }
    if fl & 4 != 0 {
        s = s + 32;
    }
    if fl & 8 != 0 {
        s = s + 20;
    }
    return s;
}

// Append account record a (PF_AR bytes): 1, or 0 when it does not fit.
@span(pg, psz, a, PF_AR) fn pf_fa_add(pg: u64, psz: u64, a: u64) -> u64 {
    let n = pf_n(pg, psz);
    let end = pf_end(pg, psz);
    let sp = 0;
    if n > 0 {
        if pf_cmp(bufaddr(pf_prev), a) != 0 {
            return pf_halt(PF_HALT);
        }
        sp = pf_lcp(bufaddr(pf_prev), a);
        if sp > 31 {
            return pf_halt(PF_HALT);
        }
    }
    let fl = pf_r8(a, PF_AR, 72);
    if fl > 15 {
        return pf_halt(PF_HALT);
    }
    let esz = pf_fa_esz(a, sp);
    if pf_room(psz, n, end, esz) == 0 {
        return 0;
    }
    let o = end;
    pf_w8(pg, psz, o, sp);
    rlp_copy_from(pg, psz, o + 1, a, PF_AR, sp, 32 - sp);
    o = o + 33 - sp;
    let v = pf_r64(a, PF_AR, 32);
    let k = 0;
    while k < 10 fuel 10 {
        let b = v & 127;
        v = v >> 7;
        if v != 0 {
            b = b | 128;
        }
        pf_w8(pg, psz, o, b);
        o = o + 1;
        k = k + 1;
        if v == 0 {
            break;
        }
    }
    let bz = pf_lz(a + 40);
    pf_w8(pg, psz, o, 32 - bz);
    rlp_copy_from(pg, psz, o + 1, a, PF_AR, 40 + bz, 32 - bz);
    o = o + 1 + 32 - bz;
    pf_w8(pg, psz, o, fl);
    o = o + 1;
    let f = 0;
    while f < 3 fuel 3 {
        if (fl >> f) & 1 != 0 {
            rlp_copy_from(pg, psz, o, a, PF_AR, 80 + 32 * f, 32);
            o = wadd(o, 32);
        }
        f = f + 1;
    }
    if fl & 8 != 0 {
        rlp_copy_from(pg, psz, o, a, PF_AR, 176, 20);
        o = wadd(o, 20);
    }
    if o != end + esz {
        return pf_halt(PF_HALT);
    }
    pf_w16(pg, psz, wsub(psz, 2 * (n + 1)), end);
    pf_w16(pg, psz, 2, n + 1);
    pf_w16(pg, psz, 4, end + esz);
    rlp_copy_from(bufaddr(pf_prev), 32, 0, a, PF_AR, 0, 32);
    return 1;
}

// Decode the FA entry at off (after the previous key in pf_dp) to the
// record a: its size, or PF_BAD.
@span(pg, psz, a, PF_AR) fn pf_fa_ent(pg: u64, psz: u64, off: Off, end: u64, a: u64) -> u64 {
    if end > psz || off >= end {
        return PF_BAD;
    }
    pf_zero(a, PF_AR);
    let sp = pf_r8(pg, psz, off);
    if sp > 31 || end - off < 33 - sp {
        return PF_BAD;
    }
    rlp_copy_from(a, PF_AR, 0, bufaddr(pf_dp), 32, 0, sp);
    rlp_copy_from(a, PF_AR, sp, pg, psz, off + 1, 32 - sp);
    let o = off + 33 - sp;
    let v = 0;
    let k = 0;
    let more = 1;
    while more == 1 && k < 10 fuel 10 {
        if o >= end {
            return PF_BAD;
        }
        let b = pf_r8(pg, psz, o);
        v = v | ((b & 127) << (7 * k));
        o = o + 1;
        k = k + 1;
        if b < 128 {
            more = 0;
        }
    }
    if more == 1 {
        return PF_BAD;
    }
    pf_w64(a, PF_AR, 32, v);
    if o >= end {
        return PF_BAD;
    }
    let bl = pf_r8(pg, psz, o);
    if bl > 32 || wsub(wsub(end, o), 1) < bl {
        return PF_BAD;
    }
    rlp_copy_from(a, PF_AR, 72 - bl, pg, psz, o + 1, bl);
    o = o + 1 + bl;
    if o >= end {
        return PF_BAD;
    }
    let fl = pf_r8(pg, psz, o);
    if fl > 15 {
        return PF_BAD;
    }
    pf_w8(a, PF_AR, 72, fl);
    o = o + 1;
    let f = 0;
    while f < 3 fuel 3 {
        if (fl >> f) & 1 != 0 {
            if o > end || end - o < 32 {
                return PF_BAD;
            }
            rlp_copy_from(a, PF_AR, 80 + 32 * f, pg, psz, o, 32);
            o = wadd(o, 32);
        }
        f = f + 1;
    }
    if fl & 8 != 0 {
        if o > end || end - o < 20 {
            return PF_BAD;
        }
        rlp_copy_from(a, PF_AR, 176, pg, psz, o, 20);
        o = wadd(o, 20);
    }
    return wsub(o, off);
}

// Decode every entry of FA page pg to out (PF_AR-byte records): the count,
// or PF_BAD.
@span(pg, psz, out, ocap) fn pf_fa_decode(pg: u64, psz: u64, out: u64, ocap: u64) -> u64 {
    if pf_page_ok(pg, psz, PageKind.Fa) == 0 {
        return PF_BAD;
    }
    return pf_fa_decode_v(pg, psz, out, ocap);
}

// pf_fa_decode of a page whose kind and checksum the caller checked.
@span(pg, psz, out, ocap) fn pf_fa_decode_v(pg: u64, psz: u64, out: u64, ocap: u64) -> u64 {
    if pf_psz_ok(psz) == 0 || pf_r8(pg, psz, 0) != PageKind.Fa {
        return PF_BAD;
    }
    let n = pf_n(pg, psz);
    let end = pf_end(pg, psz);
    if end < PF_HDR || 2 * n > psz || end > wsub(psz, 2 * n) || n > ocap / PF_AR {
        return PF_BAD;
    }
    let pos = PF_HDR;
    let i = 0;
    while i < n && i < PF_PMAX fuel PF_PFUEL {
        if pf_r16(pg, psz, wsub(psz, 2 * (i + 1))) != pos {
            return PF_BAD;
        }
        let r = mpt_sl(out, ocap, i * PF_AR, PF_AR);
        let sz = pf_fa_ent(pg, psz, pos, end, r);
        if sz == PF_BAD {
            return PF_BAD;
        }
        if i == 0 {
            if pf_r8(pg, psz, pos) != 0 {
                return PF_BAD;
            }
        } else if pf_cmp(bufaddr(pf_dp), r) != 0 {
            return PF_BAD;
        }
        rlp_copy_from(bufaddr(pf_dp), 32, 0, r, PF_AR, 0, 32);
        pos = wadd(pos, sz);
        i = i + 1;
    }
    if pos != end {
        return PF_BAD;
    }
    return n;
}

// --- index ----------------------------------------------------------------------

// key8 of a 32-byte owner and 32-byte key: owner[0..4) key[0..4), big-endian.
@total @span(o, 32, k, 32) fn pf_key8(o: u64, k: u64) -> u64 {
    let v = 0;
    let i = 0;
    while i < 4 fuel 4 {
        v = (v << 8) | load8(o + i);
        i = i + 1;
    }
    i = 0;
    while i < 4 fuel 4 {
        v = (v << 8) | load8(k + i);
        i = i + 1;
    }
    return v;
}

// Entry i of the index ix[0..cap): key8, page id, checksum.
@halts("unreviewed") @span(ix, cap) fn pf_ix_put(ix: u64, cap: u64, i: u64, key8: u64, pid: u64, cs: u64) -> u64 {
    if i >= cap / PF_IE {
        return pf_halt(PF_HALT);
    }
    pf_w64(ix, cap, i * PF_IE, key8);
    pf_w32(ix, cap, i * PF_IE + 8, pid & 0xFFFFFFFF);
    pf_w32(ix, cap, i * PF_IE + 12, cs & 0xFFFFFFFF);
    return 0;
}

@halts("unreviewed") @span(ix, cap) fn pf_ix_key(ix: u64, cap: u64, i: u64) -> u64 {
    if i >= cap / PF_IE {
        return pf_halt(PF_HALT);
    }
    return pf_r64(ix, cap, i * PF_IE);
}

@halts("unreviewed") @span(ix, cap) fn pf_ix_pid(ix: u64, cap: u64, i: u64) -> u64 {
    if i >= cap / PF_IE {
        return pf_halt(PF_HALT);
    }
    return pf_r32(ix, cap, i * PF_IE + 8);
}

@halts("unreviewed") @span(ix, cap) fn pf_ix_cs(ix: u64, cap: u64, i: u64) -> u64 {
    if i >= cap / PF_IE {
        return pf_halt(PF_HALT);
    }
    return pf_r32(ix, cap, i * PF_IE + 12);
}

// The last of the n entries with key8 <= k (0 when none is): the page a key
// would be in; callers step back over equal key8s by the page's first key.
@halts("unreviewed") @span(ix, cap) fn pf_ix_find(ix: u64, cap: u64, n: u64, k: u64) -> u64 {
    if n > cap / PF_IE {
        return pf_halt(PF_HALT);
    }
    let lo = 0;
    let hi = n;
    let it = 0;
    while lo < hi && it < 64 fuel 64 {
        it = it + 1;
        let mid = wadd(lo, wsub(hi, lo) / 2);
        if pf_ix_key(ix, cap, mid) <= k {
            lo = wadd(mid, 1);
        } else {
            hi = mid;
        }
    }
    if lo == 0 {
        return 0;
    }
    return lo - 1;
}

// The first of the n entries with key8 >= k (n when none is).
@halts("unreviewed") @span(ix, cap) fn pf_ix_lower(ix: u64, cap: u64, n: u64, k: u64) -> u64 {
    if n > cap / PF_IE {
        return pf_halt(PF_HALT);
    }
    let lo = 0;
    let hi = n;
    let it = 0;
    while lo < hi && it < 64 fuel 64 {
        it = it + 1;
        let mid = wadd(lo, wsub(hi, lo) / 2);
        if pf_ix_key(ix, cap, mid) < k {
            lo = wadd(mid, 1);
        } else {
            hi = mid;
        }
    }
    return lo;
}

// --- trie: leaves and nodes ---------------------------------------------------

var pf_path: [u8; 64];
var pf_hpb: [u8; 40];
var pf_ev: [u8; 160];
var pf_leaf: [u8; 256];
var pf_nb: [u8; 600];
var pf_xb: [u8; 80];
var pf_r33: [u8; 33];
var pf_pay: [u8; 39200];
var pf_payn: [u64; PF_REC];
@range(1000000000) var pf_mis: u64;
var pf_code0: [u8; 32];
var pf_root0: [u8; 32];

// The 4 big-endian words a, b, c, e at p[0..32).
@total @span(p, 32) fn pf_w4be(p: u64, a: u64, b: u64, c: u64, e: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        store8(p + i, (a >> (56 - 8 * i)) & 255);
        store8(p + 8 + i, (b >> (56 - 8 * i)) & 255);
        store8(p + 16 + i, (c >> (56 - 8 * i)) & 255);
        store8(p + 24 + i, (e >> (56 - 8 * i)) & 255);
        i = i + 1;
    }
    return 0;
}

// keccak of empty code and the empty trie's root.
@total fn pf_consts() -> u64 {
    pf_w4be(bufaddr(pf_code0), 0xc5d2460186f7233c, 0x927e7db2dcc703c0, 0xe500b653ca82273b, 0x7bfad8045d85a470);
    pf_w4be(bufaddr(pf_root0), 0x56e81f171bcc55a6, 0xff8345e692c0f86e, 0x5b48e01b996cadc0, 0x01622fb5e363b421);
    return 0;
}

// The RLP string of the hex-prefix encoding of nibbles [s, 64) of key k
// (leaf) at buf[off..]: its length.
@span(buf, cap, k, 32) fn pf_hp_key(buf: u64, cap: u64, off: Off, k: u64, s: u64) -> u64 {
    if s > 64 {
        return pf_halt(PF_HALT);
    }
    let n = 64 - s;
    let i = s;
    let o = 1;
    if n % 2 == 1 {
        pf_hpb[0] = 0x30 | pf_nib(k, s);
        i = s + 1;
    } else {
        pf_hpb[0] = 0x20;
    }
    while i < 64 && o < 33 fuel 33 {
        pf_hpb[o] = (pf_nib(k, i) << 4) | pf_nib(k, i + 1);
        o = o + 1;
        i = i + 2;
    }
    return rlp_put_bytes_s(buf, cap, off, bufaddr(pf_hpb), o);
}

// The same for pf_path's nibbles [s, t) (an extension).
@span(buf, cap) fn pf_hp_path(buf: u64, cap: u64, off: Off, s: u64, t: u64) -> u64 {
    if s > t || t > 64 {
        return pf_halt(PF_HALT);
    }
    let n = t - s;
    let i = s;
    let o = 1;
    if n % 2 == 1 {
        pf_hpb[0] = 0x10 | (pf_path[s] & 15);
        i = s + 1;
    } else {
        pf_hpb[0] = 0;
    }
    while i + 1 < t && o < 33 fuel 33 {
        pf_hpb[o] = ((pf_path[i] & 15) << 4) | (pf_path[i + 1] & 15);
        o = o + 1;
        i = i + 2;
    }
    return rlp_put_bytes_s(buf, cap, off, bufaddr(pf_hpb), o);
}

// The leaf value of record r to pf_ev: for a storage record (kind 0, the
// value at 32) the RLP of the value, for an account record (kind 1, PF_AR
// bytes) the account's RLP list, its storage root and code hash defaulted
// when absent, and its TIP-1108 commitment as the string 0x00 || cc (0xa1
// 0x00, 32 bytes; store/state.tl st_put_ext) when fl & 4 and it is not
// zero. Its length.
var pf_ap: [u8; 160];

@span(r, rl) fn pf_leaf_val(r: u64, rl: u64, kind: u64) -> u64 {
    if kind == 0 {
        if rl < 64 {
            return pf_halt(PF_HALT);
        }
        return rlp_put_uint_be_s(bufaddr(pf_ev), 160, 0, r + 32, 32);
    }
    if rl < PF_AR {
        return pf_halt(PF_HALT);
    }
    let fl = pf_r8(r, rl, 72);
    let o = rlp_put_u64_s(bufaddr(pf_ap), 128, 0, pf_r64(r, rl, 32));
    if o > 10 {
        return pf_halt(PF_HALT);
    }
    o = o + rlp_put_uint_be_s(bufaddr(pf_ap), 128, o, r + 40, 32);
    if o > 44 {
        return pf_halt(PF_HALT);
    }
    pf_ap[o] = 0xa0;
    if fl & 2 != 0 {
        rlp_copy_from(bufaddr(pf_ap), 160, o + 1, r, rl, 112, 32);
    } else {
        rlp_copy_from(bufaddr(pf_ap), 160, o + 1, bufaddr(pf_root0), 32, 0, 32);
    }
    o = o + 33;
    pf_ap[o] = 0xa0;
    if fl & 1 != 0 {
        rlp_copy_from(bufaddr(pf_ap), 160, o + 1, r, rl, 80, 32);
    } else {
        rlp_copy_from(bufaddr(pf_ap), 160, o + 1, bufaddr(pf_code0), 32, 0, 32);
    }
    o = o + 33;
    if fl & 4 != 0 && pf_lz(r + 144) < 32 {
        pf_ap[o] = 0xa1;
        pf_ap[o + 1] = 0;
        rlp_copy_from(bufaddr(pf_ap), 160, o + 2, r, rl, 144, 32);
        o = o + 34;
    }
    return mpt_wrap_s(bufaddr(pf_ev), 160, 0, bufaddr(pf_ap), o);
}

// The reference to the leaf for record r below s nibbles, to out (33
// bytes): its length (33, or the leaf itself when under 32 bytes).
@span(r, rl, out, 33) fn pf_leaf_ref(r: u64, rl: u64, kind: u64, s: u64, out: u64) -> u64 {
    if rl < 32 {
        return pf_halt(PF_HALT);
    }
    let el = pf_leaf_val(r, rl, kind);
    if el > 160 {
        return pf_halt(PF_HALT);
    }
    let hl = pf_hp_key(bufaddr(pf_nb), 600, 0, r, s);
    if hl > 40 {
        return pf_halt(PF_HALT);
    }
    let vl = rlp_put_bytes_s(bufaddr(pf_nb), 600, hl, bufaddr(pf_ev), el);
    if vl > 170 {
        return pf_halt(PF_HALT);
    }
    let o = mpt_wrap_s(bufaddr(pf_leaf), 256, 0, bufaddr(pf_nb), hl + vl);
    if o > 256 {
        return pf_halt(PF_HALT);
    }
    return mpt_ref(out, bufaddr(pf_leaf), o);
}

// Finish a branch whose children's references (or 0x80) are level lvl's
// pn payload bytes, reached by pf_path[d..dd) as an extension when dd > d:
// its reference to out (33 bytes), and its length.
@span(out, 33) fn pf_node_fin(lvl: u64, pn: u64, d: u64, dd: u64, out: u64) -> u64 {
    if lvl >= PF_REC || pn > PF_PAY || d > dd || dd >= 64 {
        return pf_halt(PF_HALT);
    }
    let pay = mpt_sl(bufaddr(pf_pay), 39200, lvl * PF_PAY, pn);
    let bl = mpt_wrap_s(bufaddr(pf_nb), 600, 0, pay, pn);
    if bl > 600 {
        return pf_halt(PF_HALT);
    }
    if dd == d {
        return mpt_ref(out, bufaddr(pf_nb), bl);
    }
    let rl = mpt_ref(bufaddr(pf_r33), bufaddr(pf_nb), bl);
    let hl = pf_hp_path(bufaddr(pf_xb), 80, 0, d, dd);
    if hl > 40 || rl > 33 {
        return pf_halt(PF_HALT);
    }
    rlp_copy_from(bufaddr(pf_xb), 80, hl, bufaddr(pf_r33), 33, 0, rl);
    let o = mpt_wrap_s(bufaddr(pf_leaf), 256, 0, bufaddr(pf_xb), hl + rl);
    if o > 256 {
        return pf_halt(PF_HALT);
    }
    return mpt_ref(out, bufaddr(pf_leaf), o);
}

// The root hash of a reference of rl bytes at ref: the hash it holds, or
// the keccak of the node itself when it is under 32 bytes.
@span(ref, 33, out, 32) fn pf_root_of(ref: u64, rl: u64, out: u64) -> u64 {
    if rl == 33 {
        rlp_copy_from(out, 32, 0, ref, 33, 1, 32);
        return 0;
    }
    if rl > 33 {
        return pf_halt(PF_HALT);
    }
    st_keccak256(ref, rl, out);
    return 0;
}

@total fn pf_pop16(m: u64) -> u64 {
    let c = 0;
    let i = 0;
    while i < 16 fuel 16 {
        c = wadd(c, (m >> i) & 1);
        i = i + 1;
    }
    return c;
}

// --- TP stream ----------------------------------------------------------------

// The open trie's pages: pf_tb_np pages of pf_tb_psz bytes from the
// stream's start, the last one open (pf_tb_end its end).
@range(1099511627776) var pf_tb_np: u64;
var pf_tb_end: u64;
var pf_tb_psz: u64;
var pf_tb_fl: u64;
var pf_town: [u8; 32];
@range(1099511627776) var pf_tb_nodes: u64;

// Open the stream of trie owner's TP pages (flags 1: the account trie).
@span(owner, 32) fn pf_tp_begin(psz: u64, owner: u64, flags: u64) -> u64 {
    if pf_psz_ok(psz) == 0 {
        return pf_halt(PF_HALT);
    }
    pf_tb_np = 0;
    pf_tb_end = 0;
    pf_tb_psz = psz;
    pf_tb_fl = flags & 1;
    pf_tb_nodes = 0;
    rlp_copy_from(bufaddr(pf_town), 32, 0, owner, 32, 0, 32);
    return 0;
}

// Room for a node of sz bytes whose position has depth d: its offset in
// the stream tb[0..tcap), opening a page (its header naming pf_path[0..d))
// when the open one is full.
@span(tb, tcap) fn pf_tp_reserve(tb: u64, tcap: u64, sz: u64, d: u64) -> u64 {
    let psz = pf_tb_psz;
    if pf_psz_ok(psz) == 0 || sz > wsub(psz, PF_TPH) || d > 64 {
        return pf_halt(PF_HALT);
    }
    let np = pf_tb_np;
    if np > PF_LMAX / PF_PMAX {
        return pf_halt(PF_HALT);
    }
    let e = pf_tb_end;
    if np == 0 || e > psz || sz > psz - e {
        let pn0 = mpt_sl(tb, tcap, wmul(np, psz), psz);
        pf_page_init(pn0, psz, PageKind.Tp, pf_tb_fl, PF_TPH, bufaddr(pf_town));
        pf_w8(pn0, psz, 48, d);
        let i = 0;
        while i < d && i < 64 fuel 64 {
            let b = pf_r8(pn0, psz, 49 + i / 2);
            if i % 2 == 0 {
                b = b | ((pf_path[i] & 15) << 4);
            } else {
                b = b | (pf_path[i] & 15);
            }
            pf_w8(pn0, psz, 49 + i / 2, b);
            i = i + 1;
        }
        np = np + 1;
        pf_tb_np = np;
        e = PF_TPH;
    }
    let pg = mpt_sl(tb, tcap, wmul(wsub(np, 1), psz), psz);
    pf_w16(pg, psz, 2, wadd(pf_n(pg, psz), 1));
    pf_w16(pg, psz, 4, wadd(e, sz));
    pf_tb_end = wadd(e, sz);
    if pf_tb_nodes < 1099511627776 {
        pf_tb_nodes = pf_tb_nodes + 1;
    }
    return wadd(wmul(wsub(np, 1), psz), e);
}

// Seal the stream's pages: their count.
@span(tb, tcap) fn pf_tp_finish(tb: u64, tcap: u64, gen: u64) -> u64 {
    let psz = pf_tb_psz;
    let np = pf_tb_np;
    if pf_psz_ok(psz) == 0 || np > PF_LMAX / PF_PMAX {
        return pf_halt(PF_HALT);
    }
    let i = 0;
    while i < np fuel PF_LMAX {
        pf_seal(mpt_sl(tb, tcap, wmul(i, psz), psz), psz, gen);
        i = i + 1;
    }
    return np;
}

// The end of the run of records from i (< hi) whose nibble dd is c.
@span(recs, rcap) fn pf_run_end(recs: u64, rcap: u64, rsz: u64, i: u64, hi: u64, dd: u64, c: u64) -> u64 {
    let j = wadd(i, 1);
    let it = 0;
    let go = 1;
    while go == 1 && j < hi && it < PF_LMAX fuel PF_LMAX {
        it = it + 1;
        if pf_nib(mpt_sl(recs, rcap, wmul(j, rsz), 32), dd) == c {
            j = wadd(j, 1);
        } else {
            go = 0;
        }
    }
    return j;
}

// A child reference of rl bytes at slot (33) in its 32-byte stored form at
// pf_hc: the hash, or an embedded node (under 32 bytes) zero-padded.
var pf_hc: [u8; 32];

@span(slot, 33) fn pf_ref32(slot: u64, rl: u64) -> u64 {
    pf_zero(bufaddr(pf_hc), 32);
    if rl == 33 {
        rlp_copy_from(bufaddr(pf_hc), 32, 0, slot, 33, 1, 32);
        return 0;
    }
    if rl > 31 {
        return pf_halt(PF_HALT);
    }
    rlp_copy_from(bufaddr(pf_hc), 32, 0, slot, 33, 0, rl);
    return 0;
}

// --- trie builder ----------------------------------------------------------------

// The node for records [lo, hi) (at least 2) of recs (rsz-byte records,
// key first) sharing their first d nibbles: its record goes to the TP
// stream tb (pre-order: reserved before its children, their hashes filled
// in after), its reference to out (33 bytes); returns the reference's
// length. r bounds the recursion: a level per nibble.
@rec(PF_REC) @span(recs, rcap, tb, tcap, out, 33) fn pf_tb_node(r: u64, recs: u64, rcap: u64, rsz: u64, kind: u64, lo: u64, hi: u64, d: u64, tb: u64, tcap: u64, out: u64) -> u64 {
    if r == 0 || r > PF_REC {
        return pf_halt(PF_HALT);
    }
    if lo >= hi || hi - lo < 2 || d >= 64 || rsz < 32 || hi > rcap / rsz {
        return pf_halt(PF_HALT);
    }
    let lvl = PF_REC - r;
    let a = mpt_sl(recs, rcap, wmul(lo, rsz), 32);
    let b = mpt_sl(recs, rcap, wmul(wsub(hi, 1), rsz), 32);
    let dd = pf_lcpn(a, b);
    if dd < d || dd >= 64 {
        return pf_halt(PF_HALT);
    }
    let j = d;
    while j < dd && j < 64 fuel 64 {
        pf_path[j] = pf_nib(a, j);
        j = j + 1;
    }
    let state = 0;
    let branch = 0;
    let i = lo;
    let it = 0;
    while i < hi && it < PF_LMAX fuel PF_LMAX {
        it = it + 1;
        let c = pf_nib(mpt_sl(recs, rcap, wmul(i, rsz), 32), dd);
        j = pf_run_end(recs, rcap, rsz, i, hi, dd, c);
        state = state | (1 << c);
        if wsub(j, i) >= 2 {
            branch = branch | (1 << c);
        }
        i = j;
    }
    let el = dd - d;
    let xb = (el + 1) / 2;
    let sz = wadd(5 + xb, wmul(32, pf_pop16(branch)));
    let off = pf_tp_reserve(tb, tcap, sz, d);
    let nr = mpt_sl(tb, tcap, off, sz);
    pf_w16(nr, sz, 0, state);
    pf_w16(nr, sz, 2, branch);
    pf_w8(nr, sz, 4, el);
    j = 0;
    while j < el && j < 64 fuel 64 {
        let q = pf_r8(nr, sz, 5 + j / 2);
        if j % 2 == 0 {
            q = q | ((pf_path[(d + j) & 63] & 15) << 4);
        } else {
            q = q | (pf_path[(d + j) & 63] & 15);
        }
        pf_w8(nr, sz, 5 + j / 2, q);
        j = j + 1;
    }
    let pn = 0;
    let k = 0;
    let c = 0;
    i = lo;
    while c < 16 fuel 16 {
        if pn > PF_PAY - 34 {
            return pf_halt(PF_HALT);
        }
        let slot = mpt_sl(bufaddr(pf_pay), 39200, lvl * PF_PAY + pn, 33);
        if (state >> c) & 1 == 0 {
            pf_w8(slot, 33, 0, 0x80);
            pn = pn + 1;
        } else {
            j = pf_run_end(recs, rcap, rsz, i, hi, dd, c);
            pf_path[dd & 63] = c;
            let rl = 0;
            if wsub(j, i) == 1 {
                rl = pf_leaf_ref(mpt_sl(recs, rcap, wmul(i, rsz), rsz), rsz, kind, dd + 1, slot);
            } else {
                rl = pf_tb_node(r - 1, recs, rcap, rsz, kind, i, j, dd + 1, tb, tcap, slot);
                if k >= 16 {
                    return pf_halt(PF_HALT);
                }
                pf_ref32(slot, rl);
                rlp_copy_from(nr, sz, 5 + xb + 32 * k, bufaddr(pf_hc), 32, 0, 32);
                k = k + 1;
            }
            if rl > 33 {
                return pf_halt(PF_HALT);
            }
            pn = pn + rl;
            i = j;
        }
        c = c + 1;
    }
    pf_w8(mpt_sl(bufaddr(pf_pay), 39200, lvl * PF_PAY + pn, 1), 1, 0, 0x80);
    return pf_node_fin(lvl, pn + 1, d, dd, out);
}

// The root of the trie over the n sorted records of recs to out (32
// bytes), its branch nodes to the TP stream (pf_tp_begin first).
@span(recs, rcap, tb, tcap, out, 32) fn pf_tb_root(recs: u64, rcap: u64, rsz: u64, kind: u64, n: u64, tb: u64, tcap: u64, out: u64) -> u64 {
    pf_consts();
    if n == 0 {
        rlp_copy_from(out, 32, 0, bufaddr(pf_root0), 32, 0, 32);
        return 0;
    }
    if rsz < 32 || n > rcap / rsz {
        return pf_halt(PF_HALT);
    }
    let rl = 0;
    if n == 1 {
        rl = pf_leaf_ref(mpt_sl(recs, rcap, 0, rsz), rsz, kind, 0, bufaddr(pf_r33));
    } else {
        rl = pf_tb_node(PF_REC, recs, rcap, rsz, kind, 0, n, 0, tb, tcap, bufaddr(pf_r33));
    }
    pf_root_of(bufaddr(pf_r33), rl, out);
    return 0;
}

// --- trie verifier ---------------------------------------------------------------

// The cursor over a trie's TP pages (pf_tv_np of them in tb) and its
// leaves (pf_tv_ln decoded records): every stored hash is checked against
// the hash rebuilt from the pages below it and the leaves, every page's
// checksum, position and path; pf_mis counts what differs.
var pf_tv_pg: u64;
var pf_tv_off: Off;
var pf_tv_left: u64;
var pf_tv_np: u64;
var pf_tv_li: u64;
var pf_tv_ln: u64;
var pf_tv_psz: u64;

@total fn pf_miss() -> u64 {
    if pf_mis < 1000000000 {
        pf_mis = pf_mis + 1;
    }
    return 0;
}

// Rebuild the node at the cursor, whose position has depth d: its
// reference to out (33 bytes) and its length, or PF_BAD.
@rec(PF_REC) @span(lv, lcap, tb, tcap, out, 33) fn pf_tv_node(r: u64, lv: u64, lcap: u64, lsz: u64, kind: u64, d: u64, tb: u64, tcap: u64, out: u64) -> u64 {
    if r == 0 || r > PF_REC || d >= 64 || lsz < 32 {
        return PF_BAD;
    }
    let lvl = PF_REC - r;
    let psz = pf_tv_psz;
    if pf_psz_ok(psz) == 0 {
        return PF_BAD;
    }
    if pf_tv_left == 0 {
        if pf_tv_pg >= pf_tv_np || pf_tv_np > PF_LMAX / PF_PMAX {
            return PF_BAD;
        }
        let pv0 = mpt_sl(tb, tcap, wmul(pf_tv_pg, psz), psz);
        if pf_page_ok(pv0, psz, PageKind.Tp) == 0 {
            return PF_BAD;
        }
        if pf_r8(pv0, psz, 48) != d {
            pf_miss();
        }
        let i = 0;
        while i < d && i < 64 fuel 64 {
            let b = pf_r8(pv0, psz, 49 + i / 2);
            if i % 2 == 0 {
                b = b >> 4;
            }
            if (b & 15) != pf_path[i] {
                pf_miss();
            }
            i = i + 1;
        }
        pf_tv_left = pf_n(pv0, psz);
        pf_tv_off = PF_TPH;
        if pf_tv_left == 0 || pf_end(pv0, psz) > psz {
            return PF_BAD;
        }
        pf_tv_pg = wadd(pf_tv_pg, 1);
    }
    if pf_tv_pg == 0 || pf_tv_off > psz || psz - pf_tv_off < 5 {
        return PF_BAD;
    }
    let pg = mpt_sl(tb, tcap, wmul(wsub(pf_tv_pg, 1), psz), psz);
    let end = pf_end(pg, psz);
    let off = pf_tv_off;
    if off > end || end - off < 5 {
        return PF_BAD;
    }
    let state = pf_r16(pg, psz, off);
    let branch = pf_r16(pg, psz, off + 2);
    let el = pf_r8(pg, psz, off + 4);
    if (branch & state) != branch || pf_pop16(state) < 2 || d + el >= 64 {
        return PF_BAD;
    }
    let xb = (el + 1) / 2;
    let sz = wadd(5 + xb, wmul(32, pf_pop16(branch)));
    if end - off < sz {
        return PF_BAD;
    }
    let dd = d + el;
    let j = 0;
    while j < el && j < 64 fuel 64 {
        let q = pf_r8(pg, psz, off + 5 + j / 2);
        if j % 2 == 0 {
            q = q >> 4;
        }
        pf_path[(d + j) & 63] = q & 15;
        j = j + 1;
    }
    let habs = wadd(wadd(wmul(wsub(pf_tv_pg, 1), psz), off), 5 + xb);
    pf_tv_off = off + sz;
    pf_tv_left = wsub(pf_tv_left, 1);
    let pn = 0;
    let k = 0;
    let c = 0;
    while c < 16 fuel 16 {
        if pn > PF_PAY - 34 {
            return PF_BAD;
        }
        let slot = mpt_sl(bufaddr(pf_pay), 39200, lvl * PF_PAY + pn, 33);
        if (state >> c) & 1 == 0 {
            pf_w8(slot, 33, 0, 0x80);
            pn = pn + 1;
        } else {
            pf_path[dd & 63] = c;
            let rl = 0;
            if (branch >> c) & 1 != 0 {
                rl = pf_tv_node(r - 1, lv, lcap, lsz, kind, dd + 1, tb, tcap, slot);
                if rl == PF_BAD {
                    return PF_BAD;
                }
                let h = mpt_sl(tb, tcap, wadd(habs, wmul(32, k)), 32);
                if rl > 33 {
                    return PF_BAD;
                }
                pf_ref32(slot, rl);
                if pf_cmp(h, bufaddr(pf_hc)) != 1 {
                    pf_miss();
                }
                k = wadd(k, 1);
            } else {
                let li = pf_tv_li;
                if li >= pf_tv_ln || li >= lcap / lsz {
                    return PF_BAD;
                }
                let e = mpt_sl(lv, lcap, wmul(li, lsz), lsz);
                let m = 0;
                while m <= dd && m < 64 fuel 65 {
                    if pf_nib(e, m) != pf_path[m] {
                        pf_miss();
                    }
                    m = m + 1;
                }
                rl = pf_leaf_ref(e, lsz, kind, dd + 1, slot);
                pf_tv_li = wadd(li, 1);
            }
            if rl > 33 {
                return PF_BAD;
            }
            pn = pn + rl;
        }
        c = c + 1;
    }
    pf_w8(mpt_sl(bufaddr(pf_pay), 39200, lvl * PF_PAY + pn, 1), 1, 0, 0x80);
    return pf_node_fin(lvl, pn + 1, d, dd, out);
}

// Rebuild the root of a trie from its np TP pages in tb and its ln decoded
// leaves lv (lsz-byte records, key first; kind as pf_leaf_val), to out:
// the mismatches found (0 when every page, hash and leaf agrees), or
// PF_BAD for a malformed page.
@span(lv, lcap, tb, tcap, out, 32) fn pf_tv_root(lv: u64, lcap: u64, lsz: u64, kind: u64, ln: u64, tb: u64, tcap: u64, np: u64, psz: u64, out: u64) -> u64 {
    pf_consts();
    pf_mis = 0;
    pf_tv_pg = 0;
    pf_tv_off = 0;
    pf_tv_left = 0;
    pf_tv_np = np;
    pf_tv_li = 0;
    pf_tv_ln = ln;
    pf_tv_psz = psz;
    if ln == 0 {
        if np != 0 {
            pf_miss();
        }
        rlp_copy_from(out, 32, 0, bufaddr(pf_root0), 32, 0, 32);
        return pf_mis;
    }
    if lsz < 32 || ln > lcap / lsz {
        return PF_BAD;
    }
    let rl = 0;
    if ln == 1 {
        if np != 0 {
            pf_miss();
        }
        rl = pf_leaf_ref(mpt_sl(lv, lcap, 0, lsz), lsz, kind, 0, bufaddr(pf_r33));
    } else {
        rl = pf_tv_node(PF_REC, lv, lcap, lsz, kind, 0, tb, tcap, bufaddr(pf_r33));
        if rl == PF_BAD {
            return PF_BAD;
        }
        if pf_tv_li != ln || pf_tv_left != 0 || pf_tv_pg != np {
            pf_miss();
        }
    }
    pf_root_of(bufaddr(pf_r33), rl, out);
    return pf_mis;
}
