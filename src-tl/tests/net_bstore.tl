// net/bstore.tl and net/resolver.tl serving history: the three marshal keys
// answered from the ring, the block store and the notarizations.
//
//   net_bstore DIR [CAPTURE]
//     builds a chain of TB_N synthetic Tempo blocks (TempoHeader around an
//     Ethereum header: parent hash, number, padding of varying length),
//     delivers each with its finalization (cw_encode_cert) the way the
//     validator does (block then certificate, certificate then block, some
//     heights without one: stored as ancestors), the last ones with their
//     notarizations, into a store at DIR/bstore-test.blocks; then:
//       history   500 Finalized{h}, 500 Block(d) and 300 Notarized{e, v}
//                 requests over the whole chain: every one answered with
//                 the exact bytes (Finalization || Block, decoded again with
//                 cw_decode_cert and rv_block_hash), Error only for heights
//                 stored without a certificate and views not kept
//       unknown   Block of an unknown digest, Finalized past the tip,
//                 Notarized of another epoch or an old view: Error
//       restart   the store reopened (ring emptied): re-indexed, the same
//                 answers, now all from the file
//       torn      a junk tail, a short body, a whole record with a bad
//                 checksum: each cut off at the next open, then a new
//                 record appended and found after another reopen
//       bounded   reopened with room for 256 entries: the newest are
//                 indexed and answer, the oldest are not
//       backfill  a second store holding heights 1..1000 and 1101..1200:
//                 the gap 1001..1100 is asked for with Finalized{h},
//                 highest first, one at a time, not while a block fetch
//                 is due; a forged certificate (rejected by the caller's
//                 check), a block that is not the payload, a block whose
//                 parent link breaks, an answer for another height and an
//                 Error are each refused and asked of the next peer; then
//                 every gap height answers Finalized exactly, and a wanted
//                 block the store holds comes from it (rv_local), not a
//                 fetch, and a walk back of 40 such blocks (each wanting
//                 its parent) drains 16 per turn, in order, across turns;
//                 then heights stored as ancestors (no
//                 certificate: Error for Finalized) are asked for again,
//                 a forged certificate and another block at the height
//                 refused, and every one answers Finalized exactly
//     CAPTURE (tests/net/resolver_p2p.txt): rv_binfo reads the height and
//     parent of every real Tempo block a Rust validator sent, and the
//     heights chain by parent hash.
// Counts on stdout; the reopen times on stderr.
//
//   net_bstore dump JOURNAL
//     opens a validator's store (JOURNAL.blocks) and answers Finalized{h}
//     for every height from 0 up to the highest indexed: prints "h CERT
//     DIGEST" (the Finalization part of the response in hex, the block's
//     hash) or "h -" (Error), to compare with what a Rust node holds
//     (consensus_getFinalization's certificate is hex(Finalization)).


const TB_N = 2000;
const TB_BCAP = 2048;
const TB_CCAP = 160;
const TB_NOTAR = 400;
const TB_NH = TB_N + 2;
// The buffers main maps (spans for the checker; getters below).
const TB_BSZ = TB_BCAP * (TB_N + 2);
const TB_DSZ = 32 * (TB_N + 2);
const TB_CSZ = TB_CCAP * (TB_N + 2);
const TB_TMPN = 4096;
const TB_REQN = 64;
const TB_DECN = 256;
const TB_RESPN = 8192;
const TB_PATHN = 4160;
const TB_RCAP = 16777216;
const TB_FCAP = 16777216;
const TB_MCAP = 1048576;
const TB_MAX = 1000000;

var tb_off: [u64; TB_N + 2];
@range(TB_BCAP) var tb_len: [u64; TB_N + 2];
@range(TB_CCAP) var tb_clen: [u64; TB_N + 2];
var tb_has: [u64; TB_N + 2];
var tb_blk: u64;
var tb_dig: u64;
var tb_cert: u64;
var tb_ncert: u64;
@range(TB_CCAP) var tb_nclen: [u64; TB_N + 2];
var tb_tmp: u64;
var tb_tmp2: u64;
var tb_req: u64;
var tb_dec: u64;
var tb_full: u64;
@capacity(TB_MAX, drop) var tb_pass: u64;
@capacity(TB_MAX, drop) var tb_fail: u64;
var tb_rng: u64;
var tb_name: [u8; 32] = "/bstore-test";
var tb_ext: [u8; 16] = ".blocks";

var tb_m_fin: [u8; 32] = "finalized answered";
var tb_m_fine: [u8; 32] = "finalized error (no cert)";
var tb_m_blk: [u8; 32] = "block answered";
var tb_m_not: [u8; 32] = "notarized answered";
var tb_m_note: [u8; 32] = "notarized error (old view)";
var tb_m_exact: [u8; 32] = "exact";
var tb_m_store: [u8; 32] = "stored records";
var tb_m_fnv: [u8; 32] = "stored file fnv";
var tb_m_worph: [u8; 32] = "writer orphan drained";
var tb_m_w: [u8; 8] = "w";
// 1: the run with the forked writer (net/bstore.tl bs_wstart), argv 3 "w"
var tb_wmode: u64;
var tb_m_fstored: [u8; 32] = "stored with finalization";
var tb_m_anc: [u8; 32] = "stored as ancestors";
var tb_m_unk: [u8; 32] = "unknown keys answered error";
var tb_m_rest: [u8; 32] = "restart indexed";
var tb_m_rans: [u8; 32] = "restart answered exact";
var tb_m_torn: [u8; 32] = "torn tails cut";
var tb_m_nf: [u8; 32] = "notarized fetch checks";
var tb_m_bnd: [u8; 32] = "bounded indexed";
var tb_m_real: [u8; 32] = "real blocks read";
var tb_m_chain: [u8; 32] = "real blocks chained";
var tb_m_ms: [u8; 32] = "net_bstore: reopen ms ";
var tb_m_size: [u8; 16] = " bytes ";
var tb_m_rec: [u8; 16] = " records ";


// The test's certificates are synthetic (no signatures), so it stands in
// for consensus/verify.tl, the only file that makes a CertOk in a node.
sealed CertOk;

fn tb_cert_ok() -> CertOk {
    return 1;
}

@span(m, n) fn tb_give_cert(m: u64, n: u64) -> u64 {
    let ok = tb_cert_ok();
    if ok == 1 {
        return rv_cert(ok, m, n);
    }
    return 0;
}

// --- the buffers main maps ---------------------------------------------------------

@span(return, TB_BSZ) fn tb_blkg() -> u64 {
    if tb_blk == 0 {
        return rt_alloc(TB_BSZ);
    }
    return tb_blk;
}

@span(return, TB_DSZ) fn tb_digg() -> u64 {
    if tb_dig == 0 {
        return rt_alloc(TB_DSZ);
    }
    return tb_dig;
}

@span(return, TB_CSZ) fn tb_certg() -> u64 {
    if tb_cert == 0 {
        return rt_alloc(TB_CSZ);
    }
    return tb_cert;
}

@span(return, TB_CSZ) fn tb_ncertg() -> u64 {
    if tb_ncert == 0 {
        return rt_alloc(TB_CSZ);
    }
    return tb_ncert;
}

@span(return, TB_TMPN) fn tb_tmpg() -> u64 {
    if tb_tmp == 0 {
        return rt_alloc(TB_TMPN);
    }
    return tb_tmp;
}

@span(return, TB_TMPN) fn tb_tmp2g() -> u64 {
    if tb_tmp2 == 0 {
        return rt_alloc(TB_TMPN);
    }
    return tb_tmp2;
}

@span(return, TB_REQN) fn tb_reqg() -> u64 {
    if tb_req == 0 {
        return rt_alloc(TB_REQN);
    }
    return tb_req;
}

@span(return, TB_DECN) fn tb_decg() -> u64 {
    if tb_dec == 0 {
        return rt_alloc(TB_DECN);
    }
    return tb_dec;
}

// Block h's first n bytes (tb_len[h] of them are its own) at tb_off[h].
@span(return, bn) @pre(h < TB_NH) fn tb_bs(h: u64, bn: u64) -> u64 {
    return mem_sl(tb_blkg(), TB_BSZ, tb_off[h], bn);
}

// Block h's 32-byte digest.
@span(return, 32) @pre(h < TB_NH) fn tb_d(h: u64) -> u64 {
    let g = tb_digg();
    return g + 32 * h;
}

// Height h's finalization and notarization slots (TB_CCAP bytes each, the
// next slot after them: room for cw_encode_cert's CW_VMAX).
@span(return, CW_VMAX) @pre(h <= TB_N) fn tb_c(h: u64) -> u64 {
    let g = tb_certg();
    return g + TB_CCAP * h;
}

@span(return, CW_VMAX) @pre(h <= TB_N) fn tb_nc(h: u64) -> u64 {
    let g = tb_ncertg();
    return g + TB_CCAP * h;
}

// The response payload: rv_len bytes at rv_tx + rv_off.
@span(return, n) fn tb_pl(n: u64) -> u64 {
    return mem_sl(rv_txg(), RV_TXN, rv_off, n);
}

// The length of the NUL-terminated path at p (at most 4096 and cap).
@span(p, cap) fn tb_slen(p: u64, cap: u64) -> u64 {
    let n = 0;
    while n < cap && n < 4096 fuel 4096 {
        if load8(p + n) == 0 {
            return n;
        }
        n = n + 1;
    }
    return n;
}

fn tb_check(ok: u64, id: u64) -> u64 {
    if ok != 0 {
        if tb_pass < TB_MAX {
            tb_pass = tb_pass + 1;
        }
        return 0;
    }
    if tb_fail < TB_MAX {
        tb_fail = tb_fail + 1;
    }
    put('F');
    put(' ');
    put_num(id);
    put(10);
    flush();
    return 0;
}

// The NUL-terminated name in the n bytes at s, then v.
@span(s, n) fn tb_word(s: u64, n: u64, v: u64) -> u64 {
    let i = 0;
    while i < n && i < 64 && load8(s + i) != 0 fuel 64 {
        put(load8(s + i));
        i = i + 1;
    }
    put(' ');
    put_num(v);
    put(10);
    return 0;
}

fn tb_next() -> u64 {
    tb_rng = wadd(wmul(tb_rng, 6364136223846793005), 1442695040888963407);
    return tb_rng >> 33;
}

// --- the chain ------------------------------------------------------------------

// Block h (parent: block h - 1's digest, zero for 1) at at; its length.
@span(at, TB_BCAP) @pre(h >= 1 && h <= TB_N) fn tb_mkblock(h: u64, at: u64) -> u64 {
    let p = tb_tmpg();
    let t2 = tb_tmp2g();
    let k = 0;
    // parent hash
    if h == 1 {
        store8(p, 0xa0);
        let i = 0;
        while i < 32 fuel 32 {
            store8(p + 1 + i, 0);
            i = i + 1;
        }
        k = 33;
    } else {
        k = rlp_put_bytes_s(p, 32 + 9, 0, tb_d(h - 1), 32);
    }
    // ommers hash, beneficiary, state, transactions, receipts roots
    let f = 0;
    while f < 5 fuel 5 {
        if k > 1024 {
            return 0;
        }
        let w = 32;
        if f == 1 {
            w = 20;
        }
        store8(p + k, 0x80 + w);
        let i = 0;
        while i < w fuel 32 {
            store8(p + k + 1 + i, (h * 7 + f * 31 + i) & 255);
            i = i + 1;
        }
        // an empty body's ommers hash and transactions root (rv_body_ok)
        if f == 0 || f == 3 {
            store8(t2, 0xc0 - (f / 3) * 0x40);
            keccak256(t2, 1, p + k + 1);
        }
        k = k + 1 + w;
        f = f + 1;
    }
    if k > 1024 {
        return 0;
    }
    // logs bloom (256 bytes), difficulty 0, number h
    store8(p + k, 0xb9);
    store8(p + k + 1, 1);
    store8(p + k + 2, 0);
    let i = 0;
    while i < 256 fuel 256 {
        store8(p + k + 3 + i, 0);
        i = i + 1;
    }
    k = k + 259;
    store8(p + k, 0x80);
    k = k + 1;
    k = k + rlp_put_u64_s(p + k, 9, 0, h);
    if k > 1400 {
        return 0;
    }
    // gas limit, then extra data of varying length
    k = k + rlp_put_u64_s(p + k, 9, 0, 30000000);
    if k > 1400 {
        return 0;
    }
    let pad = 20 + (h * 37) % 600;
    let q = t2;
    i = 0;
    while i < pad fuel 1024 {
        store8(q + i, (h + i) & 255);
        i = i + 1;
    }
    k = k + rlp_put_bytes_s(p + k, pad + 9, 0, q, pad);
    if k > 2048 {
        return 0;
    }
    // inner header list, then TempoHeader [gas, gas, millis, inner]
    let o = t2;
    let j = 0;
    j = j + rlp_put_u64_s(o + j, 9, 0, 500000000);
    j = j + rlp_put_u64_s(o + j, 9, 0, 50000000);
    j = j + rlp_put_u64_s(o + j, 9, 0, h % 1000);
    j = j + rlp_put_hdr_s(o + j, 9, 0, 0xc0, k);
    if j > 64 {
        return 0;
    }
    let kl = k;
    rlp_copy(o + j, p, kl);
    j = j + kl;
    // block [header, [], []]
    let hl = rlp_put_hdr_len(j);
    if hl > 9 {
        return 0;
    }
    let total = hl + j + 2;
    let b = at;
    let m = rlp_put_hdr_s(b, 9, 0, 0xc0, total);
    if m > 9 {
        return 0;
    }
    m = m + rlp_put_hdr_s(b + m, 9, 0, 0xc0, j);
    if m > 18 {
        return 0;
    }
    let jl = j;
    rlp_copy(mem_sl(b, TB_BCAP, m, jl), o, jl);
    m = m + jl;
    if m > TB_BCAP - 2 {
        return 0;
    }
    store8(b + m, 0xc0);
    store8(b + m + 1, 0xc0);
    m = m + 2;
    return m;
}

@span(dst, 96) @pre(h <= TB_N && kind < 16) fn tb_sig(h: u64, kind: u64, dst: u64) -> u64 {
    let i = 0;
    while i < 96 fuel 96 {
        store8(dst + i, (h * 13 + kind * 101 + i * 3) & 255);
        i = i + 1;
    }
    return 0;
}

// cw_encode_cert of height h's certificate (view h + 10, parent h + 9) for
// payload d with the signatures at s, into out; its length.
@span(out, CW_VMAX, d, 32, s, 96) fn tb_enc(out: u64, kind: VoteKind, h: u64, d: u64, s: u64) -> u64 {
    if h > TB_N {
        return 0;
    }
    let cl = cw_encode_cert(out, kind, 0, h + 10, h + 9, d, s, s + 48);
    if cl > TB_CCAP {
        return 0;
    }
    return cl;
}

fn tb_build() -> u64 {
    let off = 0;
    let h = 1;
    let s = rt_alloc(96);
    let blk = tb_blkg();
    while h <= TB_N fuel TB_N {
        if off > TB_BSZ - TB_BCAP {
            return off;
        }
        tb_off[h] = off;
        let l = tb_mkblock(h, blk + off);
        if l > TB_BCAP {
            return off;
        }
        tb_len[h] = l;
        tb_check(rv_block_hash(blk + off, l, tb_d(h)), 1);
        off = off + l;
        tb_sig(h, 2, s);
        tb_clen[h] = tb_enc(tb_c(h), VoteKind.Finalize, h, tb_d(h), s);
        tb_sig(h, 0, s);
        tb_nclen[h] = tb_enc(tb_nc(h), VoteKind.Notarize, h, tb_d(h), s);
        h = h + 1;
    }
    return off;
}

// Deliver every block as the validator would.
fn tb_deliver() -> u64 {
    let h = 1;
    while h <= TB_N fuel TB_N {
        let bl = tb_len[h];
        let b = tb_bs(h, bl);
        let d = tb_d(h);
        tb_has[h] = 1;
        if h % 5 == 3 {
            tb_give_cert(tb_c(h), tb_clen[h]);
            rv_store(d, b, bl);
        } else {
            rv_store(d, b, bl);
            if h % 7 != 0 {
                tb_give_cert(tb_c(h), tb_clen[h]);
            } else {
                tb_has[h] = 0;
            }
        }
        if h > TB_N - TB_NOTAR {
            tb_give_cert(tb_nc(h), tb_nclen[h]);
        }
        h = h + 1;
    }
    return 0;
}

// --- requests -------------------------------------------------------------------

@pre(h < TB_NH) fn tb_req_block(id: u64, h: u64) -> u64 {
    return rv_req_block(tb_reqg(), id, tb_d(h));
}

fn tb_req_fin(id: u64, h: u64) -> u64 {
    let r = tb_reqg();
    mem_put_be64(r, id);
    store8(r + 8, 0);
    store8(r + 9, 1);
    return 10 + pp_put_varint(r + 10, h);
}

fn tb_req_not(id: u64, ep: u64, v: u64) -> u64 {
    let r = tb_reqg();
    mem_put_be64(r, id);
    store8(r + 8, 0);
    store8(r + 9, 2);
    let k = 10 + pp_put_varint(r + 10, ep);
    return k + pp_put_varint(r + k, v);
}

// Answer the request in tb_req (k bytes); 1 response (payload at rv_tx +
// rv_off, rv_len bytes), 2 Error, 0 broken.
fn tb_ask(k: u64, id: u64) -> u64 {
    if k > TB_REQN {
        return 0;
    }
    let r = tb_reqg();
    if rv_decode(r, k) == 0 || rv_kind != 0 {
        return 0;
    }
    let n = rv_answer(r);
    if n > RV_TXN {
        return 0;
    }
    if rv_decode(rv_txg(), n) == 0 || rv_id != id {
        return 0;
    }
    if rv_kind == 2 {
        return 2;
    }
    return rv_kind == 1;
}

// The payload is cert (without its tag) || block h, exactly; decoded again.
@span(c, cl) @pre(h < TB_NH && cl <= TB_CCAP && kind <= 255) fn tb_exact_pair(h: u64, c: u64, cl: u64, kind: VoteKind) -> u64 {
    let n = rv_len;
    let bl = tb_len[h];
    if cl == 0 {
        return 0;
    }
    let c1 = cl - 1;
    if n != c1 + bl {
        return 0;
    }
    let p = tb_pl(n);
    let pc = mem_sl(p, n, 0, c1);
    let pb = mem_sl(p, n, c1, bl);
    if ns_eq(pc, mem_sl(c, cl, 1, c1), c1) == 0 || ns_eq(pb, tb_bs(h, bl), bl) == 0 {
        return 0;
    }
    // the first part alone is one certificate of the kind, for block h
    let dec = tb_decg();
    store8(dec, kind);
    rv_cpy(dec + 1, pc, c1);
    if cw_decode_cert(dec, cl) != 1 || cw_kind != kind || cw_view != h + 10 || cw_parent != h + 9 {
        return 0;
    }
    let dg = arena_tmp32();
    if rv_block_hash(pb, bl, dg) == 0 || mem_eq(dg, cw_payload_s(), 32) == 0 || mem_eq(dg, tb_d(h), 32) == 0 {
        return 0;
    }
    if rv_binfo(pb, bl) == 0 || rv_bh != h {
        return 0;
    }
    return 1;
}

var tb_t32: u64;
@span(return, 32) fn arena_tmp32() -> u64 {
    if tb_t32 == 0 {
        tb_t32 = rt_alloc(32);
    }
    if tb_t32 == 0 {
        return rt_alloc(32);
    }
    return tb_t32;
}

@pre(h < TB_NH) fn tb_exact_block(h: u64) -> u64 {
    let bl = tb_len[h];
    if rv_len != bl {
        return 0;
    }
    return ns_eq(tb_pl(bl), tb_bs(h, bl), bl) == 1;
}

@capacity(TB_MAX, drop) var tb_fin_ok: u64;
@capacity(TB_MAX, drop) var tb_fin_err: u64;
@capacity(TB_MAX, drop) var tb_blk_ok: u64;
@capacity(TB_MAX, drop) var tb_exact: u64;

// nf Finalized and nb Block requests at random heights; checks each.
fn tb_history(nf: u64, nb: u64, seed: u64) -> u64 {
    tb_rng = seed;
    tb_fin_ok = 0;
    tb_fin_err = 0;
    tb_blk_ok = 0;
    tb_exact = 0;
    let i = 0;
    while i < nf && i < 100000 fuel 100000 {
        let h = 1 + tb_next() % TB_N;
        let r = tb_ask(tb_req_fin(1000 + i, h), 1000 + i);
        if r == 1 {
            if tb_fin_ok < TB_MAX {
                tb_fin_ok = tb_fin_ok + 1;
            }
            if tb_has[h] == 1 && tb_exact_pair(h, tb_c(h), tb_clen[h], VoteKind.Finalize) == 1 {
                if tb_exact < TB_MAX {
                    tb_exact = tb_exact + 1;
                }
            }
        } else if r == 2 && tb_has[h] == 0 {
            if tb_fin_err < TB_MAX {
                tb_fin_err = tb_fin_err + 1;
            }
        }
        i = i + 1;
    }
    i = 0;
    while i < nb && i < 100000 fuel 100000 {
        let h = 1 + tb_next() % TB_N;
        if tb_ask(tb_req_block(5000 + i, h), 5000 + i) == 1 {
            if tb_blk_ok < TB_MAX {
                tb_blk_ok = tb_blk_ok + 1;
            }
            let x = tb_exact_block(h);
            if tb_exact < TB_MAX {
                tb_exact = tb_exact + x;
            }
        }
        i = i + 1;
    }
    return 0;
}

// A store file emptied (created when missing) where the test used to unlink
// it: bs_open reads an empty file exactly as a missing one, and the 0-byte
// leftover after a run holds nothing.
fn tb_empty(path: u64) -> u64 {
    let fd = sys_open(path, O_WRONLY_CREAT_TRUNC, 420);
    if sk_bad(fd) {
        return 0;
    }
    sys_close(fd);
    return 1;
}

// The store file with the byte at off set to 255: read whole, patched, and
// written back (same length, same inode) in place of a pwrite at off.
fn tb_damage(off: u64) -> u64 {
    let f = rt_alloc(TB_FCAP);
    let n = sys_read_file(tb_full, f, TB_FCAP);
    if n >= TB_FCAP || off >= n {
        return 0;
    }
    store8(f + off, 255);
    return sys_write_file(tb_full, f, n) == 0;
}

@span(m, n) fn tb_append(m: u64, n: u64) -> u64 {
    // O_WRONLY | O_APPEND
    let fd = sys_open(tb_full, 1025, 420);
    if sk_bad(fd) {
        return 0;
    }
    syscall6(SYS_WRITE, fd, m, n, 0, 0, 0);
    sys_close(fd);
    return 1;
}

fn tb_reopen() -> u64 {
    if bs_fd != 0 {
        sys_close(bs_fd);
        bs_fd = 0;
    }
    return bs_open(tb_full, RV_SCAP);
}

// --- the real blocks of a live capture ----------------------------------------------

// A lowercase hex digit's value.
fn tb_hexval(c: u64) -> u64 {
    if c >= 97 {
        return (c - 87) & 15;
    }
    return wsub(c, 48) & 15;
}

@span(path, 4097) fn tb_real(path: u64) -> u64 {
    let f = rt_alloc(TB_RCAP);
    let fl = sys_read_file(path, f, TB_RCAP);
    if fl > TB_RCAP {
        fl = 0;
    }
    let m = rt_alloc(TB_MCAP);
    let hs = rt_alloc(8 * 64);
    let ds = rt_alloc(32 * 64);
    let ps = rt_alloc(32 * 64);
    let nr = 0;
    let p = 0;
    let it = 0;
    while it < 1048576 && p < fl fuel 1048576 {
        it = it + 1;
        let e = p;
        while e < fl && e < TB_RCAP && load8(f + e) != 10 fuel TB_RCAP {
            e = e + 1;
        }
        if e > p + 6 && p < TB_RCAP - 2 && load8(f + p) == 'Q' && load8(f + p + 2) == '<' {
            let q = p + 4;
            let t = 0;
            while t < 8 && q < TB_RCAP && load8(f + q) != ' ' fuel 8 {
                t = t + 1;
                q = q + 1;
            }
            q = q + 1;
            let n = 0;
            while q + 1 < e && q + 1 < TB_RCAP && n < TB_MCAP fuel TB_MCAP {
                store8(m + n, tb_hexval(load8(f + q)) * 16 + tb_hexval(load8(f + q + 1)));
                n = n + 1;
                q = q + 2;
            }
            if rv_decode(m, n) == 1 && rv_kind == 1 && nr < 64 {
                let rl = rv_len;
                let mb = mem_sl(m, TB_MCAP, rv_off, rl);
                tb_check(rv_binfo(mb, rl), 60);
                rv_block_hash(mb, rl, ds + 32 * nr);
                store64(hs + 8 * nr, rv_bh);
                rv_cpy(ps + 32 * nr, rv_bparg(), 32);
                nr = nr + 1;
            }
        }
        p = e + 1;
    }
    // each block whose parent is also in the capture is one height above it
    let ch = 0;
    let i = 0;
    while i < nr && i < 64 fuel 64 {
        let j = 0;
        while j < nr && j < 64 fuel 64 {
            if mem_eq(ps + 32 * i, ds + 32 * j, 32) == 1 && load64(hs + 8 * i) == mem_inc(load64(hs + 8 * j)) {
                if ch < 4096 {
                    ch = ch + 1;
                }
            }
            j = j + 1;
        }
        i = i + 1;
    }
    tb_word(bufaddr(tb_m_real), 32, nr);
    tb_word(bufaddr(tb_m_chain), 32, ch);
    if ch > 4096 {
        ch = 4096;
    }
    tb_check(nr > 0 && ch + 1 >= nr / 2, 61);
    return 0;
}

var tb_m_dump: [u8; 8] = "dump";
var tb_gname: [u8; 16] = "/bstore-gap";
var tb_m_bfq: [u8; 32] = "backfill requests";
var tb_m_bfs: [u8; 32] = "backfill heights stored";
var tb_m_bfr: [u8; 32] = "backfill refused";
var tb_m_bfe: [u8; 32] = "backfill errors";
var tb_m_bfa: [u8; 32] = "backfill answered exact";
var tb_m_lh: [u8; 32] = "store hits";
var tb_m_anq: [u8; 32] = "ancestor requests";
var tb_m_anc2: [u8; 48] = "ancestor certificates added";

// The response to the backfill request in flight: id, then cert (cl bytes
// with its tag, which is dropped) and block b (bl bytes); its length.
@span(out, TB_RESPN, c, cl, b, bl) fn tb_bf_resp(out: u64, c: u64, cl: u64, b: u64, bl: u64) -> u64 {
    if cl == 0 || cl > TB_CCAP || bl > TB_BCAP {
        return 0;
    }
    mem_put_be64(out, rv_bf_rid);
    store8(out + 8, 1);
    let k = 9 + pp_put_varint(out + 9, cl - 1 + bl);
    rv_cpy(out + k, c + 1, cl - 1);
    rv_cpy(out + k + cl - 1, b, bl);
    return k + cl - 1 + bl;
}

// The caller's certificate check: the bytes are height h's finalization.
@span(m, TB_RESPN) @pre(h <= TB_N) fn tb_bf_certok(m: u64, h: u64) -> u64 {
    let cl = tb_clen[h];
    if cl == 0 {
        return 0;
    }
    let c1 = cl - 1;
    if rv_ncl != c1 {
        return 0;
    }
    return ns_eq(mem_sl(m, TB_RESPN, rv_off, c1), tb_c(h) + 1, c1) == 1;
}

// Heights 1201..1219 stored as ancestors of 1220 (no certificate: they
// answer Error for Finalized) are asked for again with Finalized{h},
// highest first: a forged certificate (the caller's check) and another
// block at the height (same parent and height, so it links; the certificate
// names it) are refused; then every one answers Finalized exactly.
@span(resp, TB_RESPN, alt, TB_BCAP, altc, CW_VMAX, sig, 96) fn tb_ancestors(t: u64, resp: u64, alt: u64, altc: u64, sig: u64) -> u64 {
    let i = 0;
    while i < RV_NS fuel RV_NS {
        rv_slen[i] = 0;
        i = i + 1;
    }
    let h = 1201;
    while h <= 1220 fuel 20 {
        let bl0 = tb_len[h];
        let b0 = tb_bs(h, bl0);
        rv_store(tb_d(h), b0, bl0);
        h = h + 1;
    }
    tb_give_cert(tb_c(1220), tb_clen[1220]);
    let e = bs_by_height(1210);
    let noc = e != U64_ALL && bs_ecl(e) == 0 && bs_ecl(bs_by_height(1220)) != 0;
    noc = noc && tb_ask(tb_req_fin(30000, 1210), 30000) == 2;
    tb_check(noc && rv_bf_cur == 1219 && rv_bf_floor == 1201, 76);
    let got0 = rv_bf_got;
    let nreq = 0;
    let refused = 0;
    let order = 1;
    let want = 1219;
    let now = t;
    let steps = 0;
    while steps < 100 fuel 100 {
        steps = steps + 1;
        now = mem_add(now, 50);
        let k = rv_bf_next_req(now);
        if k == 0 {
            break;
        }
        nreq = nreq + 1;
        if k > RV_TXN || rv_decode(rv_txg(), k) != 1 || rv_ksub != 1 || rv_kh != want {
            order = 0;
        }
        h = rv_kh;
        if h == 0 || h > TB_N {
            order = 0;
            break;
        }
        let pr = 1;
        if (rv_bf_tried & 2) != 0 {
            pr = 2;
        }
        rv_bf_tried = rv_bf_tried | (1 << pr);
        rv_bf_st = 2;
        rv_bf_peer = pr;
        rv_bf_dl = mem_add(now, RV_TMO);
        let bl = tb_len[h];
        let b = tb_bs(h, bl);
        let n = 0;
        if pr == 1 && h == 1219 {
            tb_sig(h, 6, sig);
            let cl6 = tb_enc(altc, VoteKind.Finalize, h, tb_d(h), sig);
            n = tb_bf_resp(resp, altc, cl6, b, bl);
        } else if pr == 1 && h == 1215 {
            // the last extra data byte flipped: same parent and height
            rv_cpy(alt, b, bl);
            if bl >= 3 {
                store8(alt + bl - 3, load8(alt + bl - 3) ^ 1);
            }
            let ad = arena_tmp32();
            rv_block_hash(alt, bl, ad);
            tb_sig(h, 2, sig);
            let cl2 = tb_enc(altc, VoteKind.Finalize, h, ad, sig);
            n = tb_bf_resp(resp, altc, cl2, alt, bl);
        } else {
            n = tb_bf_resp(resp, tb_c(h), tb_clen[h], b, bl);
        }
        if n > TB_RESPN {
            n = 0;
        }
        let r = rv_on_msg(pr, resp, n, now);
        if r == 4 {
            if tb_bf_certok(resp, h) == 1 {
                rv_bf_store(resp);
                want = mem_sub(want, 1);
            } else {
                rv_bf_reject(now);
                refused = mem_inc(refused);
            }
        } else if r == 0 {
            refused = mem_inc(refused);
        }
    }
    tb_word(bufaddr(tb_m_anq), 32, nreq);
    tb_word(bufaddr(tb_m_anc2), 48, rv_bf_cert);
    tb_word(bufaddr(tb_m_bfr), 32, refused);
    tb_check(order == 1 && nreq == 21 && refused == 2 && rv_bf_got == mem_add(got0, 19) && rv_bf_cert == 19, 77);
    let ex = 0;
    h = 1201;
    while h <= 1220 fuel 20 {
        if tb_ask(tb_req_fin(30000 + h, h), 30000 + h) == 1 {
            ex = mem_add(ex, tb_exact_pair(h, tb_c(h), tb_clen[h], VoteKind.Finalize));
        }
        h = h + 1;
    }
    tb_word(bufaddr(tb_m_bfa), 32, ex);
    tb_check(ex == 20, 78);
    return 0;
}

// rv_local's block (rv_lblk, rv_llen bytes in rv_lbuf) is block h's bytes.
@pre(h < TB_NH) fn tb_lblk_eq(h: u64) -> u64 {
    let ll = rv_llen;
    let lb = rv_lbufg();
    let a = rv_lblk;
    if a < lb {
        return 0;
    }
    return ns_eq(mem_sl(lb, RV_LBUFN, a - lb, ll), tb_bs(h, ll), ll);
}

// A walk back through the store longer than one turn's budget: the
// validator feeds each block rv_local returns, which wants its parent (held
// too). Drained RV_LOCAL_TICK per turn, as the driver's loop does, the
// queue still holds the next parent after a full turn (a loop that drains
// it to empty under fuel RV_LOCAL_TICK traps there), and every block of the
// walk arrives once, in order, over the following turns.
fn tb_local_walk() -> u64 {
    let i = 0;
    while i < RV_NS fuel RV_NS {
        rv_slen[i] = 0;
        i = i + 1;
    }
    let top = 1100;
    let walk = 40;
    rv_want(tb_d(top), 0);
    let next = top;
    let got = 0;
    let order = 1;
    let turns = 0;
    let full = 0;
    while turns < walk fuel 64 {
        let nl = 0;
        while nl < RV_LOCAL_TICK fuel RV_LOCAL_TICK {
            if rv_local() == 0 {
                break;
            }
            if next < 2 || next > top {
                order = 0;
                break;
            }
            if ns_eq(rv_got_digg(), tb_d(next), 32) == 0 || rv_llen != tb_len[next] {
                order = 0;
            }
            got = mem_inc(got);
            if got < walk {
                rv_want(tb_d(next - 1), 0);
            }
            next = next - 1;
            nl = nl + 1;
        }
        turns = turns + 1;
        if nl == RV_LOCAL_TICK && rv_lqt < rv_lqh {
            full = mem_inc(full);
        }
        if nl == 0 {
            break;
        }
    }
    tb_check(order == 1 && got == walk && next == top - walk, 79);
    tb_check(full >= 2 && turns >= 3 && rv_lqt == rv_lqh, 80);
    return 0;
}

@span(dir, dl) @pre(dl <= 4096) fn tb_backfill(dir: u64, dl: u64) -> u64 {
    if bs_fd != 0 {
        sys_close(bs_fd);
        bs_fd = 0;
    }
    let p = rt_alloc(TB_PATHN);
    rv_cpy(p, dir, dl);
    rv_cpy(p + dl, bufaddr(tb_gname), 11);
    store8(p + dl + 11, 0);
    let full = rt_alloc(TB_PATHN);
    rv_cpy(full, p, dl + 11);
    rv_cpy(full + dl + 11, bufaddr(tb_ext), 8);
    tb_empty(full);
    let i = 0;
    while i < RV_NS fuel RV_NS {
        rv_slen[i] = 0;
        i = i + 1;
    }
    rv_bf_top = 0;
    rv_bf_cur = 0;
    rv_bf_phi = 0;
    rv_bf_st = 0;
    tb_check(rv_open(p, tb_slen(p, TB_PATHN)), 70);
    let h = 1;
    while h <= 1200 fuel 1200 {
        if h <= 1000 || h > 1100 {
            let blf = tb_len[h];
            let bf = tb_bs(h, blf);
            rv_store(tb_d(h), bf, blf);
            tb_give_cert(tb_c(h), tb_clen[h]);
        }
        h = h + 1;
    }
    tb_check(bs_n == 1100 && rv_bf_top == 1200 && rv_bf_cur == 1100 && rv_bf_floor == 1001, 71);
    // three members; we are 0
    np_n = 3;
    np_me = 0;
    np_fd[1] = 7;
    np_fd[2] = 7;
    let resp = rt_alloc(TB_RESPN);
    let alt = rt_alloc(TB_BCAP);
    let altc = rt_alloc(CW_VMAX);
    let sig = rt_alloc(96);
    let now = 1000;
    let nreq = 0;
    let order = 1;
    let refused = 0;
    let errs = 0;
    let want = 1100;
    // a block fetch due holds backfill back
    let x = arena_tmp32();
    i = 0;
    while i < 32 fuel 32 {
        store8(x + i, 3 * i + 5);
        i = i + 1;
    }
    rv_want(x, 0);
    tb_check(rv_bf_next_req(now) == 0, 72);
    rv_have(x);
    let steps = 0;
    while steps < 400 fuel 400 {
        steps = steps + 1;
        now = now + 50;
        let k = rv_bf_next_req(now);
        if k == 0 {
            break;
        }
        nreq = nreq + 1;
        if k > RV_TXN || rv_decode(rv_txg(), k) != 1 || rv_ksub != 1 {
            order = 0;
        }
        h = rv_kh;
        if h != want {
            order = 0;
        }
        if h < 2 || h > TB_N {
            order = 0;
            break;
        }
        // not again before the gap, nor while one is in flight
        let pr = 1;
        if (rv_bf_tried & 2) != 0 {
            pr = 2;
        }
        rv_bf_tried = rv_bf_tried | (1 << pr);
        rv_bf_st = 2;
        rv_bf_peer = pr;
        rv_bf_dl = now + RV_TMO;
        if rv_bf_next_req(now + 1) != 0 {
            order = 0;
        }
        let bl = tb_len[h];
        let b = tb_bs(h, bl);
        let bl1 = tb_len[h - 1];
        let n = 0;
        let first = pr == 1;
        if first == 1 && h == 1100 {
            // forged certificate: other signature bytes
            tb_sig(h, 5, sig);
            let cl5 = tb_enc(altc, VoteKind.Finalize, h, tb_d(h), sig);
            n = tb_bf_resp(resp, altc, cl5, b, bl);
        } else if first == 1 && h == 1090 {
            // the block is not the payload
            let b1 = tb_bs(h - 1, bl1);
            n = tb_bf_resp(resp, tb_c(h), tb_clen[h], b1, bl1);
        } else if first == 1 && h == 1080 {
            // a block at 1080 on another parent: 1081 does not link to it
            let pd = tb_d(h - 1);
            let sv = load8(pd);
            store8(pd, sv ^ 1);
            let al = tb_mkblock(h, alt);
            if al > TB_BCAP {
                al = 0;
            }
            store8(pd, sv);
            let ad = arena_tmp32();
            rv_block_hash(alt, al, ad);
            tb_sig(h, 2, sig);
            let cl8 = tb_enc(altc, VoteKind.Finalize, h, ad, sig);
            n = tb_bf_resp(resp, altc, cl8, alt, al);
        } else if first == 1 && h == 1070 {
            // height 1069's finalization and block
            let b9 = tb_bs(h - 1, bl1);
            n = tb_bf_resp(resp, tb_c(h - 1), tb_clen[h - 1], b9, bl1);
        } else if first == 1 && h == 1060 {
            n = rv_err(resp, rv_bf_rid);
            errs = mem_inc(errs);
        } else {
            n = tb_bf_resp(resp, tb_c(h), tb_clen[h], b, bl);
        }
        if n > TB_RESPN {
            n = 0;
        }
        let r = rv_on_msg(pr, resp, n, now);
        if r == 4 {
            if tb_bf_certok(resp, h) == 1 {
                rv_bf_store(resp);
                want = mem_sub(want, 1);
            } else {
                rv_bf_reject(now);
                refused = mem_inc(refused);
            }
        } else if r == 0 && rv_kind != 2 {
            refused = mem_inc(refused);
        }
    }
    tb_word(bufaddr(tb_m_bfq), 32, nreq);
    tb_word(bufaddr(tb_m_bfs), 32, rv_bf_got);
    tb_word(bufaddr(tb_m_bfr), 32, refused);
    tb_word(bufaddr(tb_m_bfe), 32, errs);
    tb_check(order == 1 && rv_bf_got == 100 && nreq == 105 && refused == 4 && rv_bf_bad == 4 && rv_bf_err == 1 && bs_n == 1200, 73);
    // every gap height now answers Finalized exactly
    let ex = 0;
    h = 1001;
    while h <= 1100 fuel 100 {
        if tb_ask(tb_req_fin(20000 + h, h), 20000 + h) == 1 {
            ex = mem_add(ex, tb_exact_pair(h, tb_c(h), tb_clen[h], VoteKind.Finalize));
        }
        h = h + 1;
    }
    tb_word(bufaddr(tb_m_bfa), 32, ex);
    tb_check(ex == 100, 74);
    // a wanted block the store holds comes from it
    i = 0;
    while i < RV_NS fuel RV_NS {
        rv_slen[i] = 0;
        i = i + 1;
    }
    let reqs0 = rv_reqs;
    rv_want(tb_d(1050), 0);
    let lh = rv_lhit;
    let ok = rv_find(tb_d(1050)) == U64_ALL && rv_local() == 1 && rv_llen == tb_len[1050];
    ok = ok && tb_lblk_eq(1050) == 1;
    ok = ok && rv_local() == 0 && rv_sfind(tb_d(1050)) != U64_ALL && rv_reqs == reqs0;
    tb_check(ok, 75);
    tb_word(bufaddr(tb_m_lh), 32, lh);
    tb_local_walk();
    tb_ancestors(now, resp, alt, altc, sig);
    np_n = 0;
    tb_empty(full);
    return 0;
}
var tb_hexd: [u8; 16] = "0123456789abcdef";

@span(a, n) fn tb_hex(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 1048576 fuel 1048576 {
        let c = load8(a + i);
        put(tb_hexd[c >> 4]);
        put(tb_hexd[c & 15]);
        i = i + 1;
    }
    return 0;
}

@span(j, 4097) fn tb_dump(j: u64) -> u64 {
    rv_init(0);
    tb_req = rt_alloc(TB_REQN);
    if rv_open(j, tb_slen(j, 4097)) == 0 {
        return 1;
    }
    let top = 0;
    let e = 0;
    while e < bs_n fuel 549755813888 {    // bs_n's declared @range (tl0c 119)
        if bs_eh(e) > top {
            top = bs_eh(e);
        }
        e = e + 1;
    }
    let d = rt_alloc(32);
    let h = 0;
    while h <= top && h < 4294967296 fuel 4294967296 {
        put_num(h);
        put(' ');
        if tb_ask(tb_req_fin(h + 1, h), h + 1) == 1 {
            let bl = bs_ebl(bs_by_height(h));
            let pl = rv_len;
            let pp = tb_pl(pl);
            let cl = mem_sub(pl, bl);
            tb_hex(mem_sl(pp, pl, 0, cl), cl);
            put(' ');
            rv_block_hash(mem_sl(pp, pl, cl, bl), bl, d);
            tb_hex(d, 32);
        } else {
            put('-');
        }
        put(10);
        h = h + 1;
    }
    flush();
    return 0;
}

// FNV-1a 64 of the whole store file (its records written: the writer's
// drained first), to show the writer stores the same bytes.
fn tb_file_fnv() -> u64 {
    bs_wdrain();
    let f = rt_alloc(TB_FCAP);
    let n = sys_read_file(tb_full, f, TB_FCAP);
    if n >= TB_FCAP {
        return 0;
    }
    let x = BS_FNV0;
    let i = 0;
    while i < n fuel 16777216 {
        x = wmul(x ^ load8(f + i), BS_FNVP);
        i = i + 1;
    }
    return x;
}

// A producer that dies with records still in the writer's ring: a child
// process reopens the store, starts a writer, stores 40 blocks and exits at
// once; the orphaned writer drains its ring, and bs_open here waits on its
// flock, then finds every record whole. Returns the records found.
fn tb_orphan() -> u64 {
    flush();
    let pid = bs_sysc(57, 0, 0);
    if pid == 0 {
        tb_reopen();
        if bs_wstart() != 1 {
            bs_sysc(231, 3, 0);
        }
        let k = 0;
        while k < 40 fuel 40 {
            let h = TB_N + 100 + k;
            let bl = tb_len[1 + k];
            if bs_put(h, tb_d(1 + k), tb_c(1), 0, tb_bs(1 + k, bl), bl) != 1 {
                bs_sysc(231, 4, 0);
            }
            k = k + 1;
        }
        // no drain, no stop
        bs_sysc(231, 0, 0);
        return 0;
    }
    if sk_bad(pid) {
        return 0;
    }
    bs_sysc(61, pid, 0);
    tb_reopen();
    let got = 0;
    let buf = rt_alloc(BS_RMAX);
    let k = 0;
    while k < 40 fuel 40 {
        let e = bs_by_height(TB_N + 100 + k);
        if e != U64_ALL {
            if bs_read(e, buf, BS_RMAX) == 1 {
                if bs_bl == tb_len[1 + k] {
                    got = wadd(got, 1);
                }
            }
        }
        k = k + 1;
    }
    return got;
}

fn main() -> u64 {
    if argc() < 2 {
        return 2;
    }
    keccak_init();
    cw_init();
    if argc() > 2 && ns_eq(sys_argv(1), bufaddr(tb_m_dump), 5) == 1 {
        return tb_dump(sys_argv(2));
    }
    let dir = sys_argv(1);
    let dl = sys_n;
    if dl > 4096 {
        return 2;
    }
    let path = rt_alloc(TB_PATHN);
    rv_cpy(path, dir, dl);
    rv_cpy(path + dl, bufaddr(tb_name), 12);
    store8(path + dl + 12, 0);
    let full = rt_alloc(TB_PATHN);
    rv_cpy(full, path, dl + 12);
    rv_cpy(full + dl + 12, bufaddr(tb_ext), 8);
    tb_full = full;
    // empty a store a previous run left
    tb_empty(full);
    tb_blk = rt_alloc(TB_BSZ);
    tb_dig = rt_alloc(TB_DSZ);
    tb_cert = rt_alloc(TB_CSZ);
    tb_ncert = rt_alloc(TB_CSZ);
    tb_tmp = rt_alloc(TB_TMPN);
    tb_tmp2 = rt_alloc(TB_TMPN);
    tb_req = rt_alloc(TB_REQN);
    tb_dec = rt_alloc(TB_DECN);
    rv_init(0);
    tb_check(rv_open(path, tb_slen(path, TB_PATHN)), 2);
    if argc() > 3 && ns_eq(sys_argv(3), bufaddr(tb_m_w), 2) == 1 {
        tb_wmode = 1;
        tb_check(bs_wstart(), 30);
    }
    let bytes = tb_build();
    tb_deliver();
    // every height stored once; with its finalization unless it had none
    tb_word(bufaddr(tb_m_store), 32, bs_n);
    tb_word(bufaddr(tb_m_fstored), 32, rv_fstored);
    tb_word(bufaddr(tb_m_anc), 32, rv_astored);
    tb_check(bs_n == TB_N && bs_puts == TB_N, 3);
    tb_check(bs_size > bytes && bs_size < mem_add(bytes, TB_N * 200), 4);
    tb_word(bufaddr(tb_m_fnv), 32, tb_file_fnv());
    // history
    tb_history(500, 500, 12345);
    tb_word(bufaddr(tb_m_fin), 32, tb_fin_ok);
    tb_word(bufaddr(tb_m_fine), 32, tb_fin_err);
    tb_word(bufaddr(tb_m_blk), 32, tb_blk_ok);
    tb_word(bufaddr(tb_m_exact), 32, tb_exact);
    tb_check(tb_fin_ok + tb_fin_err == 500 && tb_blk_ok == 500 && tb_exact == tb_fin_ok + 500, 5);
    tb_check(rv_kin[0] == 500 && rv_kok[0] == 500 && rv_kin[1] == 500 && rv_kok[1] == tb_fin_ok, 6);
    // notarized: 200 in the notarized range, 100 older views
    let nok = 0;
    let nerr = 0;
    let nex = 0;
    let i = 0;
    while i < 300 fuel 300 {
        let h = TB_N - TB_NOTAR + 1 + tb_next() % TB_NOTAR;
        if i >= 200 {
            h = 1 + tb_next() % (TB_N - TB_NOTAR);
        }
        let r = tb_ask(tb_req_not(9000 + i, 0, h + 10), 9000 + i);
        if r == 1 {
            nok = mem_inc(nok);
            nex = mem_add(nex, tb_exact_pair(h, tb_nc(h), tb_nclen[h], VoteKind.Notarize));
        } else if r == 2 && i >= 200 {
            nerr = mem_inc(nerr);
        }
        i = i + 1;
    }
    tb_word(bufaddr(tb_m_not), 32, nok);
    tb_word(bufaddr(tb_m_note), 32, nerr);
    tb_word(bufaddr(tb_m_exact), 32, nex);
    tb_check(nok == 200 && nerr == 100 && nex == 200, 7);
    // unknown keys
    let unk = 0;
    let x = arena_tmp32();
    i = 0;
    while i < 32 fuel 32 {
        store8(x + i, 7 * i + 1);
        i = i + 1;
    }
    unk = unk + (tb_ask(rv_req_block(tb_reqg(), 1, x), 1) == 2);
    unk = unk + (tb_ask(tb_req_fin(2, TB_N + 5), 2) == 2);
    unk = unk + (tb_ask(tb_req_fin(3, 0), 3) == 2);
    unk = unk + (tb_ask(tb_req_not(4, 1, TB_N + 10), 4) == 2);
    unk = unk + (tb_ask(tb_req_not(5, 0, TB_N + 11), 5) == 2);
    tb_word(bufaddr(tb_m_unk), 32, unk);
    tb_check(unk == 5, 8);
    // fetching a notarization with its block (Notarized key): the response
    // parsed and the block checked against the notarization's payload
    let nf = 0;
    let h2 = TB_N - 3;
    tb_check(rv_want_notar(0, h2 + 10, 0) == 1 && rv_want_notar(0, h2 + 10, 0) == 0, 20);
    let we = rv_nfind(0, h2 + 10);
    let rq = rt_alloc(128);
    let qk = rv_req_notar(rq, 77, 0, h2 + 10);
    nf = nf + (qk <= 128 && rv_decode(rq, qk) == 1 && rv_ksub == 2 && rv_kep == 0 && rv_kview == h2 + 10);
    let resp = rt_alloc(TB_RESPN);
    let ncl = tb_nclen[h2];
    let bl2 = tb_len[h2];
    if ncl == 0 {
        return 1;
    }
    let pl = ncl - 1 + bl2;
    let rk = rv_resp_hdr(pl);
    if rk > 64 {
        return 1;
    }
    rv_cpy(resp, rv_txg(), rk);
    mem_put_be64(resp, 77);
    rv_cpy(resp + rk, tb_nc(h2) + 1, ncl - 1);
    rv_cpy(resp + rk + ncl - 1, tb_bs(h2, bl2), bl2);
    let tw1 = rv_wait_of(we);
    if tw1 != 0 {
        rv_go_send(tw1);
    }
    if we < RV_W {
        rv_rid[we] = 77;
        rv_peer[we] = 1;
    }
    nf = nf + (rv_on_msg(1, resp, rk + pl, 0) == 3 && rv_ncl == ncl - 1 && rv_len >= rv_ncl && rv_len - rv_ncl == bl2 && mem_eq(rv_got_digg(), tb_d(h2), 32) == 1 && we < RV_W && rv_st[we] == 0);
    // the wrong block for the notarization: refused, asked again
    rv_want_notar(0, h2 + 10, 0);
    we = rv_nfind(0, h2 + 10);
    rv_cpy(resp + rk + ncl - 1, tb_bs(h2 - 1, bl2), bl2);
    let tw2 = rv_wait_of(we);
    if tw2 != 0 {
        rv_go_send(tw2);
    }
    if we < RV_W {
        rv_rid[we] = 78;
    }
    mem_put_be64(resp, 78);
    let bad0 = rv_bad;
    nf = nf + (rv_on_msg(1, resp, rk + pl, 0) == 0 && rv_bad == mem_inc(bad0) && we < RV_W && rv_st[we] == 1);
    // a notarization arriving on channel 1 stops the fetch
    tb_give_cert(tb_nc(h2), ncl);
    nf = nf + (rv_nfind(0, h2 + 10) == U64_ALL);
    tb_word(bufaddr(tb_m_nf), 32, nf);
    tb_check(nf == 4, 21);
    // restart: reopen and forget the ring
    let fin_ok = tb_fin_ok;
    let t0 = sk_now_ms();
    tb_check(tb_reopen(), 9);
    let ms = mem_sub(sk_now_ms(), t0);
    na_eputs(bufaddr(tb_m_ms), 32);
    na_enum(ms);
    na_eputs(bufaddr(tb_m_rec), 16);
    na_enum(bs_n);
    na_eputs(bufaddr(tb_m_size), 16);
    na_enum(bs_size);
    na_eput(10);
    na_eflush();
    tb_word(bufaddr(tb_m_rest), 32, bs_n);
    tb_check(bs_n == TB_N && bs_trunc == 0, 10);
    i = 0;
    while i < RV_NS fuel RV_NS {
        rv_slen[i] = 0;
        i = i + 1;
    }
    tb_history(500, 500, 12345);
    tb_word(bufaddr(tb_m_rans), 32, tb_exact);
    tb_check(tb_fin_ok == fin_ok && tb_blk_ok == 500 && tb_exact == fin_ok + 500, 11);
    // torn tails
    let size0 = bs_size;
    let cut = 0;
    let junk = rt_alloc(BS_HDR + 1024);
    i = 0;
    while i < BS_HDR + 1024 && i < 2048 fuel 2048 {
        store8(junk + i, (i * 11) & 255);
        i = i + 1;
    }
    tb_append(junk, 30);
    tb_reopen();
    cut = cut + (bs_trunc == 30 && bs_n == TB_N && bs_size == size0);
    // a header that promises 900 bytes, then 100
    bs_put32(junk, BS_MAGIC);
    bs_put32(junk + 4, 0);
    bs_put32(junk + 8, 900);
    bs_put32(junk + 12, 0);
    tb_append(junk, BS_HDR + 100);
    tb_reopen();
    cut = cut + (bs_trunc == BS_HDR + 100 && bs_n == TB_N && bs_size == size0);
    // a whole record (a new block) whose body is then damaged
    let blN = tb_len[TB_N];
    let b2 = tb_bs(TB_N, blN);
    let cl1 = tb_clen[1];
    if cl1 == 0 {
        return 1;
    }
    tb_check(bs_put(TB_N + 7, tb_d(1), tb_c(1) + 1, cl1 - 1, b2, blN), 12);
    let len2 = mem_sub(bs_size, size0);
    tb_damage(mem_add(size0, BS_HDR + 40));
    tb_reopen();
    cut = cut + (bs_trunc == len2 && bs_n == TB_N && bs_size == size0 && bs_by_height(TB_N + 7) == U64_ALL);
    tb_word(bufaddr(tb_m_torn), 32, cut);
    tb_check(cut == 3, 13);
    // appended again after the cut, then found after a reopen
    tb_check(bs_put(TB_N + 7, tb_d(1), tb_c(1) + 1, cl1 - 1, b2, blN), 14);
    tb_reopen();
    tb_check(bs_n == TB_N + 1 && bs_trunc == 0 && bs_by_height(TB_N + 7) != U64_ALL, 15);
    // bounded: room for 256
    sys_close(bs_fd);
    bs_fd = 0;
    bs_open(tb_full, 256);
    let bok = 0;
    let h = TB_N - 100;
    while h <= TB_N fuel 128 {
        if tb_ask(tb_req_block(7, h), 7) == 1 && tb_exact_block(h) == 1 {
            bok = mem_inc(bok);
        }
        h = h + 1;
    }
    tb_word(bufaddr(tb_m_bnd), 32, bs_n);
    tb_check(bs_n <= 256 && bs_n > 128 && bok == 101 && bs_by_height(1) == U64_ALL && bs_by_height(TB_N + 7) != U64_ALL, 16);
    if tb_wmode == 1 {
        let og = tb_orphan();
        tb_word(bufaddr(tb_m_worph), 32, og);
        tb_check(og == 40, 31);
    }
    tb_backfill(dir, dl);
    if argc() > 2 {
        tb_real(sys_argv(2));
    }
    put('n'); put('e'); put('t'); put('_'); put('b'); put('s'); put('t'); put('o'); put('r'); put('e'); put(' ');
    put_num(tb_pass);
    put('/');
    put_num(tb_pass + tb_fail);
    put(10);
    flush();
    tb_empty(full);
    return tb_fail != 0;
}
