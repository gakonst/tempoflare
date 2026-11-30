// Offline fuzz of the full-state validator's consensus inputs below the
// voter (the voter itself is simplex_dst's and simplex_long_dst's): the
// certificates and votes it BLS-checks (consensus/verify.tl, as
// sx_validator's vd_on_vote, vd_on_cert and vd_sync) and the resolver
// answers it catches up from (net/resolver.tl's Finalized{h} window with
// the by-digest gap fill, committed as vd_sync commits them).
//
//   cons_fuzz SEEDS DIR [BASE [N]] [< src-tl/consensus/fixtures/epoch_dkg.txt]
//
// The chain is N blocks (100; at most CF_MAXB - 1) in the shape the
// resolver reads (cf_chain), each with a finalization (view h, parent
// view h - 1) signed with a test key at threshold 1, as sync_bench does.
// DIR holds the block store (removed at the end).
//
// Part A, per seed: certificates and votes (notarize, nullify, finalize,
// random rounds) mutated (bit flips, byte overwrites, truncation,
// extension, insertion, deletion, a field's bytes from another message);
// a mutant that decodes and BLS-verifies (a vote against its signer's key:
// signer 0 only) must be the original byte for byte, every original must
// verify, and batches of up to 6 originals and mutants must agree with
// the one-by-one checks (cwv_batch_check accepts only when every member
// verifies alone, and accepts when they all do).
//
// Part B, per seed: a node anchored at genesis catches up to block N from
// 2 to 5 in-process peers (np_send is the harness's network: random delays
// up to 400 ms, 5% of messages dropped and 5% duplicated) that answer from
// a block store with no finalization for a random tenth of the heights
// (gap blocks, fetched by digest). Peer 0 is honest; each other peer has
// a random set of faults: Error for everything, a random byte flipped, a
// wrong request ID, the answer for another height, a truncated answer, no
// answer, a stale earlier answer, every answer twice, the block's
// transactions changed with its header (so its digest) kept. The node takes runs
// as vd_sync does (rv_sy_trim, the top finalization checked, one by one
// when it fails without a gap, rv_sy_fail_at with one). Checks: every
// committed block is the chain's at its height (its digest and the hash
// of its header) and has the chain block's bytes (the digest covers only
// the header: a block whose transactions a peer changed must be refused
// on arrival, rv_body_ok, never committed: body), and the node reaches N
// within 300 simulated seconds.
//
// Part C, per seed, when the epoch_dkg fixture is on stdin: the DKG
// messages of a live round (dealings, logs, acks) with mutants, duplicates,
// wrong keys and wrong rounds (cf_part_c below).
//
// Prints "cons_fuzz seeds S certs C cert_acc A votes V vote_acc W batches B
// gap G runs R commits K wrong 0 stalls 0 bad X err E tmo T body 0
// tampered M body_bad Z" (M answers with changed transactions sent, Z
// answers the resolver refused for their body), with the fixture
// " dkg_msgs D dkg_acc T dkg_refused R", and exits 1 on
// any check failure (the seed and part are printed).
const CF_MAXB = 160;
const CF_Q = 4096;
const CF_RQ = 96;
const CF_RESP = 140000;
const CF_BL = 4608;
// cf_bbuf: CF_MAXB blocks of at most CF_BL bytes; a block starts at most at
// CF_BOFF (CF_BBN - CF_BL)
const CF_BBN = 737280;
const CF_BOFF = 732672;
const CF_DGN = 5120;          // cf_bdig: 32 * CF_MAXB
const CF_CTN = 40960;         // cf_cert: 256 * CF_MAXB
const CF_QBN = 393216;        // cf_qbuf: CF_RQ * CF_Q
const CF_LASTN = 2240000;     // cf_last: CF_RESP * NP_MAX
const CF_EN = 2200;           // cf_t, cf_e
const CF_PATHN = 4160;

var cf_rng: u64;
var cf_now: u64;
@range(CF_MAXB - 1) var cf_n: u64;
@range(CF_BBN) var cf_boff: [u64; CF_MAXB];
@range(CF_BL) var cf_blen: [u64; CF_MAXB];
var cf_bdig: [u8; CF_DGN];
var cf_bbuf: [u8; CF_BBN];
var cf_cert: [u8; CF_CTN];
@range(256) var cf_clen: [u64; CF_MAXB];
var cf_ident: [u8; 96];
var cf_fail: u64;
var cf_m: [u8; 256] = "cons_fuzz seeds certs cert_acc votes vote_acc batches gap runs commits wrong stalls bad err tmo body tampered body_bad dkg_msgs dkg_acc dkg_refused sync_cases sync_stalls sync_refused sync_fin_checked sync_bad ";
var cf_m_fail: [u8; 32] = "cons_fuzz: FAIL seed ";
var cf_m_what: [u8; 16] = " check ";
var cf_ns: [u8; 8] = "TEMPO";
var cf_ext: [u8; 32] = "/cons-fuzz.blocks";

fn cf_rnd() -> u64 {
    cf_rng = wadd(cf_rng, 0x9e3779b97f4a7c15);
    let z = cf_rng;
    z = wmul(z ^ (z >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

fn cf_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return cf_rnd() % n;
}

// 1 + cf_below(cf_n): a random height of the chain, also in cf_h.
@range(CF_MAXB - 1) var cf_h: u64;
fn cf_pick() -> u64 {
    let nn = cf_n;
    let h = 1;
    if nn > 0 {
        h = 1 + cf_below(nn) % nn;
    }
    cf_h = h;
    return h;
}

// Byte i of the span (b, cap), and v written there; each halts outside it.
@span(b, cap) fn cf_ld(b: u64, cap: u64, i: u64) -> u64 {
    if i >= cap {
        rt_fatal(70);
        return 0;
    }
    return mem_ld8(b, cap, i);
}

@span(b, cap) fn cf_st(b: u64, cap: u64, i: u64, v: u64) -> u64 {
    if i >= cap || v > 255 {
        rt_fatal(70);
        return 0;
    }
    return mem_st8(b, cap, i, v);
}

// 1 when the first n bytes of the spans (a, an) and (b, bn) are the same.
@span(a, an, b, bn) fn cf_eqn(a: u64, an: u64, b: u64, bn: u64, n: u64) -> u64 {
    if n > 1048576 {
        rt_fatal(70);
        return 0;
    }
    let i = 0;
    while i < n fuel 1048576 {
        if cf_ld(a, an, i) != cf_ld(b, bn, i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// The k bytes at p, an address inside the n-byte span a (mem_sl halts
// unless they lie in it).
@span(a, n, return, k) fn cf_win(a: u64, n: u64, p: u64, k: u64) -> u64 {
    return mem_sl(a, n, wsub(p, a), k);
}

// The chain's buffers as spans: block h's digest, its certificate slot,
// n bytes of the blocks at off.
@span(return, 32) @pre(h < CF_MAXB) fn cf_dig(h: u64) -> u64 {
    return mem_sl(bufaddr(cf_bdig), CF_DGN, 32 * h, 32);
}

@span(return, 256) @pre(h < CF_MAXB) fn cf_ct(h: u64) -> u64 {
    return mem_sl(bufaddr(cf_cert), CF_CTN, 256 * h, 256);
}

@span(return, n) fn cf_bb(off: u64, n: u64) -> u64 {
    return mem_sl(bufaddr(cf_bbuf), CF_BBN, off, n);
}

// A check failed: seed s, check c.
fn cf_bad(s: u64, c: u64) -> u64 {
    cf_fail = wadd(cf_fail, 1);
    na_eputs(bufaddr(cf_m_fail), 32);
    na_enum(s);
    na_eputs(bufaddr(cf_m_what), 16);
    na_enum(c);
    na_eput(10);
    na_eflush();
    return 0;
}

// " word v": word k of cf_m and v.
fn cf_kv(k: u64, v: u64) -> u64 {
    let i = 0;
    while k > 0 && i < 256 fuel 256 {
        if cf_m[i] == ' ' {
            k = k - 1;
        }
        i = i + 1;
    }
    put(' ');
    while i < 256 && cf_m[i] != ' ' fuel 256 {
        put(cf_m[i]);
        i = i + 1;
    }
    put(' ');
    put_num(v);
    return 0;
}

// --- the chain ----------------------------------------------------------------------

// An RLP header for a string (list 0) or list (list 1) of n bytes in header
// slot k (cf_rh at 4 k, cf_rhn[k] bytes); its length.
@range(3) var cf_rhn: [u64; 4];
var cf_rh: [u8; 16];
@pre(k < 4) fn cf_rlp(k: u64, list: u64, n: u64) -> u64 {
    let b = 128;
    if list == 1 {
        b = 192;
    }
    let o = 4 * k;
    if n < 56 {
        cf_rh[o] = b + n;
        cf_rhn[k] = 1;
        return 1;
    }
    if n < 256 {
        cf_rh[o] = b + 56;
        cf_rh[o + 1] = n;
        cf_rhn[k] = 2;
        return 2;
    }
    if n >= 65536 {
        rt_fatal(70);
        return 0;
    }
    cf_rh[o] = b + 57;
    cf_rh[o + 1] = n >> 8;
    cf_rh[o + 2] = n & 255;
    cf_rhn[k] = 3;
    return 3;
}

// Header slot k copied to byte at of cf_t, cf_e or cf_bbuf; its length.
@pre(k < 4) fn cf_t_hdr(k: u64, at: u64) -> u64 {
    let n = cf_rhn[k];
    if at > 2190 {
        rt_fatal(70);
        return 0;
    }
    let j = 0;
    while j < n fuel 3 {
        cf_t[at + j] = cf_rh[4 * k + j];
        j = j + 1;
    }
    return n;
}

@pre(k < 4) fn cf_e_hdr(k: u64, at: u64) -> u64 {
    let n = cf_rhn[k];
    if at > 2190 {
        rt_fatal(70);
        return 0;
    }
    let j = 0;
    while j < n fuel 3 {
        cf_e[at + j] = cf_rh[4 * k + j];
        j = j + 1;
    }
    return n;
}

@pre(k < 4) fn cf_b_hdr(k: u64, at: u64) -> u64 {
    let n = cf_rhn[k];
    if at > 737276 {
        rt_fatal(70);
        return 0;
    }
    let j = 0;
    while j < n fuel 3 {
        cf_bbuf[at + j] = cf_rh[4 * k + j];
        j = j + 1;
    }
    return n;
}

// Blocks 1..n in the shape resolver.tl reads: [[0, 0, 0, [parent, ommers
// hash, "", "", transactions root, "", "", "", number, padding]], txs, []],
// each on its parent, with 0 to 2000 bytes of padding and a body that
// matches its header (rv_body_ok): 0 to 5 transactions (typed: a string
// of a type byte and 19 to 199 bytes; legacy: a list of one string), or
// in one block of 8, 128 to 327 three-byte typed ones (index keys of one,
// two and three bytes). cf_toff[h] is where the transactions list starts
// in block h, cf_tlen[h] its length. Block 0's digest is a fixed value.
@range(CF_BL) var cf_toff: [u64; CF_MAXB];
@range(CF_BL) var cf_tlen: [u64; CF_MAXB];
var cf_t: [u8; CF_EN];
var cf_e: [u8; CF_EN];
var cf_ox: [u8; 8];
fn cf_chain(n: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        cf_bdig[i] = 7 * i + 1;
        i = i + 1;
    }
    let off = 0;
    let h = 1;
    while h <= n && h < CF_MAXB fuel CF_MAXB {
        if h < 1 || off > CF_BOFF {
            rt_fatal(70);
            return 0;
        }
        // the transactions list at cf_t (its payload from 3)
        let tp = 3;
        let nt = cf_below(6);
        let tiny = 0;
        if cf_below(8) == 0 {
            nt = 128 + cf_below(200) % 200;
            tiny = 1;
        }
        if nt > 400 {
            rt_fatal(70);
            return 0;
        }
        i = 0;
        while i < nt fuel 400 {
            if tp > 1990 {
                rt_fatal(70);
                return 0;
            }
            let l = 20 + cf_below(180) % 180;
            if tiny == 1 {
                cf_t[tp] = 0x82;
                cf_t[tp + 1] = 1 + cf_below(4) % 4;
                cf_t[tp + 2] = cf_below(256) & 255;
                tp = tp + 3;
                l = 0;
            } else if cf_below(2) == 0 {
                cf_rlp(0, 0, l);
                cf_t_hdr(0, tp);
                tp = tp + cf_rhn[0];
                cf_t[tp] = 1 + cf_below(4) % 4;
                tp = tp + 1;
                l = l - 1;
            } else {
                cf_rlp(1, 0, l);
                cf_rlp(0, 1, cf_rhn[1] + l);
                cf_t_hdr(0, tp);
                tp = tp + cf_rhn[0];
                cf_rlp(0, 0, l);
                cf_t_hdr(0, tp);
                tp = tp + cf_rhn[0];
            }
            let j = 0;
            while j < l fuel 200 {
                cf_t[tp + j] = cf_below(256) & 255;
                j = j + 1;
            }
            tp = tp + l;
            i = i + 1;
        }
        if tp < 3 || tp > 2190 {
            rt_fatal(70);
            return 0;
        }
        // its list header right before the payload
        cf_rlp(0, 1, tp - 3);
        let th = cf_rhn[0];
        let t0 = 3 - th;
        cf_t_hdr(0, t0);
        let txl = tp - t0;
        // the inner header's items
        cf_e[0] = 160;
        let hp = h - 1;
        let j2 = 0;
        while j2 < 32 fuel 32 {
            cf_e[1 + j2] = cf_bdig[32 * hp + j2];
            j2 = j2 + 1;
        }
        cf_e[33] = 160;
        cf_ox[0] = 192;
        keccak256(bufaddr(cf_ox), 1, mem_sl(bufaddr(cf_e), CF_EN, 34, 32));
        cf_e[66] = 128;
        cf_e[67] = 128;
        cf_e[68] = 160;
        let tb = mem_sl(bufaddr(cf_t), CF_EN, t0, txl);
        if rv_list_root(tb, txl, tb, mem_at(bufaddr(cf_t), CF_EN, tp), 1, mem_sl(bufaddr(cf_e), CF_EN, 69, 32)) != 1 {
            return 0;
        }
        cf_e[101] = 128;
        cf_e[102] = 128;
        cf_e[103] = 128;
        let p = 104;
        if h < 128 {
            cf_e[104] = h;
            p = 105;
        } else {
            cf_e[104] = 129;
            cf_e[105] = h;
            p = 106;
        }
        let pad = cf_below(2000) % 2000;
        cf_rlp(0, 0, pad);
        cf_e_hdr(0, p);
        p = p + cf_rhn[0];
        let j3 = 0;
        while j3 < pad fuel 2000 {
            cf_e[p + j3] = cf_below(256) & 255;
            j3 = j3 + 1;
        }
        // one byte below 0x80 is its own encoding: as 0x81 b it is not
        // canonical and rv_body_ok refuses the block (the same draws, so
        // every other chain stays as it was)
        if pad == 1 {
            cf_e[p] = (cf_e[p] | 128) & 255;
        }
        p = p + pad;
        // [0, 0, 0, [inner]] then the block [that, txs, []]
        cf_rlp(1, 1, p);
        let hl = cf_rhn[1];
        let wl = 3 + hl + p;
        cf_rlp(2, 1, wl);
        let ol = cf_rhn[2];
        cf_rlp(3, 1, ol + wl + txl + 1);
        let bl = cf_rhn[3];
        let q = 0;
        cf_b_hdr(3, off);
        q = q + bl;
        let hs = q;
        cf_b_hdr(2, off + q);
        q = q + ol;
        cf_bbuf[off + q] = 128;
        cf_bbuf[off + q + 1] = 128;
        cf_bbuf[off + q + 2] = 128;
        q = q + 3;
        cf_b_hdr(1, off + q);
        q = q + hl;
        let j4 = 0;
        while j4 < p fuel CF_EN {
            cf_bbuf[off + q + j4] = cf_e[j4];
            j4 = j4 + 1;
        }
        q = q + p;
        cf_toff[h] = q;
        cf_tlen[h] = txl;
        let j5 = 0;
        while j5 < txl fuel CF_EN {
            cf_bbuf[off + q + j5] = cf_t[t0 + j5];
            j5 = j5 + 1;
        }
        q = q + txl;
        cf_bbuf[off + q] = 192;
        q = q + 1;
        keccak256(mem_at(bufaddr(cf_bbuf), CF_BBN, off + hs), ol + wl, cf_dig(h));
        cf_boff[h] = off;
        cf_blen[h] = q;
        let bq = q;
        if bq > CF_BL || rv_binfo(cf_bb(off, bq), bq) != 1 || rv_bh != h || mem_eq(rv_bparg(), cf_dig(hp), 32) != 1 || rv_body_ok(cf_bb(off, bq), bq) != 1 {
            return 0;
        }
        off = off + bq;
        cf_n = h;
        h = h + 1;
    }
    return 1;
}

// Finalizations of blocks 1..N under the test key; 1 when the first checks.
var cf_sk: [u8; 32];
var cf_v: [u8; 512];
fn cf_sign() -> u64 {
    cw_init();
    cwv_init(bufaddr(cf_ns), 5);
    let i = 0;
    while i < 32 fuel 32 {
        cf_sk[i] = i + 1;
        i = i + 1;
    }
    cws_set_share(bufaddr(cf_sk));
    cws_my_pk(bufaddr(cf_ident));
    let nn = cf_n;
    let h = 1;
    while h <= nn fuel CF_MAXB {
        if h < 1 {
            rt_fatal(70);
            return 0;
        }
        let vl = cws_vote(bufaddr(cf_v), VoteKind.Finalize, 0, h, h - 1, cf_dig(h), 0);
        if vl == 0 || vl > 512 || cw_decode_vote(bufaddr(cf_v), vl) != 1 {
            return 0;
        }
        let cl = cw_encode_cert(cf_ct(h), VoteKind.Finalize, 0, h, h - 1, cf_dig(h), cw_vsig_s(), cw_ssig_s());
        if cl > 256 {
            return 0;
        }
        cf_clen[h] = cl;
        h = h + 1;
    }
    if cw_decode_cert(cf_ct(1), cf_clen[1]) != 1 {
        return 0;
    }
    return cwv_cert(bufaddr(cf_ident));
}

// --- part A: certificates and votes ---------------------------------------------------

// Mutates the n bytes at b (a span of cap bytes, room for n + 3) once or
// more, other from a second message (a span of on bytes): its new length.
@span(b, cap, other, on) fn cf_mutate(b: u64, cap: u64, n: u64, other: u64, on: u64) -> u64 {
    if n > 4096 {
        rt_fatal(70);
        return 0;
    }
    let k = 1 + cf_below(3) % 3;
    let r = 0;
    while r < k fuel 8 {
        r = r + 1;
        let op = cf_below(8);
        if n == 0 {
            op = 4;
        }
        let i = 0;
        if n > 0 {
            i = cf_below(n) % n;
        }
        if op == 0 || op == 1 {
            cf_st(b, cap, i, cf_ld(b, cap, i) ^ (1 << (cf_below(8) % 8)));
        } else if op == 2 {
            cf_st(b, cap, i, cf_below(256) & 255);
        } else if op == 3 {
            n = i;
        } else if op == 4 {
            if n < 4000 {
                cf_st(b, cap, n, cf_below(256) & 255);
                n = n + 1;
            }
        } else if op == 5 {
            if n < 4000 {
                if i > n {
                    rt_fatal(70);
                    return 0;
                }
                let m = n - i;
                let s = 0;
                while s < m fuel 4096 {
                    let j = wsub(n, s);
                    cf_st(b, cap, j, cf_ld(b, cap, wsub(j, 1)));
                    s = s + 1;
                }
                cf_st(b, cap, i, cf_below(256) & 255);
                n = n + 1;
            }
        } else if op == 6 {
            if n < 1 {
                rt_fatal(70);
                return 0;
            }
            let e = n - 1;
            let j = i;
            while j < e fuel 4096 {
                cf_st(b, cap, j, cf_ld(b, cap, j + 1));
                j = j + 1;
            }
            n = e;
        } else {
            // a run of the other message's bytes at the same offset
            let l = 1 + cf_below(48) % 48;
            let j = 0;
            while j < l && i + j < n && i + j < on fuel 64 {
                cf_st(b, cap, i + j, cf_ld(other, on, i + j));
                j = j + 1;
            }
        }
    }
    return n;
}

var cf_certs: u64;
var cf_cert_acc: u64;
var cf_votes: u64;
var cf_vote_acc: u64;
var cf_batches: u64;
var cf_mb: [u8; 4096];
var cf_ob: [u8; 1024];
@range(512) var cf_bln: [u64; 8];
var cf_badd: [u64; 8];

// Slot i (512 bytes) of cf_mb; the second half of cf_ob.
@span(return, 512) @pre(i < 8) fn cf_mbs(i: u64) -> u64 {
    return mem_sl(bufaddr(cf_mb), 4096, 512 * i, 512);
}

@span(return, 512) fn cf_ob2() -> u64 {
    return mem_sl(bufaddr(cf_ob), 1024, 512, 512);
}

// A certificate (tag and body): 1 when it decodes as a finalization and
// verifies.
@span(c, n) fn cf_cert_ok(c: u64, n: u64) -> u64 {
    return cw_decode_cert(c, n) == 1 && cw_kind == VoteKind.Finalize && cwv_cert(bufaddr(cf_ident)) == 1;
}

fn cf_part_a(seed: u64) -> u64 {
    // certificates
    let c = 0;
    while c < 6 fuel 6 {
        cf_pick();
        let h = cf_h;
        cf_pick();
        let h2 = cf_h;
        let on = cf_clen[h];
        rv_cpy(bufaddr(cf_mb), cf_ct(h), on);
        let on2 = cf_clen[h2];
        let n = cf_mutate(bufaddr(cf_mb), 4096, on, cf_ct(h2), on2);
        if n > 4096 {
            rt_fatal(70);
            return 0;
        }
        cf_certs = wadd(cf_certs, 1);
        if cf_cert_ok(bufaddr(cf_mb), n) == 1 {
            cf_cert_acc = wadd(cf_cert_acc, 1);
            if n != on || cf_eqn(bufaddr(cf_mb), 4096, cf_ct(h), 256, on) == 0 {
                cf_bad(seed, 1);
            }
        }
        if cf_below(4) == 0 && cf_cert_ok(cf_ct(h), on) == 0 {
            cf_bad(seed, 2);
        }
        c = c + 1;
    }
    // votes (signer 0, our key: a vote naming another signer is checked
    // against that signer's key, which this harness does not have)
    let v = 0;
    while v < 6 fuel 6 {
        let kind = VoteKind(cf_below(3));
        let ep = cf_below(4);
        let view = cf_below(1000);
        if cf_below(8) == 0 {
            view = 18446744073709551615 - cf_below(4) % 4;
        }
        let par = 0;
        if view > 0 {
            par = cf_below(view);
        }
        cf_pick();
        let h = cf_h;
        let on = cws_vote(bufaddr(cf_ob), kind, ep, view, par, cf_dig(h), 0);
        let kind2 = VoteKind(cf_below(3));
        let ep2 = cf_below(4);
        let view2 = cf_below(1000);
        cf_pick();
        let h2 = cf_h;
        let ol = cws_vote(cf_ob2(), kind2, ep2, view2, 0, cf_dig(h2), 0);
        if on > 512 || ol > 512 {
            rt_fatal(70);
            return 0;
        }
        rv_cpy(bufaddr(cf_mb), bufaddr(cf_ob), on);
        let n = cf_mutate(bufaddr(cf_mb), 4096, on, cf_ob2(), ol);
        if n > 4096 {
            rt_fatal(70);
            return 0;
        }
        cf_votes = wadd(cf_votes, 1);
        if cw_decode_vote(bufaddr(cf_mb), n) == 1 && cw_signer == 0 && cwv_vote(bufaddr(cf_ident)) == 1 {
            cf_vote_acc = wadd(cf_vote_acc, 1);
            if n != on || cf_eqn(bufaddr(cf_mb), 4096, bufaddr(cf_ob), 1024, on) == 0 {
                cf_bad(seed, 3);
            }
        }
        if cf_below(4) == 0 && (cw_decode_vote(bufaddr(cf_ob), on) != 1 || cwv_vote(bufaddr(cf_ident)) != 1) {
            cf_bad(seed, 4);
        }
        v = v + 1;
    }
    // a batch of up to 6, originals and mutants, against the one-by-one checks
    let k = 1 + cf_below(6) % 6;
    let all = 1;
    let added = 0;
    cwv_batch_reset();
    let i = 0;
    while i < k fuel 6 {
        cf_pick();
        let h = cf_h;
        let n = cf_clen[h];
        rv_cpy(cf_mbs(i), cf_ct(h), n);
        if cf_below(3) == 0 {
            cf_pick();
            let h2 = cf_h;
            let on2 = cf_clen[h2];
            n = cf_mutate(cf_mbs(i), 512, n, cf_ct(h2), on2);
        }
        if n > 512 {
            rt_fatal(70);
            return 0;
        }
        cf_bln[i] = n;
        cf_badd[i] = 0;
        if cw_decode_cert(cf_mbs(i), n) == 1 && cw_kind == VoteKind.Finalize && cwv_batch_add() == 1 {
            added = wadd(added, 1);
            cf_badd[i] = 1;
        } else {
            all = 0;
        }
        i = i + 1;
    }
    let batch = 0;
    if added > 0 && cwv_batch_check(bufaddr(cf_ident)) == 1 {
        batch = 1;
    }
    i = 0;
    while i < k fuel 6 {
        if cf_cert_ok(cf_mbs(i), cf_bln[i]) == 0 {
            all = 0;
            if batch == 1 && cf_badd[i] == 1 {
                // the batch took a member that fails alone
                cf_bad(seed, 5);
            }
        }
        i = i + 1;
    }
    if all == 1 && batch == 0 {
        cf_bad(seed, 6);
    }
    cf_batches = wadd(cf_batches, 1);
    cf_vote_batch(seed);
    return 0;
}

// A vote batch (cwv_vb_*, as sx_validator's vq_check) of up to 3 votes,
// originals and mutants, against the one-by-one checks: it accepts only
// when every member verifies alone, and accepts when they all do.
fn cf_vote_batch(seed: u64) -> u64 {
    let k = 1 + cf_below(3) % 3;
    let all = 1;
    let added = 0;
    cwv_vb_reset();
    let i = 0;
    while i < k fuel 3 {
        let kind = VoteKind(cf_below(3));
        let ep = cf_below(4);
        let view = cf_below(1000);
        cf_pick();
        let h = cf_h;
        let n = cws_vote(cf_mbs(i), kind, ep, view, 0, cf_dig(h), 0);
        if cf_below(3) == 0 {
            let kind2 = VoteKind(cf_below(3));
            let ep2 = cf_below(4);
            let view2 = cf_below(1000);
            cf_pick();
            let h2 = cf_h;
            let ol = cws_vote(bufaddr(cf_ob), kind2, ep2, view2, 0, cf_dig(h2), 0);
            if ol > 1024 {
                rt_fatal(70);
                return 0;
            }
            n = cf_mutate(cf_mbs(i), 512, n, bufaddr(cf_ob), ol);
        }
        if n > 512 {
            rt_fatal(70);
            return 0;
        }
        cf_bln[i] = n;
        cf_badd[i] = 0;
        if cw_decode_vote(cf_mbs(i), n) == 1 && cw_signer == 0 && cwv_vb_add(bufaddr(cf_ident)) == 1 {
            added = wadd(added, 1);
            cf_badd[i] = 1;
        } else {
            all = 0;
        }
        i = i + 1;
    }
    let batch = 0;
    if added > 0 && cwv_vb_check() == 1 {
        batch = 1;
    }
    i = 0;
    while i < k fuel 3 {
        if cw_decode_vote(cf_mbs(i), cf_bln[i]) != 1 || cw_signer != 0 || cwv_vote(bufaddr(cf_ident)) != 1 {
            all = 0;
            if batch == 1 && cf_badd[i] == 1 {
                cf_bad(seed, 7);
            }
        }
        i = i + 1;
    }
    if all == 1 && batch == 0 {
        cf_bad(seed, 8);
    }
    cf_batches = wadd(cf_batches, 1);
    return 0;
}

// --- part B: the catch-up window over faulty peers -----------------------------------

// np_* as net/peers.tl names them, for the resolver: the harness is its
// network.
const NP_MAX = 16;
var np_fd: [u64; NP_MAX];
var np_n: u64;
var np_me: u64;

@range(NP_MAX - 1) var cf_qpeer: [u64; CF_Q];
var cf_qdue: [u64; CF_Q];
@range(CF_RQ) var cf_qlen: [u64; CF_Q];
var cf_qon: [u64; CF_Q];
var cf_qbuf: [u8; CF_QBN];
var cf_role: [u64; NP_MAX];
var cf_last: [u8; CF_LASTN];   // per peer: its previous answer (role 64)
@range(CF_RESP) var cf_lastn: [u64; NP_MAX];
var cf_resp: [u8; CF_RESP];
var cf_req: [u8; CF_RQ];

// Queue slot i; peer p's previous answer; n bytes of cf_resp at off.
@span(return, CF_RQ) @pre(i < CF_Q) fn cf_qs(i: u64) -> u64 {
    return mem_sl(bufaddr(cf_qbuf), CF_QBN, CF_RQ * i, CF_RQ);
}

@span(return, CF_RESP) @pre(p < NP_MAX) fn cf_lasts(p: u64) -> u64 {
    return mem_sl(bufaddr(cf_last), CF_LASTN, CF_RESP * p, CF_RESP);
}

@span(return, n) fn cf_rs(off: u64, n: u64) -> u64 {
    return mem_sl(bufaddr(cf_resp), CF_RESP, off, n);
}

@span(m, n) fn cf_enq(peer: u64, m: u64, n: u64, delay: u64) -> u64 {
    if n > CF_RQ || peer >= NP_MAX {
        return 0;
    }
    let i = 0;
    while i < CF_Q fuel CF_Q {
        if cf_qon[i] == 0 {
            cf_qon[i] = 1;
            cf_qpeer[i] = peer;
            cf_qdue[i] = wadd(cf_now, delay);
            cf_qlen[i] = n;
            rv_cpy(cf_qs(i), m, n);
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

@span(m, n) fn np_send(peer: u64, ch: u64, ep: u64, m: u64, n: u64) -> u64 {
    if peer >= np_n || peer == np_me {
        return 0;
    }
    if cf_ex == 1 {
        // part D: every request answered at once, in order
        cf_enq(peer, m, n, 0);
        return 1;
    }
    // the network: 5% lost, 5% twice, up to 400 ms
    if cf_below(20) == 0 {
        return 1;
    }
    cf_enq(peer, m, n, cf_below(400));
    if cf_below(20) == 0 {
        cf_enq(peer, m, n, cf_below(400));
    }
    return 1;
}

// Peer p answers the request in cf_req (n bytes) as its role says.
@pre(p < NP_MAX && n <= CF_RQ) fn cf_answer(p: u64, n: u64) -> u64 {
    let role = cf_role[p];
    if rv_decode(bufaddr(cf_req), n) != 1 || rv_kind != 0 {
        return 0;
    }
    if (role & 32) != 0 && cf_below(2) == 0 {
        return 0;
    }
    if (role & 8) != 0 && rv_ksub == 1 && cf_below(2) == 0 {
        // the answer for another height
        rv_kh = wadd(rv_kh, 1 + cf_below(3) % 3);
    }
    // the height of the block the answer carries
    let nn = cf_n;
    let bh = 0;
    if rv_ksub == 1 {
        bh = rv_kh;
    } else if rv_ksub == 0 {
        let j = 1;
        while j <= nn fuel CF_MAXB {
            if mem_eq(mem_sl(bufaddr(cf_req), CF_RQ, rv_kdig, 32), cf_dig(j), 32) == 1 {
                bh = j;
                break;
            }
            j = j + 1;
        }
    }
    let k = 0;
    if (role & 1) != 0 && cf_below(2) == 0 {
        k = rv_err(rv_txg(), rv_id);
    } else {
        k = rv_answer(bufaddr(cf_req));
    }
    if k == 0 || k > CF_RESP {
        return 0;
    }
    rv_cpy(bufaddr(cf_resp), rv_txg(), k);
    if (role & 64) != 0 && cf_lastn[p] != 0 && cf_below(3) == 0 {
        // a stale earlier answer
        let t = cf_lastn[p];
        rv_cpy(bufaddr(cf_resp), cf_lasts(p), t);
        cf_lastn[p] = 0;
        k = t;
    } else if (role & 64) != 0 {
        rv_cpy(cf_lasts(p), bufaddr(cf_resp), k);
        cf_lastn[p] = k;
    }
    if (role & 256) != 0 && cf_below(2) == 0 && bh >= 1 && bh <= nn && cf_resp[8] == 1 {
        let bl = cf_blen[bh];
        let tl = cf_tlen[bh];
        if k >= bl && tl > 1 {
            // the block's transactions changed, its header kept (its digest
            // still matches)
            let o = k - bl;
            if cf_eqn(cf_rs(o, bl), bl, cf_bb(cf_boff[bh], bl), bl, bl) == 1 {
                let i = o + cf_toff[bh] + cf_below(tl) % tl;
                cf_st(bufaddr(cf_resp), CF_RESP, i, cf_ld(bufaddr(cf_resp), CF_RESP, i) ^ (1 + cf_below(255) % 255));
                cf_tamper = wadd(cf_tamper, 1);
            }
        }
    }
    if (role & 2) != 0 && cf_below(2) == 0 && k > 9 {
        let i = 9 + cf_below(k - 9) % (k - 9);
        cf_st(bufaddr(cf_resp), CF_RESP, i, cf_ld(bufaddr(cf_resp), CF_RESP, i) ^ (1 << (cf_below(8) % 8)));
    }
    if (role & 4) != 0 && cf_below(3) == 0 {
        cf_st(bufaddr(cf_resp), CF_RESP, 7, cf_ld(bufaddr(cf_resp), CF_RESP, 7) ^ (1 + cf_below(255) % 255));
    }
    if (role & 16) != 0 && cf_below(3) == 0 && k > 1 {
        k = 1 + cf_below(k - 1) % (k - 1);
    }
    if (role & 1024) != 0 && rv_ksub == 1 && bh >= 1 && bh <= nn && bh < 64 && ((cf_exbad >> bh) & 1) == 1 && ((cf_exused >> bh) & 1) == 0 {
        cf_exused = cf_exused | (1 << bh);
        cf_sigflip(k, bh);
    }
    rv_on_msg(p, bufaddr(cf_resp), k, cf_now);
    if (role & 128) != 0 {
        rv_on_msg(p, bufaddr(cf_resp), k, cf_now);
    }
    return 1;
}

// Every queued request due now, answered.
fn cf_deliver() -> u64 {
    let i = 0;
    while i < CF_Q fuel CF_Q {
        if cf_qon[i] == 1 && cf_qdue[i] <= cf_now {
            cf_qon[i] = 0;
            // the request may be overwritten by requests sent meanwhile
            let ql = cf_qlen[i];
            let qp = cf_qpeer[i];
            rv_cpy(bufaddr(cf_req), cf_qs(i), ql);
            cf_answer(qp, ql);
        }
        i = i + 1;
    }
    return 0;
}

var cf_gaps: u64;
var cf_runs: u64;
var cf_commits: u64;
var cf_wrong: u64;
var cf_body: u64;
var cf_tamper: u64;
var cf_stop: u64;
var cf_stalls: u64;
var cf_cb: [u8; 8192];
@range(256) var cf_cl: [u64; 32];
var cf_hb: [u8; 32];

// Finalization slot i (256 bytes) of cf_cb.
@span(return, 256) @pre(i < 32) fn cf_cbs(i: u64) -> u64 {
    return mem_sl(bufaddr(cf_cb), 8192, 256 * i, 256);
}

// The n bytes at p, which rv_sy_pick_at points into the resolver's sync
// buffer, as a span (halts unless they lie in it); the picked entry's
// digest (rv_sy_d, in the resolver's sync digests).
@span(return, n) fn cf_syin(p: u64, n: u64) -> u64 {
    return mem_sl(rv_sy_bufg(), RV_SY_BUFN, wsub(p, rv_sy_bufg()), n);
}

@span(return, 32) fn cf_sydig() -> u64 {
    return mem_sl(rv_sy_digg(), RV_SY_DIGN, wsub(rv_sy_d, rv_sy_digg()), 32);
}

// The block at base (rv_sy_pick_at(0)) is the chain's: its digest and the
// hash of its header; 1 when it is.
fn cf_right() -> u64 {
    let h = rv_sy_base;
    let nn = cf_n;
    if h < 1 || h > nn {
        return 0;
    }
    if mem_eq(cf_sydig(), cf_dig(h), 32) == 0 {
        return 0;
    }
    let bl = rv_sy_bl;
    if rv_block_hash(cf_syin(rv_sy_b, bl), bl, bufaddr(cf_hb)) == 0 || mem_eq(bufaddr(cf_hb), cf_dig(h), 32) == 0 {
        return 0;
    }
    return 1;
}

// Its bytes are the chain block's: the digest covers only the header, so a
// peer can change the rest (the transactions) and keep it; the resolver
// refuses such an answer when it arrives (rv_body_ok), so none is ever
// committed.
fn cf_body_ok() -> u64 {
    let h = rv_sy_base;
    if h >= CF_MAXB {
        rt_fatal(70);
        return 0;
    }
    let bl = rv_sy_bl;
    let cl = cf_blen[h];
    if bl != cl {
        return 0;
    }
    return cf_eqn(cf_syin(rv_sy_b, cl), cl, cf_bb(cf_boff[h], cl), cl, cl) == 1;
}

// One run as vd_sync takes it; the blocks committed.
fn cf_take(seed: u64) -> u64 {
    let k = rv_sy_run(cf_now, 32);
    if k == 0 {
        return 0;
    }
    let run = rv_sy_cut(k);
    if run == 0 {
        return 0;
    }
    k = rv_sy_len(run);
    if k > 32 {
        // never: rv_sy_run returns at most the batch it was given
        rt_fatal(70);
        return 0;
    }
    cf_runs = wadd(cf_runs, 1);
    let gap = rv_sy_rgap;
    let good = 1;
    let bad = rv_sy_fin(mem_sub(k, 1));
    let i = 0;
    while i < k fuel 32 {
        rv_sy_pick_at(i);
        cf_cl[i] = 0;
        let scl = rv_sy_cl;
        if scl != 0 {
            if scl >= 256 {
                k = i;
                break;
            }
            cf_cl[i] = scl + 1;
            store8(cf_cbs(i), VoteKind.Finalize);
            rv_cpy(mem_sl(cf_cbs(i), 256, 1, scl), cf_syin(rv_sy_c, scl), scl);
            if cw_decode_cert(cf_cbs(i), scl + 1) == 0 || cw_kind != VoteKind.Finalize || mem_eq(cw_payload_s(), cf_sydig(), 32) == 0 {
                if good == 1 {
                    bad = rv_sy_fin(i);
                }
                good = 0;
            }
        }
        i = i + 1;
    }
    if k == 0 {
        let f0 = rv_sy_fin(0);
        if f0 == 0 {
            rt_fatal(70);
            return 0;
        }
        rv_sy_refuse(run, f0, cf_now);
        return 0;
    }
    let ok = 0;
    let top = 0;
    if good == 1 && cf_cl[k - 1] != 0 && cw_decode_cert(cf_cbs(k - 1), cf_cl[k - 1]) == 1 && cwv_cert(bufaddr(cf_ident)) == 1 {
        ok = k;
        top = 1;
    }
    if ok == 0 && gap == 1 {
        if bad == 0 {
            rt_fatal(70);
            return 0;
        }
        rv_sy_refuse(run, bad, cf_now);
        return 0;
    }
    if ok == 0 {
        while ok < k fuel 32 {
            rv_sy_pick_at(ok);
            if cf_cl[ok] == 0 || cw_decode_cert(cf_cbs(ok), cf_cl[ok]) == 0 || cw_kind != VoteKind.Finalize || mem_eq(cw_payload_s(), cf_sydig(), 32) == 0 || cwv_cert(bufaddr(cf_ident)) != 1 {
                break;
            }
            ok = ok + 1;
        }
        if ok == 0 {
            let f0 = rv_sy_fin(0);
            if f0 == 0 {
                rt_fatal(70);
                return 0;
            }
            rv_sy_refuse(run, f0, cf_now);
            return 0;
        }
    }
    let rok = rv_sy_accept(run, ok);
    if rok == 0 {
        return 0;
    }
    i = 0;
    while i < ok fuel 32 {
        rv_sy_pick_at(0);
        if cf_right() == 0 {
            cf_wrong = wadd(cf_wrong, 1);
            cf_bad(seed, 7);
            cf_stop = 1;
            return i;
        }
        if cf_body_ok() == 0 {
            cf_body = wadd(cf_body, 1);
            cf_bad(seed, 10);
            cf_stop = 1;
            return i;
        }
        cf_commits = wadd(cf_commits, 1);
        if top == 1 && i + 1 < ok {
            rv_sy_apply(rok, 1, cf_now);
        } else {
            rv_sy_apply(rok, 0, cf_now);
        }
        i = i + 1;
    }
    return ok;
}

var cf_path: [u8; CF_PATHN];
var cf_tip: [u8; 32];

@trusted("unlink(2) of cf_path, the NUL-terminated block store path main writes there before any call") fn cf_unlink() -> u64 {
    return syscall6(87, bufaddr(cf_path), 0, 0, 0, 0, 0);
}

fn cf_part_b(seed: u64) -> u64 {
    // a fresh store: every block, no finalization at the gap heights
    sys_close(bs_fd);
    cf_unlink();
    if bs_open(bufaddr(cf_path), 4096) != 1 {
        cf_bad(seed, 8);
        return 0;
    }
    let gaps = 0;
    let nn = cf_n;
    let h = 1;
    while h <= nn fuel CF_MAXB {
        let cl0 = cf_clen[h];
        if cl0 < 1 {
            rt_fatal(70);
            return 0;
        }
        let cl = cl0 - 1;
        if h < nn && cf_below(10) == 0 {
            cl = 0;
            gaps = wadd(gaps, 1);
        }
        let bo = cf_boff[h];
        let bl = cf_blen[h];
        let cn = cl;
        bs_put(h, cf_dig(h), mem_sl(cf_ct(h), 256, 1, cn), cn, cf_bb(bo, bl), bl);
        h = h + 1;
    }
    // the peers and their faults; the node is the last member
    let np = 2 + cf_below(4) % 4;
    let i = 0;
    while i < NP_MAX fuel NP_MAX {
        np_fd[i] = U64_ALL;
        cf_role[i] = 0;
        cf_lastn[i] = 0;
        rv_sy_pin[i] = 0;
        rv_sy_shun[i] = 0;
        rv_sy_lim[i] = 0;
        rv_sy_rate[i] = 0;
        rv_sy_tok[i] = 0;
        rv_sy_tt[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < np fuel NP_MAX {
        np_fd[i] = 1;
        if i > 0 {
            cf_role[i] = cf_below(512);
        }
        i = i + 1;
    }
    np_n = np + 1;
    np_me = np;
    i = 0;
    while i < CF_Q fuel CF_Q {
        cf_qon[i] = 0;
        i = i + 1;
    }
    let g0 = rv_sy_gap;
    rv_cpy(bufaddr(cf_tip), cf_dig(0), 32);
    rv_sy_set(0, bufaddr(cf_tip));
    rv_sy_set(1, bufaddr(cf_tip));
    // 300 simulated seconds in 5 ms steps
    let done = 0;
    let st = 0;
    while st < 60000 fuel 60000 {
        rv_sy_tick(cf_now);
        cf_deliver();
        cf_take(seed);
        if cf_stop == 1 {
            cf_stop = 0;
            break;
        }
        if rv_sy_base > cf_n {
            done = 1;
            break;
        }
        cf_now = wadd(cf_now, 5);
        st = st + 1;
    }
    if done == 0 {
        cf_stalls = wadd(cf_stalls, 1);
        cf_bad(seed, 9);
    }
    cf_gaps = wadd(cf_gaps, wsub(rv_sy_gap, g0));
    rv_dv_pop(rv_dv_count());
    rv_sy_set(0, bufaddr(cf_tip));
    return 0;
}

// --- part D: catch-up, every fault pattern -------------------------------------------
// Bounded exhaustive check of the resolver's catch-up (net/resolver.tl's
// rv_sy_tick, rv_sy_resp, rv_sy_run, rv_sy_trim, rv_sy_fail_at, rv_sy_done,
// the real code) under cf_take, the node's take loop: for a chain of
// CF_DN blocks, every set of gap heights (no finalization: 1 .. CF_DN - 1)
// crossed with every set of heights whose first finalization answer fails
// its check (a flipped byte in its signature; the next answer is honest),
// 2^(CF_DN - 1) * 2^CF_DN cases, two peers, a network that answers at
// once. Each case must commit the chain's blocks up to CF_DN within
// CF_DT simulated ms (the first case that does not ends the part, its
// seed gaps * 128 + bad): failing the base instead of the failing top
// (rv_sy_done(0) above a gap) holds the bad top forever and stalls.
const CF_DN = 6;
const CF_DT = 60000;
const CF_DTS = 12000;         // CF_DT in 5 ms steps
const CF_DG = 64;
const CF_DB = 128;
var cf_ex: u64;
var cf_exbad: u64;
var cf_exused: u64;
var cf_dcases: u64;
var cf_dstall: u64;

// The finalization for height bh inside the answer (k bytes in cf_resp):
// its last byte flipped, so it decodes as before but fails its check.
@pre(k <= CF_RESP && bh < CF_MAXB) fn cf_sigflip(k: u64, bh: u64) -> u64 {
    let cl0 = cf_clen[bh];
    if cl0 < 2 {
        return 0;
    }
    let cl = cl0 - 1;
    if k < cl {
        return 0;
    }
    let lim = k - cl;
    let i = 0;
    while i <= lim fuel 140001 {
        if cf_eqn(cf_rs(i, cl), cl, mem_sl(cf_ct(bh), 256, 1, cl), cl, cl) == 1 {
            let at = i + cl - 1;
            cf_st(bufaddr(cf_resp), CF_RESP, at, cf_ld(bufaddr(cf_resp), CF_RESP, at) ^ 1);
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// The catch-up's end state, checked around every take (cf_take, the node's
// run) by what the resolver holds, independently of how the take ends a
// run: before it, each held height's finalization is classed against the
// chain's own (cf_ct; a gap block holds none); after it, a height below
// the new base was committed and one still above it that is no longer
// held was refused. The highest height a take commits must hold a
// finalization that passes (13: the blocks under it are committed as its
// ancestors, so every commit rests on a checked finalization), every
// refused height must hold a failing one (14: #192 failed the base
// instead of the failing top), and the case must reach the top (12).
// Counted: cf_drefd refusals, cf_dfin the held finalizations classed.
var cf_dh: [u64; 64];             // before the take: 1 held, 2 with a failing finalization, 3 with one that passes
var cf_drefd: u64;
var cf_dfin: u64;
var cf_dbad: u64;
var cf_m_d1: [u8; 64] = "cons_fuzz: syncmc committed up to height ";
var cf_m_d2: [u8; 64] = "cons_fuzz: syncmc refused height ";
var cf_m_d3: [u8; 64] = " without a finalization that passed, case ";
var cf_m_d4: [u8; 64] = " that held no failing finalization, case ";

fn cf_dpre() -> u64 {
    let b0 = rv_sy_base;
    let j = 0;
    while j < RV_SY_W fuel RV_SY_W {
        cf_dh[j] = 0;
        let h = wadd(b0, j);
        let s = h % RV_SY_W;
        if rv_sy_st[s] == 3 && rv_sy_h[s] == h && h < CF_MAXB {
            cf_dh[j] = 1;
            let scl = rv_sy_scl[s];
            if scl != 0 {
                cf_dfin = wadd(cf_dfin, 1);
                let cl0 = cf_clen[h];
                let good = 0;
                if cl0 >= 1 && scl == cl0 - 1 {
                    let p = mem_sl(rv_sy_bufg(), RV_SY_BUFN, RV_SY_SLOT * s, scl);
                    good = cf_eqn(p, scl, mem_sl(cf_ct(h), 256, 1, scl), scl, scl);
                }
                cf_dh[j] = 2;
                if good == 1 {
                    cf_dh[j] = 3;
                }
            }
        }
        j = j + 1;
    }
    return rv_sy_base;
}

fn cf_dpost(b0: u64, case: u64) -> u64 {
    let b1 = rv_sy_base;
    let j = 0;
    while j < RV_SY_W fuel RV_SY_W {
        let h = wadd(b0, j);
        let s = h % RV_SY_W;
        if cf_dh[j] != 0 {
            if h < b1 {
                if h + 1 == b1 && cf_dh[j] != 3 {
                    cf_dbad = wadd(cf_dbad, 1);
                    na_eputs(bufaddr(cf_m_d1), 64);
                    na_enum(h);
                    na_eputs(bufaddr(cf_m_d3), 64);
                    na_enum(case);
                    na_eput(10);
                    na_eflush();
                    cf_bad(case, 13);
                    return 1;
                }
            } else if rv_sy_st[s] != 3 || rv_sy_h[s] != h {
                cf_drefd = wadd(cf_drefd, 1);
                if cf_dh[j] != 2 {
                    cf_dbad = wadd(cf_dbad, 1);
                    na_eputs(bufaddr(cf_m_d2), 64);
                    na_enum(h);
                    na_eputs(bufaddr(cf_m_d4), 64);
                    na_enum(case);
                    na_eput(10);
                    na_eflush();
                    cf_bad(case, 14);
                    return 1;
                }
            }
        }
        j = j + 1;
    }
    return 0;
}

@pre(gmask < CF_DG && bmask < CF_DB) fn cf_dcase(gmask: u64, bmask: u64) -> u64 {
    sys_close(bs_fd);
    cf_unlink();
    if bs_open(bufaddr(cf_path), 4096) != 1 {
        cf_bad(0, 11);
        return 0;
    }
    let nn = cf_n;
    let h = 1;
    while h <= nn fuel CF_MAXB {
        let cl0 = cf_clen[h];
        if cl0 < 1 {
            rt_fatal(70);
            return 0;
        }
        let cl = cl0 - 1;
        if h < 64 && ((gmask >> h) & 1) == 1 {
            cl = 0;
        }
        let bo = cf_boff[h];
        let bl = cf_blen[h];
        let cn = cl;
        bs_put(h, cf_dig(h), mem_sl(cf_ct(h), 256, 1, cn), cn, cf_bb(bo, bl), bl);
        h = h + 1;
    }
    let i = 0;
    while i < NP_MAX fuel NP_MAX {
        np_fd[i] = U64_ALL;
        cf_role[i] = 0;
        cf_lastn[i] = 0;
        rv_sy_pin[i] = 0;
        rv_sy_shun[i] = 0;
        rv_sy_lim[i] = 0;
        rv_sy_rate[i] = 0;
        rv_sy_tok[i] = 0;
        rv_sy_tt[i] = 0;
        i = i + 1;
    }
    np_fd[0] = 1;
    np_fd[1] = 1;
    cf_role[0] = 1024;
    cf_role[1] = 1024;
    np_n = 3;
    np_me = 2;
    i = 0;
    while i < CF_Q fuel CF_Q {
        cf_qon[i] = 0;
        i = i + 1;
    }
    cf_exbad = bmask;
    cf_exused = 0;
    rv_cpy(bufaddr(cf_hb), cf_dig(0), 32);
    rv_sy_set(0, bufaddr(cf_hb));
    rv_sy_set(1, bufaddr(cf_hb));
    let done = 0;
    let st = 0;
    while st < CF_DTS fuel CF_DTS {
        rv_sy_tick(cf_now);
        cf_deliver();
        let b0 = cf_dpre();
        cf_take(gmask * 128 + bmask);
        if cf_dpost(b0, gmask * 128 + bmask) != 0 {
            break;
        }
        if cf_stop == 1 {
            cf_stop = 0;
            break;
        }
        if rv_sy_base > cf_n {
            done = 1;
            break;
        }
        cf_now = wadd(cf_now, 5);
        st = st + 1;
    }
    cf_dcases = wadd(cf_dcases, 1);
    if done == 0 {
        cf_dstall = wadd(cf_dstall, 1);
        cf_bad(gmask * 128 + bmask, 12);
    }
    rv_dv_pop(rv_dv_count());
    rv_sy_set(0, bufaddr(cf_hb));
    return done;
}

fn cf_part_d() -> u64 {
    let n0 = cf_n;
    cf_n = CF_DN;
    cf_ex = 1;
    let g = 0;
    while g < CF_DG fuel CF_DG {
        let b = 0;
        while (g & 1) == 0 && b < CF_DB fuel CF_DB {
            if (b & 1) == 0 && cf_dstall == 0 && cf_dbad == 0 {
                cf_dcase(g, b);
            }
            b = b + 1;
        }
        g = g + 1;
    }
    cf_ex = 0;
    cf_n = n0;
    return 0;
}

// --- part C: DKG messages ------------------------------------------------------------
// With the epoch_dkg fixture on stdin (src-tl/consensus/fixtures/
// epoch_dkg.txt: a live devnet round as the tl player in slot 4 saw it),
// per seed: the round's 5 dealings and 4 dealer logs, each sent once or
// twice, mixed in random order with mutants of them (cf_mutate), a
// dealing sent under another dealer's key or a stranger's, and Ack-tagged
// junk, into consensus/dkg.tl's player (dk_on_msg, dk_on_log). Checks: a
// dealing taken (a new ack) or a log taken is the original from that
// dealer byte for byte; every ack sent for a dealer is the same bytes; the
// boundary's share (dk_finish) is the clean run's. Then the original logs
// and mutants under another round's summary (epochs e - 1, e + 1, e + 2)
// are all refused, and as the dealer of the next round (dk_deal_start with
// that share) acks mutated or from the wrong player, or of the wrong
// length, are all refused: only our own player's ack counts.

const CF_DKM = 16;
const CF_INN = 1048576;       // the fixture's most bytes
const CF_DON = 32768;         // an outcome's most bytes
const CF_DMBN = 8192;
var cf_dk: u64;
var cf_in: [u8; CF_INN];
var cf_dsk: [u8; 32];
var cf_dpk: [u8; 32];
var cf_do: [u8; CF_DON];
@range(CF_DON) var cf_don: u64;
var cf_dnb: [u8; CF_DON];
@range(CF_DON) var cf_dnbn: u64;
var cf_tmp: [u8; CF_DON];
var cf_kd: [u8; 512];
var cf_km: [u8; 16384];
@range(1024) var cf_kn: [u64; CF_DKM];
@capacity(CF_DKM, drop) var cf_kc: u64;
var cf_xb: [u8; 65536];
@range(4096) var cf_xn: [u64; CF_DKM];
@capacity(CF_DKM, drop) var cf_xc: u64;
var cf_e0: u64;
var cf_dref: [u8; 32];
var cf_dacks: [u8; 4160];
var cf_dackn: [u64; 64];
var cf_dmb: [u8; CF_DMBN];
var cf_dko: [u8; 64];
@range(6) var cf_evk: [u64; 128];
@range(CF_DKM - 1) var cf_evi: [u64; 128];
var cf_dkg_msgs: u64;
var cf_dkg_acc: u64;
var cf_dkg_ref: u64;

// Dealer k's key, dealing and log slots; dealer d's ack; key f (CF_DKM:
// the stranger's, cf_dko).
@span(return, 32) @pre(k < CF_DKM) fn cf_kds(k: u64) -> u64 {
    return mem_sl(bufaddr(cf_kd), 512, 32 * k, 32);
}

@span(return, 1024) @pre(k < CF_DKM) fn cf_kms(k: u64) -> u64 {
    return mem_sl(bufaddr(cf_km), 16384, 1024 * k, 1024);
}

@span(return, 4096) @pre(k < CF_DKM) fn cf_xbs(k: u64) -> u64 {
    return mem_sl(bufaddr(cf_xb), 65536, 4096 * k, 4096);
}

@span(return, 65) @pre(d < 64) fn cf_dack(d: u64) -> u64 {
    return mem_sl(bufaddr(cf_dacks), 4160, 65 * d, 65);
}

@span(return, 32) fn cf_from(f: u64) -> u64 {
    if f < CF_DKM {
        return cf_kds(f);
    }
    return mem_sl(bufaddr(cf_dko), 64, 0, 32);
}

fn cf_nib(c: u64) -> u64 {
    if c >= 48 && c <= 57 {
        return c - 48;
    }
    if c >= 97 && c <= 102 {
        return c - 87;
    }
    return 16;
}

// The hex digits of cf_in from p (before end) as bytes into the span
// (dst, dn); their count.
@span(dst, dn) fn cf_hex(p: u64, end: u64, dst: u64, dn: u64) -> u64 {
    if end > CF_INN || dn > CF_INN || p > CF_INN {
        rt_fatal(70);
        return 0;
    }
    let n = 0;
    while n < dn fuel 1048576 {
        let a1 = p + 2 * n + 1;
        if a1 >= end || a1 >= CF_INN {
            break;
        }
        let c0 = cf_nib(cf_in[a1 - 1]);
        let c1 = cf_nib(cf_in[a1]);
        if c0 >= 16 || c1 >= 16 {
            break;
        }
        cf_st(dst, dn, n, c0 * 16 + c1);
        n = n + 1;
    }
    return n;
}

fn cf_skip(p: u64, end: u64) -> u64 {
    if end > CF_INN {
        rt_fatal(70);
        return 0;
    }
    let q = p;
    while q < end && cf_in[q] != 32 && cf_in[q] != 10 fuel 1048576 {
        q = q + 1;
    }
    while q < end && cf_in[q] == 32 fuel 1048576 {
        q = q + 1;
    }
    return q;
}

// The round of epoch e over the fixture's outcome (O).
fn cf_dk_round(e: u64) -> u64 {
    ep_outcome(bufaddr(cf_do), cf_don);
    let ocn = ep_o_cn;
    let opn = ep_o_playersn;
    let onn = ep_o_nextn;
    let outn = ep_o_outn;
    return dk_round(e, ep_o_full, cf_win(bufaddr(cf_do), CF_DON, ep_o_out, outn), outn, ep_coef(ocn), ocn, ep_o_t, ep_oplayersw(opn), opn, ep_o_nplayers, ep_onextw(onn), onn, ep_o_nnext, 1);
}

fn cf_dk_finish() -> u64 {
    ep_outcome(bufaddr(cf_dnb), cf_dnbn);
    let ocn = ep_o_cn;
    let opn = ep_o_playersn;
    let odn = ep_o_dealersn;
    return dk_finish(ep_coef(ocn), ocn, ep_o_t, ep_odealersw(odn), odn, ep_o_ndealers, ep_oplayersw(opn), opn, ep_o_nplayers);
}

// Reads the fixture from stdin; 1 when the clean round gives a share.
fn cf_dk_load() -> u64 {
    let inn = 0;
    let it = 0;
    while it < CF_INN && inn < CF_INN fuel 1048576 {
        it = it + 1;
        let r = read(0, cf_in, inn, CF_INN - inn);
        if r == 0 || r > CF_INN {
            break;
        }
        inn = inn + r;
    }
    if inn == 0 {
        return 0;
    }
    let end = inn;
    if end > CF_INN {
        rt_fatal(70);
        return 0;
    }
    let p = 0;
    let ln = 0;
    while ln < 4096 && p < end fuel 4096 {
        ln = ln + 1;
        let c = cf_in[p];
        let a = cf_skip(p, end);
        if c == 'S' {
            cf_hex(a, end, bufaddr(cf_dsk), 32);
        } else if c == 'O' {
            let n = cf_hex(a, end, bufaddr(cf_do), CF_DON);
            if n > CF_DON {
                rt_fatal(70);
                return 0;
            }
            cf_don = n;
        } else if c == 'K' && cf_kc < CF_DKM {
            let kc = cf_kc;
            if kc >= CF_DKM {
                rt_fatal(70);
                return 0;
            }
            cf_hex(a, end, cf_kds(kc), 32);
            let n = cf_hex(cf_skip(a, end), end, cf_kms(kc), 1024);
            if n > 1024 {
                rt_fatal(70);
                return 0;
            }
            cf_kn[kc] = n;
            cf_kc = cf_kc + 1;
        } else if c == 'X' {
            let n = cf_hex(cf_skip(a, end), end, bufaddr(cf_tmp), CF_DON);
            if n > CF_DON {
                rt_fatal(70);
                return 0;
            }
            if ep_outcome(bufaddr(cf_tmp), n) == 1 {
                ep_cpy(bufaddr(cf_dnb), bufaddr(cf_tmp), n);
                cf_dnbn = n;
            } else if cf_xc < CF_DKM && n <= 4096 {
                let xc = cf_xc;
                if xc >= CF_DKM {
                    rt_fatal(70);
                    return 0;
                }
                ep_cpy(cf_xbs(xc), bufaddr(cf_tmp), n);
                cf_xn[xc] = n;
                cf_xc = cf_xc + 1;
            }
        }
        while p < end && cf_in[p] != 10 fuel 1048576 {
            p = p + 1;
        }
        p = p + 1;
    }
    fr_init();
    ed25519_pubkey(bufaddr(cf_dsk), bufaddr(cf_dpk));
    dk_init(bufaddr(cf_dsk), bufaddr(cf_dpk));
    if cf_kc == 0 || cf_xc == 0 || cf_dnbn == 0 || ep_outcome(bufaddr(cf_do), cf_don) != 1 {
        return 0;
    }
    cf_e0 = ep_o_epoch;
    // the clean round
    cf_dk_round(cf_e0);
    let kc = cf_kc;
    let xc = cf_xc;
    if kc > CF_DKM || xc > CF_DKM {
        rt_fatal(70);
        return 0;
    }
    let k = 0;
    while k < kc fuel CF_DKM {
        dk_on_msg(cf_kds(k), cf_kms(k), cf_kn[k]);
        k = k + 1;
    }
    k = 0;
    while k < xc fuel CF_DKM {
        dk_on_log(cf_xbs(k), cf_xn[k]);
        k = k + 1;
    }
    if cf_dk_finish() != 1 {
        return 0;
    }
    ep_cpy(bufaddr(cf_dref), dk_share_m(), 32);
    return 1;
}

// A dealing (n bytes at m) from key: taken only as the original of that
// key, the same ack each time.
@span(from, 32, m, n) fn cf_dk_deal(seed: u64, from: u64, m: u64, n: u64) -> u64 {
    cf_dkg_msgs = wadd(cf_dkg_msgs, 1);
    let r = dk_on_msg(from, m, n);
    let d = dk_dfind(from);
    if dk_new == 1 {
        cf_dkg_acc = wadd(cf_dkg_acc, 1);
        let kc = cf_kc;
        if kc > CF_DKM {
            rt_fatal(70);
            return 0;
        }
        let ok = 0;
        let k = 0;
        while k < kc fuel CF_DKM {
            if ep_eq(cf_kds(k), from, 32) == 1 && cf_kn[k] == n && cf_eqn(cf_kms(k), 1024, m, n, n) == 1 {
                ok = 1;
            }
            k = k + 1;
        }
        if ok == 0 {
            cf_bad(seed, 11);
        }
    } else if r == 0 {
        cf_dkg_ref = wadd(cf_dkg_ref, 1);
    }
    if r == 65 && d != U64_ALL && d < 64 {
        if cf_dackn[d] == 0 {
            ep_cpy(cf_dack(d), dk_reply_m(), 65);
            cf_dackn[d] = 1;
        } else if cf_eqn(cf_dack(d), 65, dk_reply_m(), 128, 65) == 0 {
            cf_bad(seed, 12);
        }
    }
    return 0;
}

// A log (n bytes at x): taken only as an original.
@span(x, n) fn cf_dk_log(seed: u64, x: u64, n: u64, want: u64) -> u64 {
    cf_dkg_msgs = wadd(cf_dkg_msgs, 1);
    if dk_on_log(x, n) == 1 {
        cf_dkg_acc = wadd(cf_dkg_acc, 1);
        let xc = cf_xc;
        if xc > CF_DKM {
            rt_fatal(70);
            return 0;
        }
        let ok = 0;
        let k = 0;
        while k < xc fuel CF_DKM {
            if cf_xn[k] == n && cf_eqn(cf_xbs(k), 4096, x, n, n) == 1 {
                ok = 1;
            }
            k = k + 1;
        }
        if ok == 0 || want == 0 {
            cf_bad(seed, 13);
        }
    } else {
        cf_dkg_ref = wadd(cf_dkg_ref, 1);
    }
    return 0;
}

fn cf_part_c(seed: u64) -> u64 {
    if cf_dk == 0 {
        return 0;
    }
    let kc = cf_kc;
    let xc = cf_xc;
    if kc > CF_DKM || xc > CF_DKM {
        rt_fatal(70);
        return 0;
    }
    cf_dk_round(cf_e0);
    let i = 0;
    while i < 64 fuel 64 {
        cf_dackn[i] = 0;
        i = i + 1;
    }
    // events: kind 0 dealing k, 1 a mutant of it, 2 it under another
    // dealer's key, 3 under a stranger's key, 4 Ack-tagged junk; 5 log k,
    // 6 a mutant of it
    let ne = 0;
    let k = 0;
    while k < kc fuel CF_DKM {
        let c = 1 + cf_below(2) % 2;
        let r = 0;
        while r < c fuel 2 {
            if ne >= 128 {
                rt_fatal(70);
                return 0;
            }
            cf_evk[ne] = 0;
            cf_evi[ne] = k;
            ne = ne + 1;
            r = r + 1;
        }
        let c2 = cf_below(4) % 4;
        let r2 = 0;
        while r2 < c2 fuel 4 {
            if ne >= 128 {
                rt_fatal(70);
                return 0;
            }
            cf_evk[ne] = 1 + cf_below(4) % 4;
            cf_evi[ne] = k;
            ne = ne + 1;
            r2 = r2 + 1;
        }
        k = k + 1;
    }
    k = 0;
    while k < xc fuel CF_DKM {
        let c = 1 + cf_below(2) % 2;
        let r = 0;
        while r < c fuel 2 {
            if ne >= 128 {
                rt_fatal(70);
                return 0;
            }
            cf_evk[ne] = 5;
            cf_evi[ne] = k;
            ne = ne + 1;
            r = r + 1;
        }
        let c2 = cf_below(3) % 3;
        let r2 = 0;
        while r2 < c2 fuel 3 {
            if ne >= 128 {
                rt_fatal(70);
                return 0;
            }
            cf_evk[ne] = 6;
            cf_evi[ne] = k;
            ne = ne + 1;
            r2 = r2 + 1;
        }
        k = k + 1;
    }
    // shuffled
    i = ne;
    let sh = 0;
    while sh < 128 && i > 1 fuel 128 {
        sh = sh + 1;
        let j = cf_below(i) % i;
        i = i - 1;
        let tk = cf_evk[i];
        let ti = cf_evi[i];
        cf_evk[i] = cf_evk[j];
        cf_evi[i] = cf_evi[j];
        cf_evk[j] = tk;
        cf_evi[j] = ti;
    }
    i = 0;
    while i < ne fuel 128 {
        let kind = cf_evk[i];
        k = cf_evi[i];
        if kind <= 4 {
            let n = cf_kn[k];
            let fsel = k;
            rv_cpy(bufaddr(cf_dmb), cf_kms(k), n);
            if kind == 1 {
                let o = 0;
                if kc > 0 {
                    o = cf_below(kc) % kc;
                }
                let on = cf_kn[o];
                n = cf_mutate(bufaddr(cf_dmb), CF_DMBN, n, cf_kms(o), on);
            } else if kind == 2 {
                let d = 0;
                if kc > 1 {
                    d = cf_below(kc - 1) % (kc - 1);
                }
                if kc > 0 {
                    fsel = (k + 1 + d) % kc;
                }
            } else if kind == 3 {
                fsel = CF_DKM;
                let b = 0;
                while b < 32 fuel 32 {
                    cf_dko[b] = cf_below(256) & 255;
                    b = b + 1;
                }
            } else if kind == 4 {
                cf_dmb[0] = 1;
                n = cf_below(80) % 80;
            }
            if n > CF_DMBN {
                rt_fatal(70);
                return 0;
            }
            cf_dk_deal(seed, cf_from(fsel), bufaddr(cf_dmb), n);
        } else {
            let n = cf_xn[k];
            rv_cpy(bufaddr(cf_dmb), cf_xbs(k), n);
            if kind == 6 {
                let o = 0;
                if xc > 0 {
                    o = cf_below(xc) % xc;
                }
                let on = cf_xn[o];
                n = cf_mutate(bufaddr(cf_dmb), CF_DMBN, n, cf_xbs(o), on);
            }
            if n > CF_DMBN {
                rt_fatal(70);
                return 0;
            }
            cf_dk_log(seed, bufaddr(cf_dmb), n, 1);
        }
        i = i + 1;
    }
    // the boundary's share
    if cf_dk_finish() != 1 || ep_eq(dk_share_m(), bufaddr(cf_dref), 32) == 0 {
        cf_bad(seed, 14);
    }
    // another round's summary: no log of this one
    let e = wadd(cf_e0, 1 + cf_below(2) % 2);
    if cf_below(3) == 0 {
        e = wsub(cf_e0, 1);
    }
    cf_dk_round(e);
    k = 0;
    while k < xc fuel CF_DKM {
        let xn = cf_xn[k];
        let n = xn;
        rv_cpy(bufaddr(cf_dmb), cf_xbs(k), n);
        if cf_below(2) == 0 {
            n = cf_mutate(bufaddr(cf_dmb), CF_DMBN, n, cf_xbs(k), xn);
        }
        if n > CF_DMBN {
            rt_fatal(70);
            return 0;
        }
        cf_dk_log(seed, bufaddr(cf_dmb), n, 0);
        k = k + 1;
    }
    // the dealer of the next round: only our own player's ack counts
    ep_outcome(bufaddr(cf_dnb), cf_dnbn);
    let ocn = ep_o_cn;
    let opn = ep_o_playersn;
    let onn = ep_o_nextn;
    let outn = ep_o_outn;
    dk_round(wadd(cf_e0, 1), ep_o_full, cf_win(bufaddr(cf_dnb), CF_DON, ep_o_out, outn), outn, ep_coef(ocn), ocn, ep_o_t, ep_oplayersw(opn), opn, ep_o_nplayers, ep_onextw(onn), onn, ep_o_nnext, 1);
    if dk_deal_start(1, bufaddr(cf_dref)) != 1 || dk_n_dacks != 1 {
        cf_bad(seed, 15);
        return 0;
    }
    let a = 0;
    while a < 6 fuel 6 {
        let me = dk_me;
        let np = dk_np;
        if me >= 64 || np < 1 {
            rt_fatal(70);
            return 0;
        }
        let j = cf_below(np);
        cf_dmb[0] = 1;
        rv_cpy(mem_sl(bufaddr(cf_dmb), CF_DMBN, 1, 64), mem_sl(dk_dack_m(), DK_64N, 64 * me, 64), 64);
        let n = 65;
        let kind = cf_below(3);
        if kind == 0 {
            n = cf_mutate(bufaddr(cf_dmb), CF_DMBN, 65, bufaddr(cf_dmb), 65);
        } else if kind == 1 {
            let d = 0;
            if np > 1 {
                d = cf_below(np - 1) % (np - 1);
            }
            j = (me + 1 + d) % np;
        }
        if n > CF_DMBN {
            rt_fatal(70);
            return 0;
        }
        cf_dkg_msgs = wadd(cf_dkg_msgs, 1);
        let r = dk_on_msg(dk_pkey(j), bufaddr(cf_dmb), n);
        if dk_n_dacks != 1 || r != 0 {
            cf_bad(seed, 16);
        }
        cf_dkg_ref = wadd(cf_dkg_ref, 1);
        a = a + 1;
    }
    return 0;
}

fn main() -> u64 {
    if argc() < 3 {
        return 2;
    }
    let seeds = na_num(1);
    let dir = sys_argv(2);
    let dl = sys_n;
    let base = 1;
    if argc() > 3 {
        base = na_num(3);
    }
    let n = 100;
    if argc() > 4 {
        n = na_num(4);
    }
    keccak_init();
    rv_init(0);
    cf_rng = base;
    if n < CF_DN || n >= CF_MAXB || cf_chain(n) == 0 {
        return 3;
    }
    if cf_sign() != 1 {
        return 4;
    }
    if dl > 4096 || seeds > 1000000 {
        return 2;
    }
    rv_cpy(mem_sl(bufaddr(cf_path), CF_PATHN, 0, dl), mem_sl(dir, 4097, 0, dl), dl);
    rv_cpy(mem_sl(bufaddr(cf_path), CF_PATHN, dl, 17), bufaddr(cf_ext), 17);
    cf_path[dl + 17] = 0;
    cf_unlink();
    if bs_open(bufaddr(cf_path), 4096) != 1 {
        return 5;
    }
    cf_now = 1000;
    cf_dk = cf_dk_load();
    let s = 0;
    while s < seeds fuel 1000000 {
        let sd = wadd(base, s);
        cf_rng = sd;
        cf_part_a(sd);
        cf_part_b(sd);
        cf_part_c(sd);
        s = s + 1;
    }
    cf_part_d();
    cf_unlink();
    put('c'); put('o'); put('n'); put('s'); put('_'); put('f'); put('u'); put('z'); put('z');
    cf_kv(1, seeds);
    cf_kv(2, cf_certs);
    cf_kv(3, cf_cert_acc);
    cf_kv(4, cf_votes);
    cf_kv(5, cf_vote_acc);
    cf_kv(6, cf_batches);
    cf_kv(7, cf_gaps);
    cf_kv(8, cf_runs);
    cf_kv(9, cf_commits);
    cf_kv(10, cf_wrong);
    cf_kv(11, cf_stalls);
    cf_kv(12, rv_sy_bad);
    cf_kv(13, rv_sy_err);
    cf_kv(14, rv_sy_tmo);
    cf_kv(15, cf_body);
    cf_kv(16, cf_tamper);
    cf_kv(17, rv_body_bad);
    if cf_dk == 1 {
        cf_kv(18, cf_dkg_msgs);
        cf_kv(19, cf_dkg_acc);
        cf_kv(20, cf_dkg_ref);
    }
    cf_kv(21, cf_dcases);
    cf_kv(22, cf_dstall);
    cf_kv(23, cf_drefd);
    cf_kv(24, cf_dfin);
    cf_kv(25, cf_dbad);
    put(10);
    flush();
    if cf_fail != 0 {
        return 1;
    }
    return 0;
}
