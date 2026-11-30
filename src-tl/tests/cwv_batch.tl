// Batch verification of commonware certificates (consensus/verify.tl
// cwv_batch_*) over the recorded commonware run (consensus/cw_fixtures.tl):
// every C and K certificate verifies alone (cwv_cert), all of them verify
// as one batch, and so do batches of 1, 2, 3, 5, 8, 13 and all (each
// window choice), and a batch with one bad certificate fails: a flipped
// payload bit (wrong message), the vote and seed signatures swapped,
// another certificate's vote signature, the last certificate's payload,
// the last of each smaller batch, and in a batch of 8 a wrong message or
// a wrong seed signature at each position (one by one, only that
// certificate then fails). Duplicates: one certificate 2, 4 and 64 times
// (a 65th refused), every certificate twice, and a duplicated certificate
// beside a bad copy. Signatures under another key (twice the identity, both
// signatures doubled) verify against that key alone and as a batch, not
// against the identity, and one of them fails an identity batch (first
// position). Against another key the batch and the certificate alone
// fail, and with twelve keys
// in turn (more than bls_pk_lines keeps in slots) only the identity
// verifies. A signature plus the
// point of order 3 (x = 0), which the pairings cannot see, and a curve
// point outside G1 are refused by cwv_batch_add and cwv_cert. A cached
// message hash (cwv_hashq) gives the same answers, and a changed message
// misses the cache. cwv_in_subgroup agrees with g1_in_subgroup on the
// certificates' signatures (in G1) and on curve points outside it (x = 0,
// of order 3, and small x). With argument "bench" it also prints the
// process CPU microseconds per certificate alone, in the batch, and alone
// with both hashes cached (as a vote whose messages were seen), each the
// best of 5 runs, the cache off for the first two, then the CPU
// nanoseconds per signature alone and in batches of 1, 4, 16 and 64;
// keys12_us is a certificate alone with the twelve keys in turn.

const CB_MAX = 32;
const CB_BUF = 1048576;
// The fixture text, the certificates (1024 bytes each), the identity, and
// scratch certificates and keys: global arrays (zeroed, as the arena was).
var cb_buf: [u8; 1048576];
var cb_len: u64;
var cb_pos: u64;
var cb_certs: [u8; 32768];
var cb_clen: [u64; CB_MAX];
@capacity(CB_MAX, drop) var cb_n: u64;
var cb_fail: u64;
var cb_idb: [u8; 128];
var cb_ns: [u8; 5] = "TEMPO";
var cb_nsb: [u8; 8];
var cb_alt: [u8; 1024];
var cb_alt2: [u8; 1024];
var cb_enc: [u8; 64];
var cb_k2: [u8; 128];
var cb_kk: [u8; 1536];
var cb_dbl: [u8; 32768];
var cb_ts: [u8; 16];
var cb_bt: [u64; 4];

fn cb_us() -> u64 {
    // clock_gettime(CLOCK_PROCESS_CPUTIME_ID): a typed syscall (16 bytes)
    syscall6(228, 2, bufaddr(cb_ts), 0, 0, 0, 0);
    return wadd(wmul(load64(bufaddr(cb_ts)), 1000000), load64(bufaddr(cb_ts) + 8) / 1000);
}

fn cb_hexv(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    return 16;
}

fn cb_skip_sp() -> u64 {
    let p = cb_pos;
    while p < cb_len && p < CB_BUF && cb_buf[p] == 32 fuel 1048576 {
        p = p + 1;
    }
    cb_pos = p;
    return 0;
}

// Skip one space-separated token.
fn cb_skip_tok() -> u64 {
    cb_skip_sp();
    let p = cb_pos;
    while p < cb_len && p < CB_BUF && cb_buf[p] != 32 && cb_buf[p] != 10 fuel 1048576 {
        p = p + 1;
    }
    cb_pos = p;
    return 0;
}

// Hex pairs into dst (at most cap bytes); their number.
@span(dst, cap) fn cb_hex(dst: u64, cap: u64) -> u64 {
    cb_skip_sp();
    let n = 0;
    let p = cb_pos;
    while n < cap && n < 1024 && p < CB_BUF - 1 && p + 1 < cb_len fuel 1024 {
        let hi = cb_hexv(cb_buf[p]);
        if hi > 15 {
            break;
        }
        let lo = cb_hexv(cb_buf[p + 1]);
        if lo > 15 {
            break;
        }
        store8(dst + n, hi * 16 + lo);
        n = n + 1;
        p = p + 2;
    }
    cb_pos = p;
    return n;
}

fn cb_eol() -> u64 {
    let p = cb_pos;
    while p < cb_len && p < CB_BUF && cb_buf[p] != 10 fuel 1048576 {
        p = p + 1;
    }
    if p < cb_len && p < CB_BUF {
        p = p + 1;
    }
    cb_pos = p;
    return 0;
}

fn cb_bad(code: u64) -> u64 {
    cb_fail = wadd(cb_fail, 1);
    put('f'); put('a'); put('i'); put('l'); put(' '); put_num(code); put(10);
    return 0;
}

@span(return, 1024) @pre(i < CB_MAX) fn cb_cert(i: u64) -> u64 {
    return bufaddr(cb_certs) + 1024 * i;
}

// Certificate i's length, at most 1024 (cb_hex's cap).
@pre(i < CB_MAX) fn cb_cl(i: u64) -> u64 {
    let l = cb_clen[i];
    if l > 1024 {
        rt_fatal(1);
    }
    return l;
}

// Certificates [0, n) as one batch, certificate bad (n: none) decoded from
// alt instead; 1 when the batch verifies.
@span(alt, 1024) fn cb_batch(n: u64, bad: u64, alt: u64) -> u64 {
    return cb_batch_id(n, bad, alt, bufaddr(cb_idb));
}

@span(alt, 1024, ident, 96) fn cb_batch_id(n: u64, bad: u64, alt: u64, ident: u64) -> u64 {
    cwv_batch_reset();
    let i = 0;
    while i < n && i < CB_MAX fuel CB_MAX {
        let l = cb_cl(i);
        let ok = 0;
        if i == bad {
            ok = cw_decode_cert(alt, l);
        } else {
            ok = cw_decode_cert(cb_cert(i), l);
        }
        if ok != 1 || cwv_batch_add() != 1 {
            return 0;
        }
        i = i + 1;
    }
    return cwv_batch_check(ident);
}

// The certificates cb_idx[0 .. n) (repeats allowed) as one batch, the one
// at position bad (n: none) decoded from alt instead; 1 when it verifies,
// 0 when it fails or a certificate is refused by cwv_batch_add.
var cb_idx: [u64; 72];
@span(alt, 1024) fn cb_batch_ix(n: u64, bad: u64, alt: u64) -> u64 {
    cwv_batch_reset();
    let i = 0;
    while i < n && i < 72 fuel 72 {
        let ci = cb_idx[i];
        if ci >= CB_MAX {
            rt_fatal(1);
        }
        let l = cb_cl(ci);
        let ok = 0;
        if i == bad {
            ok = cw_decode_cert(alt, l);
        } else {
            ok = cw_decode_cert(cb_cert(ci), l);
        }
        if ok != 1 || cwv_batch_add() != 1 {
            return 0;
        }
        i = i + 1;
    }
    return cwv_batch_check(bufaddr(cb_idb));
}

// After a failed batch, as a caller does: each certificate of
// cb_batch_ix(n, bad, alt) alone; the number that fail, which must be only
// the one at bad.
@span(alt, 1024) fn cb_one_by_one(n: u64, bad: u64, alt: u64) -> u64 {
    let nf = 0;
    let i = 0;
    while i < n && i < 72 fuel 72 {
        let ci = cb_idx[i];
        if ci >= CB_MAX {
            rt_fatal(1);
        }
        let l = cb_cl(ci);
        let dec = 0;
        if i == bad {
            dec = cw_decode_cert(alt, l);
        } else {
            dec = cw_decode_cert(cb_cert(ci), l);
        }
        let ok = 0;
        if dec == 1 && cwv_cert(bufaddr(cb_idb)) == 1 {
            ok = 1;
        }
        if ok == 0 {
            nf = wadd(nf, 1);
            if i != bad {
                cb_bad(30);
            }
        } else if i == bad {
            cb_bad(31);
        }
        i = i + 1;
    }
    return nf;
}

// cb_idx[i] = (start + i) mod cb_n for i < n.
fn cb_ix_run(n: u64, start: u64) -> u64 {
    let m = cb_n;
    if m == 0 {
        rt_fatal(1);
    }
    let i = 0;
    while i < n && i < 72 fuel 72 {
        cb_idx[i] = (start + i) % m;
        i = i + 1;
    }
    return 0;
}

@span(d, n, s, n) fn cb_copy(d: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 4096 fuel 4096 {
        store8(d + i, load8(s + i));
        i = i + 1;
    }
    return 0;
}

// Both subgroup checks on the point compressed in the 48 bytes at enc;
// returns the result, or 2 when it does not decode.
@span(enc, 48) fn cb_sub(enc: u64) -> u64 {
    cwv_load(CWV_SIG, enc, 48);
    if g1_decompress(CWV_S1, CWV_SIG) != 1 {
        return 2;
    }
    ct_g1_from_affine(CWV_J1, CWV_S1);
    let a = cwv_in_subgroup(CWV_S1);
    if a != g1_in_subgroup(CWV_J1) {
        cb_bad(8);
    }
    return a;
}

// The raw slot s as 48 big-endian bytes at d.
@slots(fe, s)
@span(d, 48) fn cb_put48(d: u64, s: u64) -> u64 {
    let j = 0;
    let k = 48;
    while j < 48 && k > 0 fuel 48 {
        k = k - 1;
        store8(d + k, fp_raw_byte(s, j));
        j = j + 1;
    }
    return 0;
}

// Test slots (drivers' range of bls12381_fp.tl).
@slots(fe, 18) const CB_T = 12900;

// The 48-byte signature at enc plus the point (0, 2) of order 3,
// compressed back over itself.
@span(enc, 48) fn cb_add_t3(enc: u64) -> u64 {
    cwv_load(CB_T, enc, 48);
    if g1_decompress(CB_T + 1, CB_T) != 1 {
        cb_bad(20);
        return 0;
    }
    ct_g1_from_affine(CB_T + 3, CB_T + 1);
    ct_fp_copy(CB_T + 6, S_ZERO);
    ct_fp_add(CB_T + 7, S_ONE, S_ONE);
    ct_fp_copy(CB_T + 8, S_ONE);
    ct_g1_add(CB_T + 9, CB_T + 3, CB_T + 6);
    ct_g1_to_affine(CB_T + 1, CB_T + 9);
    g1_compress(CB_T, CB_T + 1, 0);
    cb_put48(enc, CB_T);
    return 0;
}

// Twice the 96-byte key at k, compressed into d.
@span(d, 96, k, 96) fn cb_key2(d: u64, k: u64) -> u64 {
    cwv_load(CB_T, k, 48);
    cwv_load(CB_T + 1, k + 48, 48);
    if g2_decompress(CB_T + 2, CB_T) != 1 {
        cb_bad(21);
        return 0;
    }
    ct_g2_from_affine(CB_T + 6, CB_T + 2);
    ct_g2_dbl(CB_T + 12, CB_T + 6);
    ct_g2_to_affine(CB_T + 2, CB_T + 12);
    g2_compress(CB_T, CB_T + 2, 0);
    cb_put48(d, CB_T);
    cb_put48(d + 48, CB_T + 1);
    return 0;
}

// Twice the 48-byte signature at enc, compressed back over itself (the
// signature under twice the key).
@span(enc, 48) fn cb_sig2(enc: u64) -> u64 {
    cwv_load(CB_T, enc, 48);
    if g1_decompress(CB_T + 1, CB_T) != 1 {
        cb_bad(29);
        return 0;
    }
    ct_g1_from_affine(CB_T + 3, CB_T + 1);
    ct_g1_dbl(CB_T + 6, CB_T + 3);
    ct_g1_to_affine(CB_T + 1, CB_T + 6);
    g1_compress(CB_T, CB_T + 1, 0);
    cb_put48(enc, CB_T);
    return 0;
}

// Certificate i with its signature at offset off from the end (96 vote,
// 48 seed) replaced by the 48 bytes at enc, into alt; its length.
@span(alt, 1024, enc, 48) @pre(i < CB_MAX && off >= 48 && off <= 96)
fn cb_with_sig(alt: u64, i: u64, off: u64, enc: u64) -> u64 {
    let n = cb_cl(i);
    if n < 96 {
        rt_fatal(1);
    }
    cb_copy(alt, cb_cert(i), n);
    let o = n - off;
    cb_copy(alt + o, enc, 48);
    return n;
}

// Certificate i's length less 96 (its signatures' offset); at most 928.
@pre(i < CB_MAX) fn cb_sigoff(i: u64) -> u64 {
    let n = cb_cl(i);
    if n < 96 {
        rt_fatal(1);
    }
    return n - 96;
}

// Flip bit in the payload's last byte of the n-byte certificate in cb_alt
// (the byte before the 96 signature bytes).
fn cb_flip(n: u64, bit: u64) -> u64 {
    if n < 97 || n > 1024 {
        rt_fatal(1);
    }
    let p = n - 97;
    cb_alt[p] = cb_alt[p] ^ bit;
    return 0;
}

fn main() -> u64 {
    cb_len = cwf_load(bufaddr(cb_buf), 1048576);
    let alt = bufaddr(cb_alt);
    cb_copy(bufaddr(cb_nsb), bufaddr(cb_ns), 5);
    cwv_init(bufaddr(cb_nsb), 5);
    let bench = 0;
    if argc() > 1 {
        let a1 = sys_argv(1);
        if load8(a1) == 'b' {
            bench = 1;
        }
    }
    let it = 0;
    while it < 1048576 fuel 1048576 {
        let p = cb_pos;
        if p >= cb_len || p >= CB_BUF {
            break;
        }
        it = it + 1;
        let op = cb_buf[p];
        cb_pos = p + 1;
        if op == 'I' {
            cb_hex(bufaddr(cb_idb), 128);
        } else if (op == 'C' || op == 'K') && cb_n < CB_MAX {
            if op == 'C' {
                cb_skip_tok();
                cb_skip_tok();
                cb_skip_tok();
                cb_skip_tok();
                cb_skip_tok();
            }
            cb_clen[cb_n] = cb_hex(cb_cert(cb_n), 1024);
            cb_n = cb_n + 1;
        }
        cb_eol();
    }
    if cb_n < 4 {
        cb_bad(0);
        flush();
        return 1;
    }
    let nc = cb_n;
    // each alone, then all as one batch (best of 5 each with "bench")
    let reps = 1;
    if bench == 1 {
        reps = 5;
    }
    let alone = 0;
    let batch = 0;
    let cached = 0;
    let i = 0;
    let rep = 0;
    cwv_hcoff = bench;
    while rep < reps fuel 5 {
        let t0 = cb_us();
        i = 0;
        while i < nc fuel CB_MAX {
            if cw_decode_cert(cb_cert(i), cb_cl(i)) != 1 || cwv_cert(bufaddr(cb_idb)) != 1 {
                cb_bad(1);
            }
            i = i + 1;
        }
        let t1 = cb_us();
        if cb_batch(nc, CB_MAX, alt) != 1 {
            cb_bad(2);
        }
        let t2 = cb_us();
        if rep == 0 || wsub(t1, t0) < alone {
            alone = wsub(t1, t0);
        }
        if rep == 0 || wsub(t2, t1) < batch {
            batch = wsub(t2, t1);
        }
        rep = rep + 1;
    }
    cwv_hcoff = 0;
    // each alone twice, the second time with both hashes cached
    rep = 0;
    while rep < reps fuel 5 {
        cwv_hcache_clear();
        let h0 = cwv_hchit;
        let tc = 0;
        i = 0;
        while i < nc fuel CB_MAX {
            if cw_decode_cert(cb_cert(i), cb_cl(i)) != 1 || cwv_cert(bufaddr(cb_idb)) != 1 {
                cb_bad(12);
            }
            let t3 = cb_us();
            if cw_decode_cert(cb_cert(i), cb_cl(i)) != 1 || cwv_cert(bufaddr(cb_idb)) != 1 {
                cb_bad(13);
            }
            tc = wsub(wadd(tc, cb_us()), t3);
            i = i + 1;
        }
        if wsub(cwv_hchit, h0) < 2 * nc {
            cb_bad(14);
        }
        if rep == 0 || tc < cached {
            cached = tc;
        }
        rep = rep + 1;
    }
    // with "bench": batches of 1, 4, 16 and 64 certificates (in turn,
    // repeated past cb_n), the cache off, best of 5 each
    if bench == 1 {
        cwv_hcoff = 1;
        let bs = 0;
        while bs < 4 fuel 4 {
            let sz = 1 << (2 * bs);
            cb_ix_run(sz, 0);
            rep = 0;
            while rep < reps fuel 5 {
                let t4 = cb_us();
                if cb_batch_ix(sz, sz, alt) != 1 {
                    cb_bad(43);
                }
                let dt = wsub(cb_us(), t4);
                if rep == 0 || dt < cb_bt[bs] {
                    cb_bt[bs] = dt;
                }
                rep = rep + 1;
            }
            bs = bs + 1;
        }
        cwv_hcoff = 0;
    }
    if cb_batch(1, CB_MAX, alt) != 1 {
        cb_bad(3);
    }
    // one bad certificate in the middle (layout: ..., payload, vote
    // signature, seed signature)
    let b = nc / 2;
    let n = cb_cl(b);
    let bo = cb_sigoff(b);
    cb_copy(alt, cb_cert(b), n);
    cb_flip(n, 1);
    if cb_batch(nc, b, alt) == 1 {
        cb_bad(4);
    }
    cb_copy(alt, cb_cert(b), n);
    cb_copy(alt + bo, cb_cert(b) + bo + 48, 48);
    cb_copy(alt + bo + 48, cb_cert(b) + bo, 48);
    if cb_batch(nc, b, alt) == 1 {
        cb_bad(5);
    }
    cb_copy(alt, cb_cert(b), n);
    cb_copy(alt + bo, cb_cert(b + 1) + cb_sigoff(b + 1), 48);
    if cb_batch(nc, b, alt) == 1 {
        cb_bad(6);
    }
    let m = cb_cl(nc - 1);
    cb_copy(alt, cb_cert(nc - 1), m);
    cb_flip(m, 128);
    if cb_batch(nc, nc - 1, alt) == 1 {
        cb_bad(7);
    }
    // a changed message right after the cached one misses the cache
    cwv_hcache_clear();
    if cw_decode_cert(cb_cert(b), n) != 1 || cwv_cert(bufaddr(cb_idb)) != 1 {
        cb_bad(15);
    }
    cb_copy(alt, cb_cert(b), n);
    cb_flip(n, 1);
    if cw_decode_cert(alt, n) != 1 || cwv_cert(bufaddr(cb_idb)) == 1 {
        cb_bad(16);
    }
    // batches of each size, and each with its last certificate bad
    let szs = 0;
    while szs < 7 fuel 7 {
        let sz = 1;
        if szs == 1 {
            sz = 2;
        } else if szs == 2 {
            sz = 3;
        } else if szs == 3 {
            sz = 5;
        } else if szs == 4 {
            sz = 8;
        } else if szs == 5 {
            sz = 13;
        } else if szs == 6 {
            sz = nc;
        }
        if sz > nc {
            sz = nc;
        }
        if cb_batch(sz, CB_MAX, alt) != 1 {
            cb_bad(17);
        }
        let ml = cb_cl(sz - 1);
        cb_copy(alt, cb_cert(sz - 1), ml);
        cb_flip(ml, 4);
        if cb_batch(sz, sz - 1, alt) == 1 {
            cb_bad(18);
        }
        szs = szs + 1;
    }
    // one bad certificate at each position of a batch of 8: a wrong
    // message (payload bit), then a wrong seed signature (the vote's in its
    // place); the batch fails and one by one only that certificate does
    let nb = 8;
    if nb > nc {
        nb = nc;
    }
    cb_ix_run(nb, 0);
    let pos = 0;
    while pos < nb fuel 8 {
        let ci = cb_idx[pos];
        if ci >= CB_MAX {
            rt_fatal(1);
        }
        let ln = cb_cl(ci);
        let lo = cb_sigoff(ci);
        cb_copy(alt, cb_cert(ci), ln);
        cb_flip(ln, 2);
        if cb_batch_ix(nb, pos, alt) == 1 {
            cb_bad(32);
        }
        if cb_one_by_one(nb, pos, alt) != 1 {
            cb_bad(33);
        }
        cb_copy(alt, cb_cert(ci), ln);
        cb_copy(alt + lo + 48, cb_cert(ci) + lo, 48);
        if cb_batch_ix(nb, pos, alt) == 1 {
            cb_bad(34);
        }
        if cb_one_by_one(nb, pos, alt) != 1 {
            cb_bad(35);
        }
        pos = pos + 1;
    }
    // duplicates: one certificate 2, 4 and 64 times, every certificate
    // twice (up to 64), a duplicated one beside a bad copy of itself; a
    // 65th certificate is refused
    let dz = 0;
    while dz < 3 fuel 3 {
        let dn = 2;
        if dz == 1 {
            dn = 4;
        } else if dz == 2 {
            dn = 64;
        }
        i = 0;
        while i < dn fuel 64 {
            cb_idx[i] = b;
            i = i + 1;
        }
        if cb_batch_ix(dn, dn, alt) != 1 {
            cb_bad(36);
        }
        dz = dz + 1;
    }
    let dn2 = 2 * nc;
    if dn2 > 64 {
        dn2 = 64;
    }
    i = 0;
    while i < dn2 fuel 64 {
        cb_idx[i] = i % nc;
        i = i + 1;
    }
    if cb_batch_ix(dn2, dn2, alt) != 1 {
        cb_bad(37);
    }
    i = 0;
    while i < 64 fuel 64 {
        cb_idx[i] = b;
        i = i + 1;
    }
    if cb_batch_ix(64, 64, alt) != 1 || cw_decode_cert(cb_cert(b), n) != 1 || cwv_batch_add() == 1 {
        cb_bad(38);
    }
    cb_copy(alt, cb_cert(b), n);
    cb_flip(n, 8);
    if cb_batch_ix(4, 2, alt) == 1 || cb_one_by_one(4, 2, alt) != 1 {
        cb_bad(39);
    }
    // another key: twice the identity
    let k2 = bufaddr(cb_k2);
    cb_key2(k2, bufaddr(cb_idb));
    // signatures under that key (both doubled): every certificate so made
    // verifies against it, alone and as one batch, and not against the
    // identity; one of them in a batch of the identity's fails
    let dbl = bufaddr(cb_dbl);
    i = 0;
    while i < nc fuel CB_MAX {
        let ln = cb_cl(i);
        let lo = cb_sigoff(i);
        let dc = dbl + 1024 * i;
        cb_copy(dc, cb_cert(i), ln);
        cb_sig2(dc + lo);
        cb_sig2(dc + lo + 48);
        if cw_decode_cert(dc, ln) != 1 || cwv_cert(k2) != 1 || cwv_cert(bufaddr(cb_idb)) == 1 {
            cb_bad(40);
        }
        i = i + 1;
    }
    cwv_batch_reset();
    let allk2 = 1;
    i = 0;
    while i < nc fuel CB_MAX {
        if cw_decode_cert(dbl + 1024 * i, cb_cl(i)) != 1 || cwv_batch_add() != 1 {
            allk2 = 0;
        }
        i = i + 1;
    }
    if allk2 != 1 || cwv_batch_check(k2) != 1 || cwv_batch_check(bufaddr(cb_idb)) == 1 {
        cb_bad(41);
    }
    cb_ix_run(nc, 0);
    if cb_batch_ix(nc, 0, dbl) == 1 || cb_one_by_one(nc, 0, dbl) != 1 {
        cb_bad(42);
    }
    if cb_batch_id(nc, CB_MAX, alt, k2) == 1 {
        cb_bad(19);
    }
    if cw_decode_cert(cb_cert(0), cb_cl(0)) != 1 || cwv_cert(k2) == 1 {
        cb_bad(22);
    }
    // more keys than bls_pk_lines keeps in slots: the identity's lines
    // come back from its saved entries and still verify, the others fail
    let kk = bufaddr(cb_kk);
    cb_copy(kk, bufaddr(cb_idb), 96);
    let q = 1;
    while q < 12 fuel 12 {
        cb_key2(kk + 128 * q, kk + 128 * (q - 1));
        q = q + 1;
    }
    q = 0;
    let tk = cb_us();
    while q < 24 fuel 24 {
        let want = 0;
        if q % 12 == 0 {
            want = 1;
        }
        let ci = q % nc;
        if cw_decode_cert(cb_cert(ci), cb_cl(ci)) != 1 || cwv_cert(kk + 128 * (q % 12)) != want {
            cb_bad(28);
        }
        q = q + 1;
    }
    let keys_us = wsub(cb_us(), tk) / 24;
    // a signature plus the point of order 3: the pairings cannot tell, the
    // subgroup check refuses it (vote, then seed signature)
    let enc = bufaddr(cb_enc);
    let alt2 = bufaddr(cb_alt2);
    let side = 0;
    while side < 2 fuel 2 {
        let off = 96 - 48 * side;
        let ln = cb_cl(b);
        let so = cb_sigoff(b) + 48 * side;
        cb_copy(enc, cb_cert(b) + so, 48);
        cb_add_t3(enc);
        cb_with_sig(alt, b, off, enc);
        if cw_decode_cert(alt, ln) != 1 {
            cb_bad(23);
        }
        cwv_batch_reset();
        if cwv_batch_add() == 1 {
            cb_bad(24);
        }
        if cw_decode_cert(alt, ln) != 1 || cwv_cert(bufaddr(cb_idb)) == 1 {
            cb_bad(25);
        }
        if cb_batch(nc, b, alt) == 1 {
            cb_bad(26);
        }
        side = side + 1;
    }
    // subgroup checks: every signature in, x = 0 (order 3) and small x out
    let ins = 0;
    i = 0;
    while i < nc fuel CB_MAX {
        let so = cb_sigoff(i);
        if cb_sub(cb_cert(i) + so) != 1 || cb_sub(cb_cert(i) + so + 48) != 1 {
            cb_bad(9);
        }
        ins = wadd(ins, 2);
        i = i + 1;
    }
    let outs = 0;
    let x = 0;
    while x < 24 fuel 24 {
        let k = 0;
        while k < 48 fuel 48 {
            cb_alt[k] = 0;
            k = k + 1;
        }
        cb_alt[0] = 128 | (32 * (x & 1));
        cb_alt[47] = x >> 1;
        let r = cb_sub(alt);
        if r == 1 {
            cb_bad(10);
        }
        if r == 0 {
            outs = wadd(outs, 1);
            // as a vote signature: refused
            cb_with_sig(alt2, b, 96, alt);
            cwv_batch_reset();
            if cw_decode_cert(alt2, cb_cl(b)) != 1 || cwv_batch_add() == 1 || cwv_cert(bufaddr(cb_idb)) == 1 {
                cb_bad(27);
            }
        }
        x = x + 1;
    }
    if outs < 4 {
        cb_bad(11);
    }
    put('i'); put('n'); put(' '); put_num(ins); put(' '); put('o'); put('u'); put('t'); put(' '); put_num(outs); put(' ');
    put('c'); put('e'); put('r'); put('t'); put('s'); put(' '); put_num(nc);
    if bench == 1 {
        put(' '); put('a'); put('l'); put('o'); put('n'); put('e'); put('_'); put('u'); put('s'); put(' ');
        put_num(alone / nc);
        put(' '); put('b'); put('a'); put('t'); put('c'); put('h'); put('_'); put('u'); put('s'); put(' ');
        put_num(batch / nc);
        put(' '); put('c'); put('a'); put('c'); put('h'); put('e'); put('d'); put('_'); put('u'); put('s'); put(' ');
        put_num(cached / nc);
        put(' '); put('k'); put('e'); put('y'); put('s'); put('1'); put('2'); put('_'); put('u'); put('s'); put(' ');
        put_num(keys_us);
        // per signature (two per certificate), in ns: alone, then batched
        put(' '); put('s'); put('i'); put('g'); put('_'); put('n'); put('s'); put(' ');
        put('a'); put('l'); put('o'); put('n'); put('e'); put(' ');
        put_num(wmul(alone, 500) / nc);
        let bs = 0;
        while bs < 4 fuel 4 {
            let sz = 1 << (2 * bs);
            put(' '); put('b'); put_num(sz); put(' ');
            put_num(wmul(cb_bt[bs], 500) / sz);
            bs = bs + 1;
        }
    }
    if cb_fail == 0 {
        put(' '); put('o'); put('k');
    }
    put(10);
    flush();
    if cb_fail != 0 {
        return 1;
    }
    return 0;
}
