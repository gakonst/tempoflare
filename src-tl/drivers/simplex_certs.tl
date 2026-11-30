// Certificate assembly (consensus/certs.tl) against commonware's own output:
// the recorded run in consensus/fixtures/cw_simplex_2026_10_0.txt (n = 4,
// t = 3; M votes in delivery order, each group followed by the K
// certificate commonware built from it).
//   stream   every M vote through one assembler: each K must be the
//            certificate it emitted, byte for byte
//   subsets  each group again without one vote (every t-subset of a group
//            larger than t): the same bytes (Lagrange at 0 is unique)
//   partial  a notarize vote with a wrong (valid-point) partial: no
//            certificate leaves (cwv_cert rejects the recovery), a later
//            vote with the same first t signers adds nothing, cct_drop of
//            the bad signer recovers from the others: K's bytes
//   seeds    every certificate's seed signature verifies alone for its
//            round (cwv_seed) and fails for the next view
//   far      a vote 6400 views ahead, then a group: still its certificate
// Prints counts and "ok"; exits 1 on failure.


// Checked: the fixture text, the parsed messages, the emitted certificates
// and the scratch are fixed-size globals read through guarded indices or
// mem_sl spans; a loop that would run past its old fuel, or a parse past a
// buffer, halts (mem_bad) where the old pointer code trapped or ran off its
// arena buffer.

var tc_tempo: [u8; 5] = "TEMPO";
const TC_BUFN = 1048576;
var tc_bufa: [u8; 1048576];
var tc_len: u64;
var tc_pos: u64;
var tc_ident: [u8; 128];
var tc_fail: u64;
// parsed lines: type 0 vote, 1 cert, 2 group break (F); bytes at tc_mb
const TC_L = 256;
var tc_ty: [u64; TC_L];
var tc_off: [u64; TC_L];
var tc_ml: [u64; TC_L];
@capacity(TC_L, drop) var tc_n: u64;
const TC_MBN = 76800;      // TC_L * 300
var tc_mb: [u8; 76800];
var tc_mbn: u64;
// emitted certificates: 64 slots of 256 bytes
const TC_EMN = 16384;
var tc_em: [u8; 16384];
var tc_eml: [u64; 64];
var tc_emn: u64;
var tc_tmp: [u8; 512];

@span(return, 5) fn tc_nsp() -> u64 {
    return bufaddr(tc_tempo);
}

@span(return, 128) fn tc_identb() -> u64 {
    return bufaddr(tc_ident);
}

@span(return, 96) fn tc_identp() -> u64 {
    return mem_sl(tc_identb(), 128, 0, 96);
}

@span(return, TC_MBN) fn tc_mbp() -> u64 {
    return bufaddr(tc_mb);
}

@span(return, TC_EMN) fn tc_emp() -> u64 {
    return bufaddr(tc_em);
}

@span(return, 512) fn tc_tmpp() -> u64 {
    return bufaddr(tc_tmp);
}

// Fixture byte p (halts past the buffer).
fn tc_at(p: u64) -> u64 {
    if p >= TC_BUFN {
        mem_bad();
        return 0;
    }
    return tc_bufa[p];
}

// Parsed line l's type, and its message bytes as a span (halts past the
// table).
fn tc_tyat(l: u64) -> u64 {
    if l >= TC_L {
        mem_bad();
        return 0;
    }
    return tc_ty[l];
}

fn tc_mlat(l: u64) -> u64 {
    if l >= TC_L {
        mem_bad();
        return 0;
    }
    return tc_ml[l];
}

@span(return, n) fn tc_msg(l: u64, n: u64) -> u64 {
    let i = l;
    if i >= TC_L {
        mem_bad();
        i = 0;
    }
    if n != tc_ml[i] {
        mem_bad();
    }
    return mem_sl(tc_mbp(), TC_MBN, tc_off[i], n);
}

// Message byte p (halts past the buffer).
fn tc_mbat(p: u64) -> u64 {
    if p >= TC_MBN {
        mem_bad();
        return 0;
    }
    return tc_mb[p];
}

fn tc_hexv(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    return 16;
}

// Hex bytes at tc_pos into dst (dn bytes; halts past them); their count.
@span(dst, dn) fn tc_hex(dst: u64, dn: u64) -> u64 {
    let k = 0;
    while k < 64 && tc_pos < tc_len && tc_at(tc_pos) == 32 fuel 64 {
        tc_pos = mem_inc(tc_pos);
        k = k + 1;
    }
    if k == 64 && tc_pos < tc_len && tc_at(tc_pos) == 32 {
        mem_bad();
    }
    let n = 0;
    while n < 1048576 && mem_inc(tc_pos) < tc_len && tc_hexv(tc_at(tc_pos)) < 16 && tc_hexv(tc_at(mem_inc(tc_pos))) < 16 fuel 1048576 {
        if n >= dn {
            mem_bad();
            return n;
        }
        mem_st8(dst, dn, n, wadd(wmul(tc_hexv(tc_at(tc_pos)), 16), tc_hexv(tc_at(mem_inc(tc_pos)))) & 255);
        n = n + 1;
        tc_pos = mem_add(tc_pos, 2);
    }
    if n == 1048576 && mem_inc(tc_pos) < tc_len && tc_hexv(tc_at(tc_pos)) < 16 && tc_hexv(tc_at(mem_inc(tc_pos))) < 16 {
        mem_bad();
    }
    return n;
}

fn tc_eol() -> u64 {
    let k = 0;
    while k < 1048576 && tc_pos < tc_len && tc_at(tc_pos) != 10 fuel 1048576 {
        tc_pos = mem_inc(tc_pos);
        k = k + 1;
    }
    if k == 1048576 && tc_pos < tc_len && tc_at(tc_pos) != 10 {
        mem_bad();
    }
    tc_pos = mem_inc(tc_pos);
    return 0;
}

@span(buf, len) fn cert_send(buf: u64, len: u64) -> u64 {
    if tc_emn < 64 && len <= 256 {
        let d = mem_sl(tc_emp(), TC_EMN, 256 * tc_emn, 256);
        let j = 0;
        while j < len fuel 256 {
            mem_st8(d, 256, j, mem_ld8(buf, len, j));
            j = j + 1;
        }
        tc_eml[tc_emn] = len;
        tc_emn = tc_emn + 1;
    }
    return 0;
}

// Line l (a certificate) among the emitted ones.
fn tc_emitted(l: u64) -> u64 {
    let n = tc_mlat(l);
    let k = 0;
    while k < tc_emn && k < 64 fuel 64 {
        if tc_eml[k] == n {
            // an emitted certificate is at most 256 bytes (cert_send)
            if n > 256 {
                mem_bad();
                return 0;
            }
            if sx_eq(mem_sl(tc_emp(), TC_EMN, 256 * k, n), tc_msg(l, n), n) == 1 {
                return 1;
            }
        }
        k = k + 1;
    }
    return 0;
}

fn tc_bad(code: u64, l: u64) -> u64 {
    tc_fail = mem_inc(tc_fail);
    put('f'); put('a'); put('i'); put('l'); put(' ');
    put_num(code); put(' '); put_num(l); put(10);
    return 0;
}

fn tc_reset() -> u64 {
    cct_init(tc_identp(), 3, 1);
    tc_emn = 0;
    return 0;
}

fn tc_feed(l: u64) -> u64 {
    let n = tc_mlat(l);
    cct_vote(tc_msg(l, n), n);
    cct_qn = 0;
    return 0;
}

fn node_block(digest: u64, bytes: u64, len: u64) -> u64 {
    return 0;
}

fn node_propose(parent: u64, view: u64, ts_ms: u64, out: u64) -> u64 {
    return 0;
}

fn node_verify(parent: u64, digest: u64) -> u64 {
    return 1;
}

fn node_certify(digest: u64) -> u64 {
    return 1;
}

fn node_finalized(digest: u64, epoch: u64, view: u64, cert: u64, certlen: u64) -> u64 {
    return 0;
}

fn journal_persist(addr: u64, len: u64) -> u64 {
    return 0;
}

fn main() -> u64 {
    tc_len = cwf_load(bufaddr(tc_bufa), TC_BUFN);
    cwv_init(tc_nsp(), 5);
    fr_init();
    let ln = 0;
    while ln < 65536 && tc_pos < tc_len fuel 65536 {
        ln = ln + 1;
        let op = tc_at(tc_pos);
        tc_pos = mem_inc(tc_pos);
        if op == 'I' {
            tc_hex(tc_identb(), 128);
        } else if (op == 'M' || op == 'K' || op == 'F') && tc_n < TC_L {
            let t = tc_n;
            tc_ty[t] = 2;
            if op == 'M' {
                tc_ty[t] = 0;
            } else if op == 'K' {
                tc_ty[t] = 1;
            }
            tc_off[t] = tc_mbn;
            tc_ml[t] = 0;
            if op != 'F' {
                let o = tc_mbn;
                if o > TC_MBN {
                    mem_bad();
                    o = TC_MBN;
                }
                let room = TC_MBN - o;
                let d = mem_sl(tc_mbp(), TC_MBN, o, room);
                let hn = tc_hex(d, room);
                tc_ml[t] = hn;
            }
            tc_mbn = mem_add(tc_mbn, tc_ml[t]);
            tc_n = t + 1;
        }
        tc_eol();
    }
    if ln == 65536 && tc_pos < tc_len {
        mem_bad();
    }
    // stream
    tc_reset();
    let certs = 0;
    let streamed = 0;
    let l = 0;
    while l < tc_n fuel TC_L {
        if tc_ty[l] == 0 {
            tc_feed(l);
        } else if tc_ty[l] == 1 {
            certs = mem_inc(certs);
            if tc_emitted(l) == 1 {
                streamed = mem_inc(streamed);
            } else {
                tc_bad(1, l);
            }
        }
        l = l + 1;
    }
    let made = mem_add(mem_add(cct_made[0], cct_made[1]), cct_made[2]);
    if made != certs {
        tc_bad(2, made);
    }
    let byk0 = cct_made[0];
    let byk1 = cct_made[1];
    let byk2 = cct_made[2];
    // subsets: group = the votes since the last K or F line
    let subs = 0;
    let subok = 0;
    let g0 = 0;
    l = 0;
    while l < tc_n fuel TC_L {
        if tc_ty[l] == 1 {
            let gn = mem_sub(l, g0);
            if gn > 3 {
                let skip = 0;
                while skip < gn && skip < 16 fuel 16 {
                    tc_reset();
                    let j = 0;
                    while j < gn && j < 16 fuel 16 {
                        if j != skip {
                            tc_feed(mem_add(g0, j));
                        }
                        j = j + 1;
                    }
                    if j == 16 && j < gn {
                        mem_bad();
                    }
                    subs = mem_inc(subs);
                    if tc_emn == 1 && tc_emitted(l) == 1 {
                        subok = mem_inc(subok);
                    } else {
                        tc_bad(3, l);
                    }
                    skip = skip + 1;
                }
                if skip == 16 && skip < gn {
                    mem_bad();
                }
            }
        }
        if tc_ty[l] != 0 {
            g0 = l + 1;
        }
        l = l + 1;
    }
    // partial: the first group of four notarize votes, vote 0's vote
    // signature replaced by vote 1's
    let part = 0;
    l = 3;
    while l < tc_n fuel TC_L {
        if part == 0 && tc_ty[l] == 0 && tc_tyat(mem_sub(l, 1)) == 0 && tc_tyat(mem_sub(l, 2)) == 0 && tc_tyat(mem_sub(l, 3)) == 0 && tc_tyat(l + 1) == 1 && tc_mbat(tc_off[l]) == 0 {
            part = 1;
            let a = mem_sub(l, 3);
            let n0 = tc_mlat(a);
            // the old copy loops ran out of fuel past 512 bytes and trapped
            // below 96
            if n0 > 512 || n0 < 96 {
                mem_bad();
                return 1;
            }
            let ma = tc_msg(a, n0);
            let j = 0;
            while j < n0 fuel 512 {
                mem_st8(tc_tmpp(), 512, j, mem_ld8(ma, n0, j));
                j = j + 1;
            }
            let b = mem_inc(a);
            let m1 = tc_mlat(b);
            if m1 < 96 {
                mem_bad();
                return 1;
            }
            let mb = tc_msg(b, m1);
            j = 0;
            while j < 48 fuel 48 {
                let p = n0 - 96 + j;
                let q = m1 - 96 + j;
                if p >= 512 || q >= m1 {
                    mem_bad();
                    return 1;
                }
                mem_st8(tc_tmpp(), 512, p, mem_ld8(mb, m1, q));
                j = j + 1;
            }
            tc_reset();
            let bad0 = cct_vbad;
            let vt = mem_sl(tc_tmpp(), 512, 0, n0);
            cw_decode_vote(vt, n0);
            let sg = cw_signer;
            cct_vote(vt, n0);
            tc_feed(b);
            tc_feed(mem_add(a, 2));
            if tc_emn != 0 || cct_vbad != mem_inc(bad0) {
                tc_bad(4, l);
                part = 2;
            }
            tc_feed(mem_add(a, 3));
            if tc_emn != 0 {
                tc_bad(5, l);
                part = 2;
            }
            cct_drop(sg);
            cct_qn = 0;
            if tc_emn != 1 || tc_emitted(l + 1) != 1 {
                tc_bad(6, l);
                part = 2;
            }
        }
        l = l + 1;
    }
    if part != 1 {
        tc_bad(7, part);
    }
    // seeds: each certificate's seed verifies alone (cwv_seed) for its own
    // round and not for the next view's (as a wrong recovered seed)
    let seedn = 0;
    let seedok = 0;
    l = 0;
    while l < tc_n fuel TC_L {
        let cl = tc_ml[l];
        if tc_ty[l] == 1 && cw_decode_cert(tc_msg(l, cl), cl) == 1 {
            seedn = mem_inc(seedn);
            let good = cwv_seed(tc_identp(), cw_epoch, cw_view, cw_ssig_s());
            let other = cwv_seed(tc_identp(), cw_epoch, mem_inc(cw_view), cw_ssig_s());
            if good == 1 && other == 0 {
                seedok = mem_inc(seedok);
            } else {
                tc_bad(9, l);
            }
        }
        l = l + 1;
    }
    // far: one vote 6400 views ahead (the same slot) from a group's first
    // signer, then the group: its certificate still leaves (a far vote
    // must not take the slot)
    let far = 0;
    g0 = 0;
    l = 0;
    while l < tc_n && far == 0 fuel TC_L {
        if tc_ty[l] == 1 && mem_sub(l, g0) >= 3 {
            far = 2;
            tc_reset();
            let m0 = tc_mlat(g0);
            cw_decode_vote(tc_msg(g0, m0), m0);
            let n1 = cw_encode_vote(mem_sl(tc_tmpp(), 512, 0, CW_VMAX), cw_kind, cw_epoch, mem_add(cw_view, 6400), cw_parent, cw_payload_s(), cw_signer, cw_vsig_s(), cw_ssig_s());
            cct_vote(mem_sl(tc_tmpp(), 512, 0, n1), n1);
            let j = g0;
            let k = 0;
            while k < 16 && j < l fuel 16 {
                tc_feed(j);
                j = j + 1;
                k = k + 1;
            }
            if k == 16 && j < l {
                mem_bad();
            }
            if tc_emn == 1 && tc_emitted(l) == 1 {
                far = 1;
            } else {
                tc_bad(8, l);
            }
        }
        if tc_ty[l] != 0 {
            g0 = l + 1;
        }
        l = l + 1;
    }
    put('c'); put('e'); put('r'); put('t'); put('s'); put(' ');
    put_num(streamed); put('/'); put_num(certs);
    put(' '); put('n'); put('/'); put('z'); put('/'); put('f'); put(' ');
    put_num(byk0); put('/'); put_num(byk1); put('/'); put_num(byk2);
    put(' '); put('s'); put('u'); put('b'); put('s'); put('e'); put('t'); put('s'); put(' ');
    put_num(subok); put('/'); put_num(subs);
    put(' '); put('p'); put('a'); put('r'); put('t'); put('i'); put('a'); put('l'); put(' ');
    if part == 1 {
        put('o'); put('k');
    } else {
        put('n'); put('o');
    }
    put(' '); put('s'); put('e'); put('e'); put('d'); put('s'); put(' ');
    put_num(seedok); put('/'); put_num(seedn);
    put(' '); put('f'); put('a'); put('r'); put(' ');
    if far == 1 {
        put('o'); put('k');
    } else {
        put('n'); put('o');
    }
    put(' '); put('v'); put('e'); put('r'); put('i'); put('f'); put('y'); put(' ');
    put_num(cct_vok); put('/'); put_num(mem_add(cct_vok, cct_vbad));
    if tc_fail == 0 {
        put(' '); put('o'); put('k');
    }
    put(10);
    flush();
    if tc_fail != 0 {
        return 1;
    }
    return 0;
}
