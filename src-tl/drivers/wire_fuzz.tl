// Wire decoder fuzz for the consensus network's messages: commonware
// simplex votes and certificates (consensus/codec.tl), the p2p lookup
// message and mux prefix (net/p2p.tl), fed on to a Simplex voter
// (consensus/simplex.tl) exactly as sx_validator does before any signature
// check. Build: src-tl/tests/wire_fuzz.files.
//
// Each case starts from a valid encoding with random fields (views, epochs,
// parents and signers at the edges of their types included) and mutates it:
// bit flips, byte overwrites, truncation, extension, insertions and
// deletions, a whole random buffer one time in eight. Checks: nothing traps
// or hangs (the process survives every case); a buffer a decoder accepts
// re-encodes to the same bytes (the codecs are canonical, as commonware's,
// so a non-canonical form must be rejected); every unmutated encoding is
// accepted. argv: cases (100000), seed. Prints the counts; exits 1 on a
// check failure (the case number is printed).
//
// The guards that halt (rt_fatal 70) never fire on a valid run: buffer
// lengths stay at most WF_CAP, and decoded offsets lie inside their buffer.

const WF_CAP = 1024;
const WF_BUFN = 1088;
const WF_TMPN = 2048;
const WF_SIGN = 128;
const WF_GENN = 64;

var wf_rng: u64;
var wf_buf: [u8; WF_BUFN];
var wf_enc: [u8; WF_CAP];
var wf_tmp: [u8; WF_TMPN];
var wf_sig: [u8; WF_SIGN];
var wf_gen: [u8; WF_GENN];
var wf_bad: u64;
var wf_acc: [u64; 4];
var wf_rej: [u64; 4];

fn node_propose(parent: u64, view: u64, ts_ms: u64, out: u64) -> u64 { return 0; }
fn node_verify(parent: u64, digest: u64) -> u64 { return 1; }
fn node_certify(digest: u64) -> u64 { return 1; }
fn node_block(digest: u64, bytes: u64, len: u64) -> u64 { return 0; }
fn node_finalized(digest: u64, epoch: u64, view: u64, cert: u64, certlen: u64) -> u64 { return 0; }
fn journal_persist(addr: u64, len: u64) -> u64 { return 0; }

fn wf_rnd() -> u64 {
    wf_rng = wadd(wf_rng, 0x9e3779b97f4a7c15);
    let z = wf_rng;
    z = wmul(z ^ (z >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

fn wf_below(n: u64) -> u64 {
    if n == 0 {
        rt_fatal(70);
        return 0;
    }
    return wf_rnd() % n;
}

// A field value: small, near a power of two, or near the top of bits bits.
fn wf_val(bits: u64) -> u64 {
    let r = wf_below(8);
    let top = 18446744073709551615;
    if bits < 64 {
        top = (1 << bits) - 1;
    }
    if r < 3 {
        return wf_below(300);
    }
    if r == 3 {
        let d = wf_below(70);
        if d > top {
            rt_fatal(70);
            return 0;
        }
        return top - d;
    }
    if r == 4 {
        let sh = wf_below(bits);
        if sh >= 64 {
            rt_fatal(70);
            return 0;
        }
        return wadd(wsub(1 << sh, 1), wf_below(3));
    }
    return wf_rnd() & top;
}

@span(a, n) @pre(n <= 4096) fn wf_fill(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4096 {
        store8(a + i, wf_below(256) & 255);
        i = i + 1;
    }
    return 0;
}

// wf_buf[p] for p < WF_BUFN (halts otherwise).
fn wf_bget(p: u64) -> u64 {
    if p >= WF_BUFN {
        rt_fatal(70);
        return 0;
    }
    return wf_buf[p];
}

fn wf_bset(p: u64, v: u64) -> u64 {
    if p >= WF_BUFN {
        rt_fatal(70);
        return 0;
    }
    wf_buf[p] = v & 255;
    return 0;
}

fn wf_mutate(n: u64) -> u64 {
    let len = n;
    let r = wf_below(4);
    if r >= 4 {
        rt_fatal(70);
        return 0;
    }
    let k = r + 1;
    let i = 0;
    while i < k fuel 8 {
        if len > WF_CAP {
            rt_fatal(70);
            return 0;
        }
        let op = wf_below(6);
        if op == 0 && len > 0 {
            let p = wf_below(len);
            let b = wf_below(8);
            if b >= 8 {
                rt_fatal(70);
                return 0;
            }
            wf_bset(p, wf_bget(p) ^ (1 << b));
        } else if op == 1 && len > 0 {
            let p = wf_below(len);
            wf_bset(p, wf_below(256));
        } else if op == 2 && len > 0 {
            len = wf_below(len);
        } else if op == 3 && len + 8 < WF_CAP {
            let e = 1 + wf_below(8);
            if e > 8 {
                rt_fatal(70);
                return 0;
            }
            let j = 0;
            while j < e fuel 8 {
                wf_bset(len + j, wf_below(256));
                j = j + 1;
            }
            len = len + e;
        } else if op == 4 && len + 1 < WF_CAP {
            let p = wf_below(len + 1);
            if p > len {
                rt_fatal(70);
                return 0;
            }
            let cnt = len - p;
            let t = 0;
            while t < cnt fuel WF_CAP {
                if t >= len {
                    rt_fatal(70);
                    return 0;
                }
                let j = len - t;
                if j == 0 {
                    rt_fatal(70);
                    return 0;
                }
                wf_bset(j, wf_bget(j - 1));
                t = t + 1;
            }
            wf_bset(p, wf_below(256));
            len = len + 1;
        } else if op == 5 && len > 0 {
            let p = wf_below(len);
            if p >= len {
                rt_fatal(70);
                return 0;
            }
            // wf_buf[j] = wf_buf[j + 1] for j from p while j + 1 < len.
            let cnt = len - p;
            let t = 0;
            while t < cnt fuel WF_CAP {
                let j = p + t;
                if j + 1 < len {
                    wf_bset(j, wf_bget(j + 1));
                }
                t = t + 1;
            }
            len = len - 1;
        }
        i = i + 1;
    }
    return len;
}

// 1 when wf_tmp[a .. a + n] equals wf_buf[b .. b + n] (halts past either).
@pre(n <= WF_TMPN) fn wf_same(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel WF_TMPN {
        let x = a + i;
        let y = b + i;
        if x >= WF_TMPN || y >= WF_BUFN {
            rt_fatal(70);
            return 0;
        }
        if wf_tmp[x] != wf_buf[y] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

fn wf_fail(c: u64, what: u64) -> u64 {
    wf_bad = wadd(wf_bad, 1);
    put('F');
    put(' ');
    put_num(c);
    put(' ');
    put_num(what);
    put(10);
    flush();
    return 0;
}

// The voter takes whatever decoded (sx_validator hands votes to it before
// their BLS check).
@pre(n <= WF_BUFN) fn wf_voter(cert: u64, n: u64) -> u64 {
    sx_select(0);
    if cert == 0 {
        sx_on_vote(1, cw_kind, cw_signer, cw_epoch, cw_view, cw_parent, cw_payload_s());
    } else {
        sx_on_cert(1, cw_kind, cw_epoch, cw_view, cw_parent, cw_payload_s(), wf_buf, n);
    }
    return 0;
}

// One consensus message case (cert 0 vote, 1 certificate).
@pre(cert <= 1) fn wf_consensus(c: u64, cert: u64) -> u64 {
    let kind = VoteKind(wf_below(3));
    let epoch = wf_val(64);
    let view = wf_val(64);
    let parent = wf_val(64);
    let signer = wf_val(32);
    wf_fill(wf_tmp, 32);
    wf_fill(wf_sig, 96);
    let ssig = mem_sl(wf_sig, WF_SIGN, 48, 48);
    let n = 0;
    if cert == 0 {
        n = cw_encode_vote(wf_enc, kind, epoch, view, parent, wf_tmp, signer, wf_sig, ssig);
    } else {
        n = cw_encode_cert(wf_enc, kind, epoch, view, parent, wf_tmp, wf_sig, ssig);
    }
    if n > WF_CAP {
        rt_fatal(70);
        return 0;
    }
    sx_copy(wf_buf, wf_enc, n);
    let len = n;
    let mut = 1;
    if wf_below(8) == 0 {
        mut = 0;
    } else if wf_below(8) == 0 {
        len = wf_below(200);
        if len >= 200 {
            rt_fatal(70);
            return 0;
        }
        wf_fill(wf_buf, len);
    } else {
        len = wf_mutate(n);
    }
    if len > WF_CAP {
        rt_fatal(70);
        return 0;
    }
    let ok = 0;
    if cert == 0 {
        ok = cw_decode_vote(wf_buf, len);
    } else {
        ok = cw_decode_cert(wf_buf, len);
    }
    if ok == 0 {
        wf_rej[cert] = wadd(wf_rej[cert], 1);
        if mut == 0 {
            wf_fail(c, 1);
        }
        return 0;
    }
    wf_acc[cert] = wadd(wf_acc[cert], 1);
    let out = mem_sl(wf_tmp, WF_TMPN, 64, CW_VMAX);
    let m = 0;
    if cert == 0 {
        m = cw_encode_vote(out, cw_kind, cw_epoch, cw_view, cw_parent, cw_payload_s(), cw_signer, cw_vsig_s(), cw_ssig_s());
    } else {
        m = cw_encode_cert(out, cw_kind, cw_epoch, cw_view, cw_parent, cw_payload_s(), cw_vsig_s(), cw_ssig_s());
    }
    if m != len {
        wf_fail(c, 2);
    } else {
        if wf_same(64, 0, len) == 0 {
            wf_fail(c, 2);
        }
    }
    wf_voter(cert, len);
    return 0;
}

// One p2p case: Data(channel, payload) or Ping, then the mux prefix.
fn wf_p2p(c: u64) -> u64 {
    let n = 0;
    let ch = wf_val(64);
    let pl = wf_below(64);
    if pl >= 64 {
        rt_fatal(70);
        return 0;
    }
    if wf_below(6) == 0 {
        n = pp_ping(wf_enc);
    } else {
        // payload: varint(epoch) || bytes
        let k = pp_put_varint(wf_tmp, wf_val(64));
        if k > 10 {
            rt_fatal(70);
            return 0;
        }
        wf_fill(mem_sl(wf_tmp, WF_TMPN, k, pl), pl);
        n = pp_data_s(wf_enc, WF_CAP, ch, wf_tmp, k + pl);
    }
    if n > WF_CAP {
        rt_fatal(70);
        return 0;
    }
    sx_copy(wf_buf, wf_enc, n);
    let len = n;
    let mut = 1;
    if wf_below(8) == 0 {
        mut = 0;
    } else {
        len = wf_mutate(n);
    }
    if len > WF_CAP {
        rt_fatal(70);
        return 0;
    }
    if pp_decode(wf_buf, len, WF_CAP) == 0 {
        wf_rej[2] = wadd(wf_rej[2], 1);
        if mut == 0 {
            wf_fail(c, 3);
        }
        return 0;
    }
    wf_acc[2] = wadd(wf_acc[2], 1);
    let m = 0;
    let out = mem_sl(wf_tmp, WF_TMPN, 512, WF_CAP + 512);
    if pp_kind == 1 {
        m = pp_ping(out);
    } else {
        let doff = pp_off;
        let dlen = pp_len;
        m = pp_data_s(out, WF_CAP + 512, pp_ch, mem_sl(wf_buf, WF_BUFN, doff, dlen), dlen);
    }
    if m != len {
        wf_fail(c, 4);
    } else {
        if wf_same(512, 0, len) == 0 {
            wf_fail(c, 4);
        }
    }
    if pp_kind == 0 {
        let off = pp_off;
        let pn = pp_len;
        if pp_mux(mem_sl(wf_buf, WF_BUFN, off, pn), pn) == 1 {
            wf_acc[3] = wadd(wf_acc[3], 1);
            let k = pp_put_varint(mem_sl(wf_tmp, WF_TMPN, 512, 10), pp_sub);
            if k > 10 || k > pn {
                rt_fatal(70);
                return 0;
            }
            if k != pp_off {
                wf_fail(c, 5);
            } else {
                if wf_same(512, off, k) == 0 {
                    wf_fail(c, 5);
                }
            }
            // The rest goes to the consensus decoders.
            let rn = pn - k;
            if cw_decode_vote(mem_sl(wf_buf, WF_BUFN, off + k, rn), rn) == 1 {
                if rn > WF_BUFN {
                    rt_fatal(70);
                    return 0;
                }
                wf_voter(0, rn);
            }
        } else {
            wf_rej[3] = wadd(wf_rej[3], 1);
        }
    }
    return 0;
}

fn wf_arg(i: u64, dflt: u64) -> u64 {
    if argc() <= i {
        return dflt;
    }
    let n = sys_argv_raw(i);
    let v = 0;
    let k = 0;
    while k < n && k < 24 fuel 24 {
        let d = sys_arg[k];
        v = wsub(wadd(wmul(v, 10), d), '0');
        k = k + 1;
    }
    return v;
}

@pre(i < 4) fn wf_count(tag: u64, i: u64) -> u64 {
    put(' ');
    put(tag);
    put('=');
    put_num(wf_acc[i]);
    put('/');
    put_num(wadd(wf_acc[i], wf_rej[i]));
    return 0;
}

// A length field (kind byte, LEB128 n, then four bytes) read the way the
// length-prefixed decoders read one: cw_uint, then cw_take(n). Returns
// cw_take's result; cw_err and cw_finish say whether it was rejected.
fn wf_len_case(n: u64) -> u64 {
    wf_tmp[0] = 0;
    let p = cw_put_uint_s(wf_tmp, WF_CAP, 1, n);
    if p > 16 {
        rt_fatal(70);
        return 0;
    }
    let k = 0;
    while k < 4 fuel 4 {
        wf_tmp[p + k] = 7;
        k = k + 1;
    }
    cw_begin(wf_tmp, p + 4);
    let m = cw_uint_s(wf_tmp, p + 4, 64);
    if m != n || cw_err != 0 {
        return 2;
    }
    return cw_take(m);
}

// Fixed cases before the random ones: a length that makes cw_pos + n wrap
// past 2^64 (to below cw_pos, and to inside the buffer) and one a byte past
// the buffer's end are rejected; the exact length is accepted; a valid vote
// still decodes afterwards.
fn wf_lenfields() -> u64 {
    let wrap1 = 18446744073709551615;
    let wrap2 = 18446744073709551608;
    if wf_len_case(wrap1) != 0 || cw_err == 0 || cw_finish() != 0 {
        wf_fail(0, 101);
    }
    if wf_len_case(wrap2) != 0 || cw_err == 0 || cw_finish() != 0 {
        wf_fail(0, 102);
    }
    if wf_len_case(5) != 0 || cw_err == 0 || cw_finish() != 0 {
        wf_fail(0, 103);
    }
    if wf_len_case(4) != 1 || cw_err != 0 || cw_finish() != 1 {
        wf_fail(0, 104);
    }
    let n = cw_encode_vote(wf_enc, VoteKind.Notarize, 1, 2, 1, wf_gen, 1, wf_sig, wf_sig);
    if n > WF_CAP {
        rt_fatal(70);
        return 0;
    }
    if cw_decode_vote(wf_enc, n) != 1 || cw_view != 2 || cw_signer != 1 {
        wf_fail(0, 105);
    }
    return 0;
}

fn main() -> u64 {
    let cases = wf_arg(1, 100000);
    wf_rng = wf_arg(2, 1592590336);
    if cases > 4294967296 {
        rt_fatal(70);
        return 0;
    }
    sxv_init(0, 4, 0, 0, 0, 0, 100, wf_gen);
    wf_lenfields();
    let c = 0;
    while c < cases fuel 4294967296 {
        let w = wf_below(3);
        if w == 2 {
            wf_p2p(c);
        } else if w < 2 {
            wf_consensus(c, w);
        } else {
            rt_fatal(70);
            return 0;
        }
        if c % 4096 == 0 {
            // A fresh voter now and then (its window moves with the views).
            sxv_init(0, 4, 0, 0, wf_below(3), 0, 100, wf_gen);
        }
        c = c + 1;
    }
    put('w'); put('i'); put('r'); put('e'); put(' '); put_num(cases);
    wf_count('v', 0);
    wf_count('c', 1);
    wf_count('p', 2);
    wf_count('m', 3);
    put(' '); put('b'); put('a'); put('d'); put('='); put_num(wf_bad);
    put(10);
    flush();
    if wf_bad != 0 {
        return 1;
    }
    return 0;
}
