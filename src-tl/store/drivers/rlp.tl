// RLP vector driver: reads lines on stdin
//   T <name>   names the next vector
//   V <hex>    valid canonical RLP: must decode (rlp_check) and re-encode
//              to the same bytes through the encoders
//   X <hex>    invalid RLP: rlp_check must reject it
//   I <tree>   the encoder input of the next V line: hex byte strings ('-'
//              empty) and '[' ... ']' lists; the encoders must produce V
// Prints "FAIL <name> ..." per failure and "rlp passed=<p> of=<n>".

const RV_BUF = 4194304;
const RV_TMP = 67108864;
const RV_DEP = 1025;
const RV_LIST = 1048576;
var rv_kb: [u8; RV_BUF];
var rv_vb: [u8; RV_BUF];
var rv_ienc: [u8; RV_BUF];
var rv_tmp: [u8; RV_TMP];
@range(RV_TMP) var rv_tp: u64;
var rv_il: u64;
var rv_have_i: u64;
@range(MV_IN) var rv_name_s: u64;
@range(MV_IN) var rv_name_e: u64;

// The item rlp_hdr read last, as offsets in rv_kb: rd_off - kb (its
// payload) and rd_end - kb (its end); halts (25) unless both lie in
// [lo, hi] with the payload's rd_len bytes before the end.
var rv_ro: u64;
var rv_re: u64;
@halts("unreviewed") fn rv_item(lo: u64, hi: u64) -> u64 {
    let kb = bufaddr(rv_kb);
    let a = rd_off;
    let b = rd_end;
    if a < kb || b < kb {
        exit(25);
        return 0;
    }
    let ro = a - kb;
    let re = b - kb;
    if re < ro {
        exit(25);
        return 0;
    }
    if ro < lo || re > hi || hi > RV_BUF || rd_len > re - ro {
        exit(25);
        return 0;
    }
    rv_ro = ro;
    rv_re = re;
    return 0;
}

// Re-encode the item rv_kb[off..end) at out from its decoded parts; dep
// bounds the nesting.
@halts("unreviewed") @rec(RV_DEP) @span(out, cap) fn rv_reenc(dep: u64, off: Off, end: u64, out: u64, cap: u64) -> u64 {
    if dep == 0 || off > end || end > RV_BUF {
        exit(20);
        return 0;
    }
    let kb = bufaddr(rv_kb);
    if rlp_hdr(wadd(kb, off), wadd(kb, end)) != 0 {
        exit(20);
        return 0;
    }
    rv_item(off, end);
    let p = rv_ro;
    let pe = rv_re;
    let n = rd_len;
    if rd_list == 0 {
        if p > RV_BUF {
            return 0;
        }
        let src = mpt_sl(kb, RV_BUF, p, n);
        return rlp_put_bytes_s(out, cap, 0, src, n);
    }
    let save = rv_tp;
    let pay = save;
    if p > pe || pe > RV_BUF || pay > RV_TMP {
        exit(24);
        return 0;
    }
    let pcap = (pe - p) + 16;
    if pcap > RV_TMP - pay {
        exit(24);
        return 0;
    }
    let np = pcap + pay;
    if np > RV_TMP {
        exit(24);
        return 0;
    }
    rv_tp = np;
    let w = 0;
    let it = 0;
    while p < pe && it < RV_BUF fuel RV_BUF {
        it = it + 1;
        if rlp_hdr(wadd(kb, p), wadd(kb, pe)) != 0 {
            exit(21);
            return 0;
        }
        rv_item(p, pe);
        let nx = rv_re;
        if w > pcap || nx <= p {
            exit(24);
            return 0;
        }
        let room = pcap - w;
        let dst = mpt_sl(bufaddr(rv_tmp), RV_TMP, wadd(pay, w), room);
        let ww = rv_reenc(dep - 1, p, nx, dst, room);
        if ww > pcap - w {
            exit(24);
            return 0;
        }
        w = w + ww;
        p = nx;
    }
    if w > RV_BUF {
        exit(24);
        return 0;
    }
    let h = rlp_put_hdr_s(out, cap, 0, 0xc0, w);
    if h > cap {
        exit(24);
        return 0;
    }
    let wn = w;
    let d = mpt_sl(out, cap, h, wn);
    let sp = mpt_sl(bufaddr(rv_tmp), RV_TMP, pay, wn);
    rlp_copy(d, sp, wn);
    rv_tp = save;
    return h + w;
}

// Encode the tree whose first token is current (mv_tok_s..mv_tok_e) at out;
// dep bounds the nesting (exit 22 past 1024 levels).
@halts("unreviewed") @rec(RV_DEP) @span(out, cap) fn rv_enc_tree(dep: u64, out: u64, cap: u64) -> u64 {
    if dep == 0 {
        exit(22);
        return 0;
    }
    let s = mv_tok_s;
    if mv_tok_e == s + 1 && s < MV_IN && mv_in[s] == '[' {
        let save = rv_tp;
        let pay = save;
        if pay > RV_TMP - RV_LIST {
            exit(24);
            return 0;
        }
        rv_tp = pay + RV_LIST;
        let w = 0;
        let it = 0;
        let more = 1;
        while more == 1 && it < MV_IN fuel MV_IN {
            it = it + 1;
            if mv_tok() == 0 {
                exit(23);
                return 0;
            }
            let t = mv_tok_s;
            if mv_tok_e == t + 1 && t < MV_IN && mv_in[t] == ']' {
                more = 0;
            } else {
                if w > RV_LIST {
                    exit(24);
                    return 0;
                }
                let lroom = RV_LIST - w;
                let ldst = mpt_sl(bufaddr(rv_tmp), RV_TMP, wadd(pay, w), lroom);
                let ww = rv_enc_tree(dep - 1, ldst, lroom);
                if ww > RV_LIST - w {
                    exit(24);
                    return 0;
                }
                w = w + ww;
            }
        }
        if w > RV_BUF {
            exit(24);
            return 0;
        }
        let h = rlp_put_hdr_s(out, cap, 0, 0xc0, w);
        if h > cap {
            exit(24);
            return 0;
        }
        let wn = w;
        let d = mpt_sl(out, cap, h, wn);
        let sp = mpt_sl(bufaddr(rv_tmp), RV_TMP, pay, wn);
        rlp_copy(d, sp, wn);
        rv_tp = save;
        return h + w;
    }
    let b = rv_tp;
    if b > RV_TMP {
        exit(24);
        return 0;
    }
    if b > RV_TMP - RV_BUF {
        exit(24);
        return 0;
    }
    let ub = mpt_sl(bufaddr(rv_tmp), RV_TMP, b, RV_BUF);
    let n = mv_unhex(ub, RV_BUF);
    if n > RV_BUF {
        exit(24);
        return 0;
    }
    let src = mpt_sl(bufaddr(rv_tmp), RV_TMP, b, n);
    return rlp_put_bytes_s(out, cap, 0, src, n);
}

// T <name>: the rest of the line names the next vector.
@total fn rv_name() -> u64 {
    mv_skip_sp();
    let s = mv_pos;
    mv_eol();
    let e = mv_pos;
    if e > 0 && s <= e - 1 && e <= MV_IN {
        rv_name_s = s;
        rv_name_e = e - 1;
    } else {
        rv_name_s = 0;
        rv_name_e = 0;
    }
    return 0;
}

// A V or X line (tag c): 1 when it passes; e is rlp_check's code.
var rv_e: u64;
@halts("unreviewed") fn rv_vector(c: u64) -> u64 {
    let kb = bufaddr(rv_kb);
    let l = mv_unhex(kb, RV_BUF);
    if l > RV_BUF {
        exit(9);
        return 0;
    }
    let e = rlp_check(kb, 0, l);
    rv_e = e;
    let ok = 0;
    if c == 'V' {
        if e == 0 {
            rv_tp = 0;
            let w = rv_reenc(RV_DEP, 0, l, bufaddr(rv_vb), RV_BUF);
            if rv_have_i == 1 {
                if rv_il != l {
                    w = l + 1;
                } else {
                    let k = 0;
                    while k < l && k < RV_BUF fuel RV_BUF {
                        if rv_ienc[k] != rv_kb[k] {
                            w = l + 1;
                        }
                        k = k + 1;
                    }
                }
            }
            if w == l {
                ok = 1;
                let i = 0;
                while i < l && i < RV_BUF fuel RV_BUF {
                    if rv_kb[i] != rv_vb[i] {
                        ok = 0;
                    }
                    i = i + 1;
                }
            }
        }
    } else if c == 'X' {
        if e != 0 {
            ok = 1;
        }
    } else {
        exit(10);
        return 0;
    }
    return ok;
}

fn main() -> u64 {
    mv_read_all();
    let pass = 0;
    let total = 0;
    let it = 0;
    while mv_pos < mv_len && it < MV_IN fuel MV_IN {
        it = it + 1;
        let n = mv_tok();
        let s = mv_tok_s;
        let c = 0;
        if s < MV_IN {
            c = mv_in[s];
        }
        if n == 0 {
            mv_eol();
        } else if c == 'T' {
            rv_name();
        } else {
            mv_tok();
            if c == 'I' {
                rv_tp = 0;
                rv_il = rv_enc_tree(RV_DEP, bufaddr(rv_ienc), RV_BUF);
                rv_have_i = 1;
                mv_eol();
            } else {
                let ok = rv_vector(c);
                rv_have_i = 0;
                total = wadd(total, 1);
                if ok == 1 {
                    pass = wadd(pass, 1);
                } else {
                    mv_put('F'); mv_put('A'); mv_put('I'); mv_put('L'); mv_put(' ');
                    mv_puts(rv_name_s, rv_name_e);
                    mv_put(' '); mv_put(c); mv_put(' '); mv_put('e'); mv_put('=');
                    mv_num(rv_e);
                    mv_put('\n');
                }
                mv_eol();
            }
        }
    }
    mv_put('r'); mv_put('l'); mv_put('p'); mv_put(' ');
    mv_put('p'); mv_put('a'); mv_put('s'); mv_put('s'); mv_put('e'); mv_put('d'); mv_put('=');
    mv_num(pass);
    mv_put(' '); mv_put('o'); mv_put('f'); mv_put('=');
    mv_num(total);
    mv_put('\n');
    mv_flush();
    if pass == total {
        return 0;
    }
    return 1;
}
