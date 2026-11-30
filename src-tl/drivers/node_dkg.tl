// T15 boundary DKG check driver (node/dkg.tl), for tests/node/dkg/run.sh.
// Build: rt.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl
// crypto/sha512.tl crypto/ed25519.tl, the BLS12-381 MinSig files,
// node/iface.tl node/dkg.tl sys.tl drivers/node_dkg.tl.
//
// Reads vectors on stdin, one case per V line:
//   V <name> <number> <epoch length>
//   E <extra data hex>
//   S <address> <slot> <value>     ValidatorConfigV2 storage at number - 1
//   M <mutation>                   applied to the extra data before the
//                                  check: epoch (epoch + 1), drop (the last
//                                  next player removed), flip (bit 7 of byte
//                                  31 of the first next player: the same
//                                  point with x negated), swap (the first
//                                  two next players swapped), full
//                                  (is_next_full_dkg flipped), trail (a zero
//                                  byte appended), trunc (the last byte
//                                  removed), g2 (bit 0 of x.c1's last byte
//                                  of the first polynomial coefficient)
//   P <sock|ip> <0|1> <text>       a SocketAddr / IpAddr parse and its
//                                  expected result
// and prints per case
//   dkg <name> number=<N> epoch=<E> players=<P> expected=<X> full=<F>
//     result=ok|skip|unavailable|reject:<decode|epoch|players|full|state>
// (E, P and F as decoded, X the expected next players; skip: not a
// boundary, or V2 not initialized at the parent), per P line that fails
// "parse <sock|ip> <text> FAIL", and at the end
// "dkg cases=<n> parse=<n> parse_fail=<n>". A slot the case lacks reads as
// unavailable; with the argument need it reads as zero and prints
// "N <slot>" instead (tests/node/dkg/fetch.sh fetches those).

const ND_MAXS = 8192;
const ND_STB = 524288;   // nd_st's bytes: 64 * ND_MAXS
const ND_XCAP = 1048576; // nd_extra's and nd_tmp's bytes
var nd_need: u64;
var nd_st: [u8; ND_STB];       // stored slots: 32-byte slot, 32-byte value
@capacity(ND_MAXS, fatal) var nd_ns: u64;
var nd_extra: [u8; ND_XCAP];
var nd_xl: u64;
var nd_tmp: [u8; ND_XCAP];
var nd_name: u64;        // case name: start in src
var nd_namee: u64;       // and end
var nd_num: u64;
var nd_el: u64;
var nd_have: u64;
var nd_mut: u64;         // mutation: start in src (0: none)
var nd_mute: u64;
var nd_cases: u64;
var nd_parse: u64;
var nd_parse_bad: u64;
var nd_p: u64;           // input position
var nd_lbl: [u8; 128] = "number epoch players expected full result decode epoch players full state ok skip unavailable dkg cases parse parse_fail ";
const NDL_REJ = 6;
const NDL_OK = 11;

fn nd_word(k: u64) -> u64 {
    let i = 0;
    while i < 127 && k > 0 fuel 128 {
        if nd_lbl[i] == ' ' {
            k = k - 1;
        }
        i = i + 1;
    }
    while i < 128 && nd_lbl[i] != ' ' fuel 128 {
        put(nd_lbl[i]);
        i = i + 1;
    }
    return 0;
}

// " <label k>=<v>"
fn nd_kv(k: u64, v: u64) -> u64 {
    put(' ');
    nd_word(k);
    put('=');
    put_num(v);
    return 0;
}

// The k bytes at off in nd_extra (b = 0) or nd_tmp (b = 1); halts past the
// buffer.
@span(return, k) fn nd_buf(b: u64, off: u64, k: u64) -> u64 {
    if b == 0 {
        return mem_sl(bufaddr(nd_extra), ND_XCAP, off, k);
    }
    return mem_sl(bufaddr(nd_tmp), ND_XCAP, off, k);
}

// k bytes from buffer sb at soff to buffer db at doff.
fn nd_copy(db: u64, doff: u64, sb: u64, soff: u64, k: u64) -> u64 {
    if k > ND_XCAP {
        rt_fatal(70);
        return 0;
    }
    hd_copy(nd_buf(db, doff, k), nd_buf(sb, soff, k), k);
    return 0;
}

// nd_extra[off] ^= m.
fn nd_xor(off: u64, m: u64) -> u64 {
    if off >= ND_XCAP {
        rt_fatal(70);
        return 0;
    }
    nd_extra[off] = (nd_extra[off] ^ m) & 255;
    return 0;
}

// node/dkg.tl reads state through exec/tempo.tl's tp_if_sload, which this
// build does not link: here it reads the vector's slot table.
@span(addr20, 20, slot32, 32, out32, 32) fn tp_if_sload(addr20: u64, slot32: u64, out32: u64) -> u64 {
    let ns = nd_ns;
    if ns > ND_MAXS {
        rt_fatal(70);
        return 0;
    }
    let i = 0;
    while i < ns fuel ND_MAXS {
        if dkg_cmp(mem_sl(bufaddr(nd_st), ND_STB, 64 * i, 32), slot32) == 1 {
            hd_copy(out32, mem_sl(bufaddr(nd_st), ND_STB, 64 * i + 32, 32), 32);
            return IfRes.Ok;
        }
        i = i + 1;
    }
    dkg_u64_32(out32, 0);
    if nd_need == 1 {
        put('N');
        put(' ');
        put('0');
        put('x');
        put_hex(slot32, 32);
        put(10);
        return IfRes.Ok;
    }
    return IfRes.Unavailable;
}

fn nd_sp() -> u64 {
    let p = nd_p;
    let n = len;
    while p < n && src[p] == ' ' fuel MAX_SRC {
        p = p + 1;
    }
    nd_p = p;
    return 0;
}

fn nd_eol() -> u64 {
    let p = nd_p;
    let n = len;
    while p < n && src[p] != 10 fuel MAX_SRC {
        p = p + 1;
    }
    nd_p = p;
    return 0;
}

fn nd_dec() -> u64 {
    nd_sp();
    let p = nd_p;
    let ln = len;
    let v = 0;
    let n = 0;
    while n < 21 && p < ln && src[p] >= '0' && src[p] <= '9' fuel 21 {
        v = wadd(wmul(v, 10), wsub(src[p], '0'));
        p = p + 1;
        n = n + 1;
    }
    nd_p = p;
    return v;
}

// A token's start; nd_p ends past it.
fn nd_tok() -> u64 {
    nd_sp();
    let s = nd_p;
    let p = s;
    let n = len;
    while p < n && src[p] != ' ' && src[p] != 10 fuel MAX_SRC {
        p = p + 1;
    }
    nd_p = p;
    return s;
}

// A hex token (optional 0x) into dst (cap bytes): right-aligned in a zeroed
// 32-byte word when word = 1. Returns its byte count.
@span(dst, cap) fn nd_hex(dst: u64, cap: u64, word: u64) -> u64 {
    let s = nd_tok();
    let e = nd_p;
    if e < s || e > MAX_SRC {
        rt_fatal(70);
        return 0;
    }
    if e - s >= 2 && src[s] == '0' && src[s + 1] == 'x' {
        s = s + 2;
    }
    if s > e {
        rt_fatal(70);
        return 0;
    }
    let nb = (e - s) / 2;
    let off = 0;
    if word == 1 {
        dkg_u64_32(mem_sl(dst, cap, 0, 32), 0);
        if nb > 32 {
            exit(5);
        }
        off = 32 - nb;
    }
    if nb > MAX_SRC {
        rt_fatal(70);
        return 0;
    }
    let i = 0;
    while i < nb fuel 16777216 {
        let h = hex_val(at(s + 2 * i));
        let l = hex_val(at(s + 2 * i + 1));
        if h > 15 || l > 15 {
            exit(5);
            return 0;
        }
        let j = off + i;
        if j >= cap {
            rt_fatal(70);
            return 0;
        }
        mem_st8(dst, cap, j, (h * 16 + l) & 255);
        i = i + 1;
    }
    return nb;
}

// UInt LEB128 of v at p: its length.
@span(p, 10) fn nd_leb(p: u64, v: u64) -> u64 {
    let n = 0;
    while n < 10 fuel 10 {
        let b = v & 127;
        v = v >> 7;
        if v == 0 {
            mem_st8(p, 10, n, b);
            return n + 1;
        }
        mem_st8(p, 10, n, (b | 128) & 255);
        n = n + 1;
    }
    return n;
}

// The M mutation (src[nd_mut..nd_mute]) on nd_extra.
fn nd_mutate() -> u64 {
    if nd_mut == 0 {
        return 0;
    }
    let c = at(nd_mut);
    let d = at(wadd(nd_mut, 1));
    let e = at(wadd(nd_mut, 2));
    let xl = nd_xl;
    if xl > ND_XCAP {
        rt_fatal(70);
        return 0;
    }
    if c == 't' && e == 'a' {
        if xl >= ND_XCAP {
            rt_fatal(70);
            return 0;
        }
        nd_extra[xl] = 0;
        nd_xl = xl + 1;
        return 0;
    }
    if c == 't' && e == 'u' {
        if xl == 0 {
            rt_fatal(70);
            return 0;
        }
        nd_xl = xl - 1;
        return 0;
    }
    if dkg_decode(nd_buf(0, 0, xl), xl) != 0 {
        exit(6);
    }
    let el = dkg_ep_len;
    if el > xl {
        rt_fatal(70);
        return 0;
    }
    if c == 'e' {
        let n = nd_leb(nd_buf(1, 0, 10), wadd(dkg_epoch, 1));
        nd_copy(1, n, 0, el, xl - el);
        let nx = xl - el + n;
        nd_copy(0, 0, 1, 0, nx);
        nd_xl = nx;
        return 0;
    }
    let ca = dkg_np_cnt_at;
    let pa = dkg_np_at;
    let fa = dkg_full_at;
    let np = dkg_np;
    if c == 'd' {
        if np == 0 || np > ND_XCAP || ca > ND_XCAP || fa > xl {
            rt_fatal(70);
            return 0;
        }
        nd_copy(1, 0, 0, 0, ca);
        let at2 = ca + nd_leb(nd_buf(1, ca, 10), np - 1);
        nd_copy(1, at2, 0, pa, 32 * (np - 1));
        at2 = at2 + 32 * (np - 1);
        nd_copy(1, at2, 0, fa, xl - fa);
        let nx = at2 + (xl - fa);
        nd_copy(0, 0, 1, 0, nx);
        nd_xl = nx;
        return 0;
    }
    if c == 'f' && d == 'l' {
        nd_xor(wadd(pa, 31), 128);
        return 0;
    }
    if c == 's' {
        nd_copy(1, 0, 0, pa, 32);
        nd_copy(0, pa, 0, wadd(pa, 32), 32);
        nd_copy(0, wadd(pa, 32), 1, 0, 32);
        return 0;
    }
    if c == 'g' {
        // the last byte of x.c1 of the first public polynomial coefficient
        // (count < 128: one varint byte)
        nd_xor(wadd(el, 32 + 1 + 4 + 1 + 47), 1);
        return 0;
    }
    if c == 'f' && d == 'u' {
        nd_xor(fa, 1);
        return 0;
    }
    exit(7);
    return 0;
}

fn nd_run() -> u64 {
    if nd_have == 0 {
        return 0;
    }
    nd_have = 0;
    nd_mutate();
    let xl = nd_xl;
    let r = dkg_boundary_check(nd_num, nd_el, nd_buf(0, 0, xl), xl);
    nd_ns = 0;
    nd_mut = 0;
    if nd_need == 1 {
        return 0;
    }
    nd_cases = wadd(nd_cases, 1);
    nd_word(14);
    put(' ');
    put_src(nd_name, nd_namee);
    nd_kv(0, nd_num);
    nd_kv(1, dkg_epoch);
    nd_kv(2, dkg_np);
    nd_kv(3, dkg_exp_n);
    nd_kv(4, dkg_full);
    put(' ');
    nd_word(5);
    put('=');
    if r == DkgRes.Ok {
        if dkg_ran == 1 {
            nd_word(NDL_OK);
        } else {
            nd_word(NDL_OK + 1);
        }
    } else if r == DkgRes.Reject {
        put('r');
        put('e');
        put('j');
        put('e');
        put('c');
        put('t');
        put(':');
        nd_word(wsub(wadd(NDL_REJ, dkg_reason), 1));
    } else {
        nd_word(NDL_OK + 2);
    }
    put(10);
    return r;
}

// P <sock|ip> <0|1> <text>
fn nd_parse_line() -> u64 {
    let k = nd_tok();
    let want = nd_dec();
    let s = nd_tok();
    let e = nd_p;
    if e < s {
        rt_fatal(70);
        return 0;
    }
    let l = e - s;
    if l > DKG_STRCAP {
        rt_fatal(70);
        return 0;
    }
    let t = mem_sl(bufaddr(src), MAX_SRC, s, l);
    let got = 0;
    if at(k) == 's' {
        got = dkg_sock_ok(t, l);
    } else {
        got = dkg_ip_ok(t, l);
    }
    nd_parse = wadd(nd_parse, 1);
    if got != want {
        nd_parse_bad = wadd(nd_parse_bad, 1);
        if nd_need == 0 {
            put_src(k, wadd(k, 3));
            put(' ');
            put_src(s, e);
            put(' ');
            put('F');
            put('A');
            put('I');
            put('L');
            put(10);
        }
    }
    return 0;
}

fn main() -> u64 {
    if argc() > 1 {
        sys_argv_raw(1);
        if sys_arg[0] == 'n' {
            nd_need = 1;
        }
    }
    dkg_init();
    read_all();
    nd_p = 0;
    let it = 0;
    while it < 16777216 && nd_p < len fuel 16777216 {
        it = it + 1;
        nd_sp();
        let p = nd_p;
        if p >= len {
            break;
        }
        let c = src[p];
        nd_p = p + 1;
        if c == 'V' {
            nd_run();
            nd_name = nd_tok();
            nd_namee = nd_p;
            nd_num = nd_dec();
            nd_el = nd_dec();
            nd_have = 1;
            nd_xl = 0;
        } else if c == 'E' {
            nd_xl = nd_hex(bufaddr(nd_extra), ND_XCAP, 0);
        } else if c == 'S' {
            nd_tok();
            let ns = nd_ns;
            if ns >= ND_MAXS {
                exit(8);
            }
            nd_hex(mem_sl(bufaddr(nd_st), ND_STB, 64 * ns, 32), 32, 1);
            nd_hex(mem_sl(bufaddr(nd_st), ND_STB, 64 * ns + 32, 32), 32, 1);
            nd_ns = ns + 1;
        } else if c == 'M' {
            nd_mut = nd_tok();
            nd_mute = nd_p;
        } else if c == 'P' {
            nd_parse_line();
        }
        nd_eol();
        let q = nd_p;
        if q < len {
            nd_p = q + 1;
        }
    }
    nd_run();
    if nd_need == 0 {
        nd_word(14);
        nd_kv(15, nd_cases);
        nd_kv(16, nd_parse);
        nd_kv(17, nd_parse_bad);
        put(10);
    }
    flush();
    if nd_parse_bad != 0 {
        return 1;
    }
    return 0;
}
