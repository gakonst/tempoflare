// Line-oriented stdin reading shared by tl-store's vector drivers: the
// whole input in one buffer, space-separated tokens, hex decoding, and a
// buffered stdout. Prefix mv_.

@deterministic;

const MV_IN = 33554432;
const MV_OB = 4096;
var mv_in: [u8; MV_IN];
@range(MV_IN) var mv_len: Len;
@range(MV_IN) var mv_pos: u64;
var mv_name_s: u64;
var mv_name_e: u64;
var mv_kb: u64;
var mv_vb: u64;
@range(MV_IN) var mv_tok_s: u64;
@range(MV_IN) var mv_tok_e: u64;
var mv_obuf: [u8; MV_OB];
var mv_nb: [u8; 20];
var mv_arg: [u8; 64];
@range(MV_OB) var mv_on: u64;

@total fn mv_put(c: u64) -> u64 {
    let k = mv_on;
    if k >= MV_OB {
        write(1, mv_obuf, 0, MV_OB);
        k = 0;
    }
    mv_obuf[k] = c & 255;
    mv_on = k + 1;
    return 0;
}

@total fn mv_flush() -> u64 {
    write(1, mv_obuf, 0, mv_on);
    mv_on = 0;
    return 0;
}

// The input bytes s..e (e <= MV_IN).
@total fn mv_puts(s: u64, e: u64) -> u64 {
    let i = s;
    while i < e && i < MV_IN fuel MV_IN {
        mv_put(mv_in[i]);
        i = i + 1;
    }
    return 0;
}

// v in decimal.
@total fn mv_num(v: u64) -> u64 {
    let n = 0;
    let x = v;
    while n < 20 fuel 20 {
        mv_nb[n] = '0' + x % 10;
        x = x / 10;
        n = n + 1;
        if x == 0 {
            break;
        }
    }
    while n > 0 && n <= 20 fuel 20 {
        n = n - 1;
        mv_put(mv_nb[n]);
    }
    return 0;
}

// The n bytes at a in lowercase hex.
@total @span(a, n) @pre(n <= MV_IN) fn mv_hexout(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel MV_IN {
        let b = load8(a + i);
        let h = (b >> 4) & 15;
        let l = b & 15;
        if h < 10 { mv_put('0' + h); } else { mv_put('a' + h - 10); }
        if l < 10 { mv_put('0' + l); } else { mv_put('a' + l - 10); }
        i = i + 1;
    }
    return 0;
}

@halts("unreviewed") fn mv_read_all() -> u64 {
    let l = mv_len;
    let it = 0;
    while l < MV_IN && it < MV_IN fuel MV_IN {
        it = it + 1;
        let r = read(0, mv_in, l, MV_IN - l);
        if r == 0 {
            break;
        }
        if r > MV_IN - l {
            exit(2);
            return 0;
        }
        l = l + r;
    }
    if l >= MV_IN {
        exit(3);
        return 0;
    }
    mv_len = l;
    return 0;
}

@total fn mv_skip_sp() -> u64 {
    let p = mv_pos;
    let l = mv_len;
    while p < l && p < MV_IN fuel MV_IN {
        let c = mv_in[p];
        if c != ' ' && c != '\t' && c != '\r' {
            break;
        }
        p = p + 1;
    }
    mv_pos = p;
    return 0;
}

// Next space-separated token on the line into mv_tok_s..mv_tok_e.
@total fn mv_tok() -> u64 {
    mv_skip_sp();
    let s = mv_pos;
    let p = s;
    let l = mv_len;
    while p < l && p < MV_IN fuel MV_IN {
        let c = mv_in[p];
        if c == ' ' || c == '\n' || c == '\t' || c == '\r' {
            break;
        }
        p = p + 1;
    }
    mv_pos = p;
    mv_tok_s = s;
    mv_tok_e = p;
    if p < s {
        return 0;
    }
    return p - s;
}

@total fn mv_eol() -> u64 {
    let p = mv_pos;
    let l = mv_len;
    while p < l && p < MV_IN fuel MV_IN {
        let c = mv_in[p];
        p = p + 1;
        if c == '\n' {
            break;
        }
    }
    mv_pos = p;
    return 0;
}

@halts("unreviewed") fn mv_hexv(c: u64) -> u64 {
    if c >= '0' && c <= '9' { return c - '0'; }
    if c >= 'a' && c <= 'f' { return c - 'a' + 10; }
    if c >= 'A' && c <= 'F' { return c - 'A' + 10; }
    exit(4);
    return 0;
}

// Decode the current token as hex (optional 0x, "-" is empty, odd length
// gets a leading zero nibble) into the cap-byte span dst; returns the byte
// count. Exits 5 when it needs more than cap bytes.
@halts("unreviewed") @span(dst, cap) fn mv_unhex(dst: u64, cap: u64) -> u64 {
    let s = mv_tok_s;
    let e = mv_tok_e;
    if e > MV_IN || s >= e || cap > MV_IN {
        return 0;
    }
    if e - s == 1 && mv_in[s] == '-' {
        return 0;
    }
    if e - s >= 2 && mv_in[s] == '0' && (mv_in[s + 1] == 'x' || mv_in[s + 1] == 'X') {
        s = s + 2;
    }
    if s > e {
        return 0;
    }
    let n = e - s;
    if (n + 1) / 2 > cap {
        exit(5);
        return 0;
    }
    let o = 0;
    if n % 2 == 1 && cap > 0 && s < e {
        store8(dst, mv_hexv(mv_in[s]));
        s = s + 1;
        o = 1;
    }
    let k = s;
    while k + 1 < e && o < cap fuel MV_IN {
        let hi = mv_hexv(mv_in[k]);
        let lo = mv_hexv(mv_in[k + 1]);
        store8(dst + o, ((hi << 4) | lo) & 255);
        k = k + 2;
        o = o + 1;
    }
    return o;
}

// Program arguments.
world lines_os { env: mv_argv, mv_argnum; }

// Program argument i (at most 60 bytes) into mv_arg; its length.
@trusted("the argv intrinsic: at most 60 bytes of argument i into the 64-byte mv_arg; its length") fn mv_argv(i: u64) -> u64 {
    return argv(i, mv_arg, 0, 60);
}

// Program argument i as a decimal number (bytes other than digits are
// skipped), or dflt when there is no argument i.
@total fn mv_argnum(i: u64, dflt: u64) -> u64 {
    if argc() <= i {
        return dflt;
    }
    let l = mv_argv(i);
    let v = 0;
    let j = 0;
    while j < l && j < 64 fuel 64 {
        let c = mv_arg[j];
        if c >= '0' && c <= '9' {
            v = wadd(wmul(v, 10), c - '0');
        }
        j = j + 1;
    }
    return v;
}
