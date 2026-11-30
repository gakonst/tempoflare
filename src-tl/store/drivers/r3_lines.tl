// r3_lines.tl: a genesis state through the r3 root engine (store/r3.tl),
// against its pinned root. Input: store/drivers/genesis_vec.tl's lines on
// stdin ('A <address> <nonce> <balance> <code>' then 'K <slot> <value>'
// per slot; hex, '-' empty).
//
//   r3_lines ROOT R
//
// Every account goes in as r3_acct (keccak of the address, the code's
// keccak) and every nonzero slot as r3_slot (keccak of the slot) in one
// block, R workers (0: inline); prints "r3_lines root=<hex> ok=<0|1>" and
// exits 1 unless the root equals ROOT (64 hex digits, 0x optional).

var l_arg: [u8; 80];
var l_addr: [u8; 32];
var l_ha: [u8; 32];
var l_hs: [u8; 32];
var l_slot: [u8; 32];
var l_val: [u8; 32];
var l_bal: [u8; 32];
var l_code: [u8; 65536];
var l_ch: [u8; 32];
var l_z: [u8; 32];
var l_root: [u8; 32];
var l_want: [u8; 32];
var l_pos: u64;

@trusted("the argv intrinsic: at most 76 bytes of argument i into the 80-byte l_arg; its length") fn l_argv(i: u64) -> u64 {
    return argv(i, l_arg, 0, 76);
}

@total fn l_hexv(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    if c >= 'A' && c <= 'F' {
        return c - 'A' + 10;
    }
    return 16;
}

@total fn l_sp() -> u64 {
    let it = 0;
    while at(l_pos) == ' ' && it < 1048576 fuel 1048576 {
        l_pos = wadd(l_pos, 1);
        it = it + 1;
    }
    return 0;
}

// The next token's hex digits, right-aligned into the n-byte buffer at p
// (zero-filled first): the byte count; '-' is empty.
@span(p, n) fn l_hex(p: u64, n: u64) -> u64 {
    l_sp();
    pf_zero(p, n);
    let s = l_pos;
    let it = 0;
    while at(l_pos) != ' ' && at(l_pos) != 10 && at(l_pos) != 0 && it < 1048576 fuel 1048576 {
        l_pos = wadd(l_pos, 1);
        it = it + 1;
    }
    let e = l_pos;
    if at(s) == '-' {
        return 0;
    }
    if e >= wadd(s, 2) && at(s) == '0' && (at(wadd(s, 1)) == 'x' || at(wadd(s, 1)) == 'X') {
        s = wadd(s, 2);
    }
    let digits = wsub(e, s);
    let bytes = digits / 2 + digits % 2;
    if bytes > n {
        return pf_halt(80);
    }
    let o = n - bytes;
    let i = s;
    let odd = digits % 2;
    let k = 0;
    while i < e && k < 2097152 fuel 2097152 {
        let v = 0;
        if odd == 1 && i == s {
            v = l_hexv(at(i));
            i = wadd(i, 1);
        } else {
            v = l_hexv(at(i)) * 16 + l_hexv(at(wadd(i, 1)));
            i = wadd(i, 2);
        }
        pf_w8(p, n, o, v & 255);
        o = wadd(o, 1);
        k = k + 1;
    }
    return bytes;
}

@total fn l_eol() -> u64 {
    let it = 0;
    while at(l_pos) != 10 && at(l_pos) != 0 && it < 1048576 fuel 1048576 {
        l_pos = wadd(l_pos, 1);
        it = it + 1;
    }
    if at(l_pos) == 10 {
        l_pos = wadd(l_pos, 1);
    }
    return 0;
}

@total fn l_nonce() -> Nonce {
    l_hex(bufaddr(l_val), 32);
    let v = 0;
    let i = 24;
    while i < 32 fuel 8 {
        v = (v << 8) | l_val[i];
        i = i + 1;
    }
    return v;
}

fn main() -> u64 {
    let r = 0;
    if argc() > 2 {
        let n = l_argv(2);
        if n > 0 && n < 76 {
            r = l_hexv(l_arg[0]);
        }
    }
    let wl = l_argv(1);
    let s = 0;
    if wl >= 2 && wl < 76 && l_arg[1] == 'x' {
        s = 2;
    }
    let i = 0;
    while i < 32 && s + 2 * i + 1 < wl && s + 2 * i + 1 < 76 fuel 32 {
        l_want[i] = (l_hexv(l_arg[s + 2 * i]) * 16 + l_hexv(l_arg[s + 2 * i + 1])) & 255;
        i = i + 1;
    }
    keccak_use_jit();
    read_all();
    let inl = 0;
    if r == 0 {
        inl = 1;
        r = 1;
    }
    r3_start(r, inl, 0);
    let it = 0;
    while at(l_pos) != 0 && it < 16777216 fuel 16777216 {
        it = it + 1;
        let c = at(l_pos);
        l_pos = wadd(l_pos, 1);
        if c == 'A' {
            let an = l_hex(bufaddr(l_addr), 32);
            if an != 20 {
                return pf_halt(81);
            }
            st_keccak256(mpt_sl(bufaddr(l_addr), 32, 12, 20), 20, bufaddr(l_ha));
            let nonce = l_nonce();
            l_hex(bufaddr(l_bal), 32);
            l_sp();
            let cs = l_pos;
            let cn = l_hex(bufaddr(l_code), 65536);
            st_keccak256(mpt_sl(bufaddr(l_code), 65536, 65536 - cn, cn), cn, bufaddr(l_ch));
            r3_acct(r3_prod(0), bufaddr(l_ha), nonce, bufaddr(l_bal), bufaddr(l_ch), bufaddr(l_z));
            put_src(0, 0);
            l_eol();
        } else if c == 'K' {
            l_hex(bufaddr(l_slot), 32);
            l_hex(bufaddr(l_val), 32);
            st_keccak256(bufaddr(l_slot), 32, bufaddr(l_hs));
            if pf_lz(bufaddr(l_val)) < 32 {
                r3_slot(r3_prod(0), bufaddr(l_ha), bufaddr(l_hs), bufaddr(l_val));
            }
            l_eol();
        } else {
            l_eol();
        }
    }
    r3_close(r3_prod(0), 1);
    let e = r3_root(1, bufaddr(l_root));
    r3_stop(r3_prod(0));
    let ok = 0;
    if e == 0 && pf_cmp(bufaddr(l_root), bufaddr(l_want)) == 1 {
        ok = 1;
    }
    put('r');
    put('3');
    put(' ');
    put('r');
    put('o');
    put('o');
    put('t');
    put('=');
    i = 0;
    while i < 32 fuel 32 {
        let b = l_root[i];
        let hi = b >> 4;
        let lo = b & 15;
        if hi < 10 {
            put('0' + hi);
        } else {
            put('a' + hi - 10);
        }
        if lo < 10 {
            put('0' + lo);
        } else {
            put('a' + lo - 10);
        }
        i = i + 1;
    }
    put(' ');
    put('o');
    put('k');
    put('=');
    put_num(ok);
    put(10);
    flush();
    if ok == 1 {
        return 0;
    }
    return 1;
}
