// Differential driver for src-tl/num.tl (built from rt.tl u256.tl num.tl
// drivers/num.tl). Reads one query per line on stdin and prints one line per
// query; tests/selfhost_num.rs prints the same from tempolang::num.
//
//   p TEXT            U256::parse(TEXT): "none", or limbs l0..l3 and decimal
//   u a0..a3 b0..b3   U256: a+b limbs and carry, a-b limbs and borrow,
//                     cmp (0 1 2), decimal a
//   i a0..a7 b0..b7 k I512: checked a+b, a-b, -a, a*b ("none" or limbs),
//                     cmp, a.div_floor_u64(k), to_i128 ("none" or lo hi),
//                     abs_u256, is_neg is_zero is_pos, decimal a

var pos: u64;

fn skip_ws() -> u64 {
    let q = pos;
    while q < len && (at(q) == ' ' || at(q) == '\n') fuel MAX_SRC {
        q = q + 1;
    }
    pos = q;
    return 0;
}

fn get_num() -> u64 {
    skip_ws();
    let v = 0;
    let n = 0;
    while n < 21 && pos < len && src[pos] >= '0' && src[pos] <= '9' fuel 21 {
        v = wadd(wmul(v, 10), wsub(at(pos), '0'));
        pos = pos + 1;
        n = n + 1;
    }
    return v;
}

fn sp() -> u64 {
    return put(' ');
}

@total fn put_none() -> u64 {
    put('n');
    put('o');
    put('n');
    return put('e');
}

fn put_ulimbs(a: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        if i > 0 {
            sp();
        }
        put_num(limb[a * 4 + i]);
        i = i + 1;
    }
    return 0;
}

fn put_ilimbs(a: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        if i > 0 {
            sp();
        }
        put_num(w[a * 8 + i]);
        i = i + 1;
    }
    return 0;
}

// A checked result: "none" on overflow, else the limbs.
fn put_checked(ovf: u64, d: u64) -> u64 {
    if ovf {
        return put_none();
    }
    return put_ilimbs(d);
}

fn q_parse() -> u64 {
    skip_ws();
    let s = pos;
    let q = pos;
    while q < len && at(q) != '\n' fuel MAX_SRC {
        q = q + 1;
    }
    pos = q;
    if u_parse(0, s, pos) {
        put_ulimbs(0);
        sp();
        u_put_dec(0);
    } else {
        put_none();
    }
    return put('\n');
}

fn q_u256() -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        limb[i] = get_num();
        i = i + 1;
    }
    let c = u_add(2, 0, 1);
    put_ulimbs(2);
    sp();
    put_num(c);
    sp();
    c = u_sub(2, 0, 1);
    put_ulimbs(2);
    sp();
    put_num(c);
    sp();
    put_num(u_cmp(0, 1));
    sp();
    u_put_dec(0);
    return put('\n');
}

fn q_i512() -> u64 {
    let i = 0;
    while i < 16 fuel 16 {
        w[i] = get_num();
        i = i + 1;
    }
    let k = get_num();
    put_checked(i_add(2, 0, 1), 2);
    sp();
    put_checked(i_sub(2, 0, 1), 2);
    sp();
    put_checked(i_neg(2, 0), 2);
    sp();
    put_checked(i_mul(2, 0, 1), 2);
    sp();
    put_num(i_cmp(0, 1));
    sp();
    i_div_floor(2, 0, k);
    put_ilimbs(2);
    sp();
    if i_fits128(0) {
        put_num(w[0]);
        sp();
        put_num(w[1]);
    } else {
        put_none();
    }
    sp();
    if i_abs_u256(0, 0) {
        put_ulimbs(0);
    } else {
        put_none();
    }
    sp();
    put_num(i_is_neg(0));
    sp();
    put_num(i_is_zero(0));
    sp();
    put_num(i_is_pos(0));
    sp();
    i_put_dec(0);
    return put('\n');
}

fn main() -> u64 {
    read_all();
    let it = 0;
    while it < MAX_SRC fuel MAX_SRC {
        it = it + 1;
        skip_ws();
        if pos >= len {
            break;
        }
        let op = src[pos];
        pos = pos + 1;
        if op == 'p' {
            q_parse();
        } else if op == 'u' {
            q_u256();
        } else if op == 'i' {
            q_i512();
        } else {
            flush();
            exit(4);
        }
    }
    flush();
    return 0;
}
