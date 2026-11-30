// Differential driver for src-tl/prover.tl (built from rt.tl u256.tl num.tl
// prover.tl drivers/prover.tl). Reads whitespace-separated queries on stdin
// and prints 1 or 0 per query; tests/selfhost_prover.rs prints the same from
// tempolang::prover.
//
//   query := "i" R row*R          infeasible(rows)
//          | "g" R row*R row      prove_nonneg(facts, goal)
//   row   := nz value (var value)*nz     constant, then nonzero coefficients
//   value := k l0 .. l(k-1)       I512 limbs, sign-extended from limb k-1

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

@pre(s < W_SLOTS) fn get_value(s: u64) -> u64 {
    let k = get_num();
    if k > 8 {
        exit(5);
    }
    let i = 0;
    while i < k fuel 8 {
        w[s * 8 + i] = get_num();
        i = i + 1;
    }
    let fill = 0;
    if k > 0 && (w[s * 8 + k - 1] >> 63) {
        fill = U64_MAX;
    }
    while i < 8 fuel 8 {
        w[s * 8 + i] = fill;
        i = i + 1;
    }
    return 0;
}

@pre(b <= P_ROW) fn get_row(b: u64) -> u64 {
    p_zero_row(b);
    let nz = get_num();
    if nz > MAX_VARS {
        exit(6);
    }
    get_value(b);
    let j = 0;
    while j < nz fuel MAX_VARS {
        let v = get_num();
        if v >= MAX_VARS {
            exit(6);
        }
        get_value(b + 1 + v);
        j = j + 1;
    }
    return 0;
}

fn get_rows(n: u64) -> u64 {
    if n > MAX_ROWS {
        exit(7);
    }
    let r = 0;
    while r < n fuel MAX_ROWS {
        get_row(p_row(0, r));
        r = r + 1;
    }
    return 0;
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
        let n = get_num();
        let res = 0;
        if op == 'i' {
            get_rows(n);
            res = infeasible(n);
        } else if op == 'g' {
            if n >= MAX_ROWS {
                exit(7);
            }
            get_rows(n + 1);
            res = prove_nonneg(n);
        } else {
            flush();
            exit(4);
        }
        put_num(res);
        put('\n');
    }
    flush();
    return 0;
}
