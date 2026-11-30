// gen0 footprint fuzz (tests/gen0/fp.sh): a module's ops on random
// arguments and states over stub_fp.tl, against its footprints (P_fp with
// slots). The driver defines fz_call(op, a), fz_fp(op, a, out), fz_fpd(op)
// and fz_nops(). For an op whose footprint is complete (depth 0):
//   cover   every slot the op reads or writes is an entry's, and a slot it
//           writes has an entry marked written of class 2 or 3;
//   window  the op succeeds again from a state whose additive or read cell
//           with one window moved that way (up for a lower window, down for
//           an upper one; an additive cell with none, up), and then adds
//           the same amount to each additive slot and writes the same words
//           elsewhere;
// and for two such ops whose shared slots are additive in both or read in
// both:
//   commute when both orders succeed they end in the same state.
// A slot's class is the strongest of its entries' (cells packed in one
// word share it).

var fz_rs: u64;
var fz_a: [u8; 256];
var fz_b: [u8; 256];
var fz_fa: [u8; 6144];
var fz_fb: [u8; 6144];
var fz_na: u64;
var fz_nb: u64;
var fz_bad: u64;
var fz_ncov: u64;
var fz_nwin: u64;
var fz_ncom: u64;
var fz_nrun: u64;
var fz_t: [u8; 64];

fn fz_rand() -> u64 {
    let x = fz_rs;
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    fz_rs = x;
    return wmul(x, 2685821657736338717) >> 8;
}

// A small value: 0, an address of four, or up to 2^8, 2^16 or 2^32.
fn fz_val1() -> u64 {
    let r = fz_rand() % 10;
    if r == 0 {
        return 0;
    }
    if r <= 4 {
        return r;
    }
    if r <= 6 {
        return fz_rand() % 256;
    }
    if r == 7 {
        return fz_rand() % 65536;
    }
    return fz_rand() % 4294967296;
}

fn fz_args(a: u64) -> u64 {
    hd_zero(a, 256);
    let i = 0;
    while i < 8 fuel 8 {
        store64(a + 32 * i, fz_val1());
        i = i + 1;
    }
    return 0;
}

// Random words at the entries' slots (both footprints).
fn fz_fill(f: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 48 {
        let e = fz_ent(f + 128 * i + 32, f + 128 * i);
        let v = bufaddr(fz_val) + 32 * e;
        hd_zero(v, 32);
        let x = fz_val1();
        if fz_rand() % 3 == 0 {
            x = fz_rand() % 1000000;
        }
        let j = 0;
        while j < 8 fuel 8 {
            store8(v + 31 - j, (x >> (8 * j)) & 255);
            j = j + 1;
        }
        i = i + 1;
    }
    return 0;
}

// The strongest class of entries of f (n of them) at the slot of entry e
// (account and slot at p), 0 none; written: 4 added when one is marked so.
fn fz_cls(f: u64, n: u64, p: u64) -> u64 {
    let c = 0;
    let w = 0;
    let i = 0;
    while i < n fuel 48 {
        let q = f + 128 * i;
        if hd_eq(q, p, 32) == 1 && hd_eq(q + 32, p + 32, 20) == 1 {
            let fl = load64(q + 56);
            if (fl & 3) > c {
                c = fl & 3;
            }
            if (fl & 8) != 0 {
                w = 4;
            }
        }
        i = i + 1;
    }
    return c + w;
}

fn fz_fail(what: u64, op: u64, x: u64) -> u64 {
    put_num(what);
    put(32);
    put_num(op);
    put(32);
    put_num(x);
    put(10);
    flush();
    fz_bad = fz_bad + 1;
    return 0;
}

// Runs op at args a with the log on: its result.
fn fz_run(op: u64, a: u64) -> u64 {
    fz_nl = 0;
    fz_lov = 0;
    fz_nnrun();
    let b = arena_alloc(256);
    hd_copy(b, a, 256);
    return fz_call(op, b);
}

fn fz_nnrun() -> u64 {
    fz_nrun = fz_nrun + 1;
    return 0;
}

// cover: the logged accesses of op's run against its footprint f.
fn fz_cover(op: u64, f: u64, n: u64) -> u64 {
    if fz_lov != 0 {
        return fz_fail(1, op, fz_nl);
    }
    let i = 0;
    while i < fz_nl fuel 512 {
        let e = fz_le[i];
        let p = bufaddr(fz_t);
        hd_copy(p, bufaddr(fz_key) + 32 * e, 32);
        hd_copy(p + 32, bufaddr(fz_acc) + 20 * e, 20);
        let c = fz_cls(f, n, p);
        if (c & 3) == 0 {
            return fz_fail(2, op, i);
        }
        if fz_lw[i] == 1 && ((c & 3) < 2 || (c & 4) == 0) {
            return fz_fail(3, op, i);
        }
        i = i + 1;
    }
    fz_ncov = fz_ncov + 1;
    return 0;
}

// The 32-byte big-endian word d := x - y.
fn fz_sub(d: u64, x: u64, y: u64) -> u64 {
    let br = 0;
    let i = 0;
    while i < 32 fuel 32 {
        let k = 31 - i;
        let a = load8(x + k);
        let b = load8(y + k) + br;
        if a >= b {
            store8(d + k, a - b);
            br = 0;
        } else {
            store8(d + k, a + 256 - b);
            br = 1;
        }
        i = i + 1;
    }
    return 0;
}

// The word at v moved by 1 to 4 or up to 2^16: up (dir 4) or down (32,
// not below 0).
fn fz_move(v: u64, dir: u64) -> u64 {
    let d = 1 + fz_rand() % 65536;
    if fz_rand() % 2 == 0 {
        d = 1 + fz_rand() % 4;
    }
    let i = 0;
    let c = d;
    while i < 32 fuel 32 {
        let k = 31 - i;
        let x = load8(v + k);
        if dir == 4 {
            let s = x + (c & 255);
            store8(v + k, s & 255);
            c = (c >> 8) + (s >> 8);
        } else {
            let b = c & 255;
            if x >= b {
                store8(v + k, x - b);
                c = c >> 8;
            } else {
                store8(v + k, x + 256 - b);
                c = (c >> 8) + 1;
            }
        }
        i = i + 1;
    }
    if dir == 32 && c != 0 {
        hd_zero(v, 32);
    }
    return 0;
}

// window: op (args a, footprint f of n) succeeded from snapshot 0 into
// snapshot 1; each windowed entry in turn moved from snapshot 0.
fn fz_window(op: u64, a: u64, f: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 48 {
        let q = f + 128 * i;
        let fl = load64(q + 56);
        let dir = fl & 36;
        let c = fz_cls(f, n, q) & 3;
        if dir == 0 && c == 2 {
            // an additive cell no require reads: any value (up: no
            // underflow on states the invariants would not allow)
            dir = 4;
        }
        if (dir == 4 || dir == 32) && (c == 1 || c == 2) {
            fz_load(0);
            let e = fz_ent(q + 32, q);
            fz_move(bufaddr(fz_val) + 32 * e, dir);
            fz_save(2);
            let r = fz_run(op, a);
            if r != 0 {
                return fz_fail(4, op, i);
            }
            fz_save(3);
            // every entry's slot: additive moves as before, others end as before
            let j = 0;
            while j < n fuel 48 {
                let p = f + 128 * j;
                let cj = fz_cls(f, n, p) & 3;
                let s0 = fz_sget(0, p + 32, p);
                let tw = arena_alloc(64);
                hd_copy(tw, s0, 32);
                let s1 = fz_sget(1, p + 32, p);
                hd_copy(tw + 32, s1, 32);
                let d0 = arena_alloc(64);
                fz_sub(d0, tw + 32, tw);
                let s2 = fz_sget(2, p + 32, p);
                hd_copy(tw, s2, 32);
                let s3 = fz_sget(3, p + 32, p);
                hd_copy(tw + 32, s3, 32);
                fz_sub(d0 + 32, tw + 32, tw);
                if cj == 2 && hd_eq(d0, d0 + 32, 32) == 0 {
                    return fz_fail(5, op, j);
                }
                if cj == 3 && hd_eq(s1, s3, 32) == 0 {
                    return fz_fail(6, op, j);
                }
                if cj == 1 && hd_eq(s2, s3, 32) == 0 {
                    return fz_fail(7, op, j);
                }
                j = j + 1;
            }
            fz_nwin = fz_nwin + 1;
        }
        i = i + 1;
    }
    return 0;
}

// Whether the footprints commute but for additive slots: every slot both
// name is additive in both or read in both.
fn fz_indep() -> u64 {
    let i = 0;
    while i < fz_na fuel 48 {
        let p = bufaddr(fz_fa) + 128 * i;
        let ca = fz_cls(bufaddr(fz_fa), fz_na, p) & 3;
        let cb = fz_cls(bufaddr(fz_fb), fz_nb, p) & 3;
        if cb != 0 && (ca != cb || ca == 3) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// One trial: ops x and y on random arguments from a random state.
fn fz_trial() -> u64 {
    let n = fz_nops();
    let x = fz_rand() % n;
    let y = fz_rand() % n;
    fz_args(bufaddr(fz_a));
    fz_args(bufaddr(fz_b));
    fz_na = fz_fp(x, bufaddr(fz_a), bufaddr(fz_fa));
    fz_nb = fz_fp(y, bufaddr(fz_b), bufaddr(fz_fb));
    if fz_fpd(x) != 0 {
        return 0;
    }
    fz_n = 0;
    fz_fill(bufaddr(fz_fa), fz_na);
    fz_fill(bufaddr(fz_fb), fz_nb);
    fz_save(0);
    let rx = fz_run(x, bufaddr(fz_a));
    fz_cover(x, bufaddr(fz_fa), fz_na);
    fz_save(1);
    if rx == 0 {
        fz_window(x, bufaddr(fz_a), bufaddr(fz_fa), fz_na);
    }
    if fz_fpd(y) != 0 || fz_indep() == 0 {
        return 0;
    }
    // commute: x then y against y then x
    fz_load(0);
    let r1 = fz_run(x, bufaddr(fz_a));
    let r2 = fz_run(y, bufaddr(fz_b));
    fz_save(2);
    fz_load(0);
    let r3 = fz_run(y, bufaddr(fz_b));
    let r4 = fz_run(x, bufaddr(fz_a));
    fz_save(3);
    if r1 == 0 && r2 == 0 && r3 == 0 && r4 == 0 {
        if fz_same(2, 3) == 0 {
            return fz_fail(8, x, y);
        }
        fz_ncom = fz_ncom + 1;
    }
    return 0;
}

// n trials from seed s; prints "fz cover N window N commute N bad N".
fn fz_main(s: u64, n: u64) -> u64 {
    fz_rs = s | 1;
    let i = 0;
    while i < n && fz_bad < 8 fuel 4294967296 {
        fz_trial();
        i = i + 1;
    }
    put('f'); put('z'); put(' '); put('c'); put('o'); put('v'); put('e'); put('r'); put(' ');
    put_num(fz_ncov);
    put(' '); put('w'); put('i'); put('n'); put('d'); put('o'); put('w'); put(' ');
    put_num(fz_nwin);
    put(' '); put('c'); put('o'); put('m'); put('m'); put('u'); put('t'); put('e'); put(' ');
    put_num(fz_ncom);
    put(' '); put('b'); put('a'); put('d'); put(' ');
    put_num(fz_bad);
    put(10);
    flush();
    return fz_bad;
}

// Prints op o's footprint at args a: "op O d D: F F .." (each entry's flags
// but the word id, hex) for the golden file.
fn fz_hex(v: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        let d = (v >> (28 - 4 * i)) & 15;
        if d < 10 {
            put('0' + d);
        } else {
            put('a' + d - 10);
        }
        i = i + 1;
    }
    return 0;
}

fn fz_golden() -> u64 {
    let o = 0;
    while o < fz_nops() fuel 4096 {
        hd_zero(bufaddr(fz_a), 256);
        let n = fz_fp(o, bufaddr(fz_a), bufaddr(fz_fa));
        put('o'); put('p'); put(' ');
        put_num(o);
        put(' '); put('d'); put(' ');
        put_num(fz_fpd(o));
        put(':');
        let i = 0;
        while i < n fuel 48 {
            put(' ');
            fz_hex(load64(bufaddr(fz_fa) + 128 * i + 56) & 4294967295);
            i = i + 1;
        }
        put(10);
        o = o + 1;
    }
    flush();
    return 0;
}
// The NUL-terminated decimal at p.
fn fz_num(p: u64) -> u64 {
    let v = 0;
    let i = 0;
    while load8(p + i) >= '0' && load8(p + i) <= '9' fuel 20 {
        v = wmul(v, 10) + load8(p + i) - '0';
        i = i + 1;
    }
    return v;
}

// "g": the golden flags; "f SEED N": N fuzz trials (exit 1 on a failure).
@nondeterministic("the test mode and seed come from argv") fn fz_drive() -> u64 {
    if argc() >= 2 && load8(sys_argv(1)) == 'g' {
        return fz_golden();
    }
    let s = 1;
    let n = 20000;
    if argc() >= 4 {
        s = fz_num(sys_argv(2));
        n = fz_num(sys_argv(3));
    }
    if fz_main(s, n) != 0 {
        exit(1);
    }
    return 0;
}
@legacy;
