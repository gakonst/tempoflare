// cttaint must flag each marked line here and nothing else (the secret
// comes from tb_load's declared parameter and reaches every function
// through tb_key); tests/crypto/ctlint/cttbad.expected is ctx86's exact
// output. tb_guard (a halting check), tb_decl (a published verdict) and
// tb_ok (public data) are clean.
var tb_key: [u8; 32];
var tb_tab: [u8; 128];

// ct-secret: k
@span(k, 32)
fn tb_load(k: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        tb_key[i] = load8(k + i);
        i = i + 1;
    }
    return 0;
}

fn tb_branch() -> u64 {
    // branch
    if tb_key[0] == 1 {
        return 1;
    }
    return 0;
}

fn tb_loop() -> u64 {
    let i = 0;
    // loop
    while i < tb_key[1] fuel 256 {
        i = i + 1;
    }
    return i;
}

fn tb_index() -> u64 {
    // index
    return tb_tab[tb_key[2] & 15];
}

fn tb_div() -> u64 {
    // div
    return 1000 / (tb_key[3] | 1);
}

@trusted("planted: a raw load at a secret address")
fn tb_addr() -> u64 {
    let p = bufaddr(tb_tab);
    let o = tb_key[4] & 120;
    // addr
    return load64(p + o);
}

@trusted("planted: a raw syscall")
fn tb_call() -> u64 {
    // call
    return syscall6(39, tb_key[5], 0, 0, 0, 0, 0);
}

// ct-public: n
fn tb_pub(n: u64) -> u64 {
    return n + 1;
}

fn tb_pubarg() -> u64 {
    // pubarg
    return tb_pub(tb_key[6]);
}

// ct-public-fn: planted (it must see no secret)
fn tb_pubfn(x: u64) -> u64 {
    if x == 0 {
        return 1;
    }
    return 0;
}

fn tb_pubfn_caller() -> u64 {
    return tb_pubfn(tb_key[7]);
}

fn tb_andand() -> u64 {
    // branch (&& in a value)
    let a = tb_key[8] == 0 && tb_key[9] == 0;
    return a;
}

fn tb_guard() -> u64 {
    if tb_key[10] > 255 {
        rt_fatal(70);
    }
    return 0;
}

fn tb_decl() -> u64 {
    // ct-declassify: a verdict the caller publishes
    let v = tb_key[11] | tb_key[12];
    if v == 0 {
        return 1;
    }
    return 0;
}

fn tb_ok(n: u64) -> u64 {
    if n == 3 {
        return tb_tab[n];
    }
    return 0;
}

// A memoised function (gens.tl gn_emit_memo): its entry compares the
// argument with the memo's before the body runs. The body is clean (its if
// is on public state), but the memo's hit test branches on the secret
// argument: no if, loop, && or || of the source makes those jumps, so
// cttaint sees none and ctx86 rejects them (no cost event names their
// targets).
gen Tb ends by tb_reset grows by tb_grow protects tb_n;
unit TbEnt@Tb;
var tb_n: u64;

fn tb_reset() -> u64 {
    tb_n = 0;
    return 0;
}

fn tb_grow() -> u64 {
    tb_n = wadd(tb_n, 1);
    return 0;
}

@pure_in(Tb) @stage(k: chain) fn tb_memo(k: u64) -> TbEnt {
    if tb_n > 3 {
        return 1;
    }
    return k | 1;
}

fn main() -> u64 {
    tb_load(bufaddr(tb_tab));
    tb_grow();
    let m = tb_memo(tb_key[13]);
    return tb_branch() + tb_loop() + tb_index() + tb_div() + tb_addr() + tb_call() + tb_pubarg() + tb_pubfn_caller() + tb_andand() + tb_guard() + tb_decl() + tb_ok(3) + m;
}
