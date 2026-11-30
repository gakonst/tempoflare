// expect: exit 0
// A caller keeps nine hot locals in rbx, r12-r15 and r8-r11 while it calls
// a function that uses no registers itself but makes syscalls (getpid via
// syscall6, which pops into r8-r10, and syscall, which clobbers r11). Every
// syscall site saves r8-r11, so the caller's values survive. The adc chain
// keeps its carry in r11 across the call too.
fn pid() -> u64 {
    return syscall6(39, 0, 0, 0, 0, 0, 0);
}

fn hot(n: u64) -> u64 {
    let a = 1;
    let b = 2;
    let c = 3;
    let d = 4;
    let e = 5;
    let f = 6;
    let g = 7;
    let h = 8;
    let i = 0;
    let p = pid();
    while i < n fuel 100 {
        a = wadd(a, b);
        b = wadd(b, c);
        c = wadd(c, d);
        d = wadd(d, e);
        e = wadd(e, f);
        f = wadd(f, g);
        g = wadd(g, h);
        h = wadd(h, 1);
        if pid() != p {
            return 99;
        }
        i = i + 1;
    }
    return wadd(wadd(wadd(a, b), wadd(c, d)), wadd(wadd(e, f), wadd(g, h)));
}

var gv: [u64; 8];
fn hot_ref(n: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        gv[k] = k + 1;
        k = k + 1;
    }
    let i = 0;
    while i < n fuel 100 {
        k = 0;
        while k < 7 fuel 7 {
            gv[k] = wadd(gv[k], gv[k + 1]);
            k = k + 1;
        }
        gv[7] = wadd(gv[7], 1);
        i = i + 1;
    }
    let s = 0;
    k = 0;
    while k < 8 fuel 8 {
        s = wadd(s, gv[k]);
        k = k + 1;
    }
    return s;
}

fn carry_across() -> u64 {
    let m = 18446744073709551615;
    let s0 = adc(m, 1, 0);
    pid();
    let s1 = adc(0, 0, carry());
    return s0 + s1;
}

fn main() -> u64 {
    if hot(60) != hot_ref(60) {
        return 1;
    }
    if carry_across() != 1 {
        return 2;
    }
    return 0;
}
@legacy;
