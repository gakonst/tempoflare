// expect: error error 136
// A function whose last statement halts but which returns from inside its
// loop does return: put's arm returns 0 when walk finds the slot. Taking it
// as never returning (its body's last statement leaves) dropped every path
// through put, so apply's bound was 7 instructions and its budget of 100
// held; walk's loop (64 trips of heavy) is on a returning path, so apply is
// far over it: 136.
@total fn heavy(x: u64) -> u64 {
    let i = 0;
    let s = x;
    while i < 64 fuel 64 {
        i = i + 1;
        s = wadd(s, i * 3);
    }
    return s;
}

fn halt(code: u64) -> ! {
    exit(code);
    return 0;
}

fn walk(k: u64, it: u64) -> u64 {
    return wadd(heavy(k), it) & 1;
}

fn put(k: u64) -> u64 {
    let it = 0;
    while it < 70 fuel 70 {
        if walk(k, it) == 0 {
            return 0;
        }
        it = it + 1;
    }
    return halt(77);
}

fn del(k: u64) -> u64 {
    if k > 100 {
        return 0;
    }
    return halt(78);
}

@insns(100)
fn apply(k: u64) -> u64 {
    if k == 0 {
        del(k);
    } else {
        put(k);
    }
    return k + 1;
}

fn main() -> u64 {
    return apply(3) & 255;
}
