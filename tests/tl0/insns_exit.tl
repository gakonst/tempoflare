// expect: exit 87
// An if arm that ends in return, break or continue leaves: tl0c/cost.tl
// counts its path once, to where it goes, not as if it fell through into
// the code after the if (or, in a loop, on every trip). A loop is m trips
// around (through the body's end, or a continue and the head's condition),
// or m - 1 and then one that breaks or returns; a return in an inlined body
// ends that body. Each budget here is below what counting the leaving arm
// as a fall-through gives and at or above the longest path. Single-stepped
// on the worst inputs main passes (user instructions of one call, entry to
// ret): probe 663, brk 666, early 538, cont 8,565, nested 1,353, chain
// 1,194, mixed 8,647, the static bounds exactly; inl 1,297 under its bound
// 8,549 (find8's arm runs on 2 of 16 trips, which the bound cannot see).
@total fn heavy(x: u64) -> u64 {
    let i = 0;
    let s = x;
    while i < 64 fuel 64 {
        i = i + 1;
        s = wadd(s, i * 3);
    }
    return s;
}

// The arm that finds it returns: heavy once, after at most 15 misses.
@insns(1000)
fn probe(k: u64) -> u64 {
    let z: u64 = 0;
    let p = 0;
    while p < 16 fuel 16 {
        if ((k ^ p) & 15) == 15 {
            return wadd(heavy(p), z);
        }
        p = p + 1;
    }
    return z;
}

// The same with break: the arm that breaks runs once.
@insns(1000)
fn brk(k: u64) -> u64 {
    let z: u64 = 0;
    let p = 0;
    let r = z;
    while p < 16 fuel 16 {
        if ((k ^ p) & 15) == 15 {
            r = heavy(p);
            break;
        }
        p = p + 1;
    }
    return r;
}

// A returning arm is not added to the return after the if.
@insns(800)
fn early(k: u64) -> u64 {
    let z: u64 = 0;
    if k == 3 {
        return heavy(k);
    }
    return wadd(heavy(k + 1), z);
}

// The body always leaves: by continue (around again, through the head's
// condition) or by return. Every trip can take the continue.
@insns(12720)
fn cont(k: u64) -> u64 {
    let z: u64 = 0;
    let p = 0;
    let s = z;
    while p < 16 fuel 16 {
        p = p + 1;
        if ((k >> p) & 1) == 1 {
            s = wadd(s, heavy(p));
            continue;
        }
        return wadd(s, 7);
    }
    return s;
}

// A return in the inner loop leaves both: heavy once.
@insns(1800)
fn nested(k: u64) -> u64 {
    let z: u64 = 0;
    let i = 0;
    let s = z;
    while i < 8 fuel 8 {
        let j = 0;
        while j < 8 fuel 8 {
            if i * 8 + j == k {
                return wadd(s, heavy(j));
            }
            s = wadd(s, j);
            j = j + 1;
        }
        i = i + 1;
    }
    return s;
}

// Every arm of the else if chain leaves.
@insns(1800)
fn chain(k: u64) -> u64 {
    let z: u64 = 0;
    let p = 0;
    while p < 8 fuel 8 {
        let b = (k >> (p * 2)) & 3;
        if b == 1 {
            return heavy(p);
        } else if b == 2 {
            return wadd(heavy(p), heavy(p + 1));
        } else if b == 3 {
            break;
        }
        p = p + 1;
    }
    return z;
}

// Inlined into inl's loop: its return ends the inlined body, so its arm
// counts on every trip.
@total fn find8(k: u64, p: u64) -> u64 {
    if ((k ^ p) & 7) == 0 {
        return heavy(p);
    }
    return 0;
}

fn inl(k: u64) -> u64 {
    let z: u64 = 0;
    let p = 0;
    let s = z;
    while p < 16 fuel 16 {
        s = wadd(s, find8(k, p));
        p = p + 1;
    }
    return s;
}

// A continue inside an arm that otherwise returns still goes around.
@insns(12800)
fn mixed(k: u64) -> u64 {
    let z: u64 = 0;
    let p = 0;
    let s = z;
    while p < 16 fuel 16 {
        p = p + 1;
        if ((k >> p) & 1) == 1 {
            if ((k >> 20) & 1) == 1 {
                s = wadd(s, heavy(p));
                continue;
            }
            return s;
        }
        s = wadd(s, 1);
    }
    return s;
}

fn main() -> u64 {
    let a = probe(0) ^ probe(2);
    let b = brk(0) ^ brk(9);
    let c = early(3) ^ early(4);
    let d = cont(131070) ^ cont(6);
    let e = nested(63) ^ nested(9);
    let f = chain(32768) ^ chain(1);
    let g = inl(0) ^ inl(1);
    let h = mixed(1179646) ^ mixed(6);
    return (a ^ b ^ c ^ d ^ e ^ f ^ g ^ h) & 255;
}
