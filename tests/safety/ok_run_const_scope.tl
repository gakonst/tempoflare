// A @run function may pass a const syscall number (getpid, 39) between
// blocks whose lets bind other names: a let may not name a const (117).
// Runs: exit 7.
var acc: u64;
const KN = 39;

@run fn tick(a: u64) -> u64 {
    acc = 0;
    if a > 3 {
        let kn = 12;
        if a > 5 {
            acc = kn;
        }
    }
    acc = acc ^ syscall6(KN, 0, 0, 0, 0, 0, 0);
    while acc > 0 fuel 1 {
        let kn = 5;
        acc = kn;
        break;
    }
    acc = acc ^ syscall6(KN, 0, 0, 0, 0, 0, 0);
    return a;
}

fn main() -> u64 {
    let i = 0;
    let r = 0;
    while i < 8 fuel 8 {
        r = tick(i);
        i = i + 1;
    }
    return r;
}
// getpid is a typed syscall (no raw site); @run applies either way.
@legacy;
