// Fixed shape of reject_r3prod_fork.tl: the parent makes a new token after
// its fork, and the child makes its own (r3_prod: in the real tree the
// handle is a MADV_WIPEONFORK word, 0 in every child, so the child halts
// there before it writes anything; here handle is plain memory).
// Runs: exit 0.
unit R3Prod = r3_prod until fork;
var handle: u64;
var head: u64;
fn r3_prod(site: u64) -> R3Prod {
    if handle != 1 {
        exit(100);
    }
    return 1;
}
fn r3_fork() -> u64 {
    return syscall6(57, 0, 0, 0, 0, 0, 0);
}
fn r3_slot(p: R3Prod, v: u64) -> u64 {
    head = head + v;
    return 0;
}
fn stream(n: u64, kids: u64) -> u64 {
    let p = r3_prod(1);
    r3_slot(p, n);
    let s = 0;
    while s < kids fuel 8 {
        let pid = r3_fork();
        if pid == 0 {
            handle = 0;
            let c = r3_prod(2);
            r3_slot(c, 2);
            exit(0);
        }
        s = s + 1;
    }
    let q = r3_prod(1);
    r3_slot(q, n);
    return 0;
}
fn main() -> u64 {
    handle = 1;
    return stream(0, 0);
}
@legacy;
