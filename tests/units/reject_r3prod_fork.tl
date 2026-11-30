// tl0c: error 118 line 34. The hazard of store/r3.tl's one producer
// (docs/engine/r3.md "One producer"): a forked child of the process that
// started r3 inherited its producer state and published into r3's rings.
// R3Prod holds until a fork (unit R3Prod = r3_prod until fork), so a token
// made before the fork and read in the child is 118; ok_r3prod_fork.tl
// makes it after the fork, where r3_prod's handle check halts the child.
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
fn child(p: R3Prod) -> u64 {
    r3_slot(p, 1);
    exit(0);
    return 0;
}
fn stream(n: u64) -> u64 {
    let p = r3_prod(1);
    r3_slot(p, n);
    let pid = r3_fork();
    if pid == 0 {
        // the forked child streams with the parent's token
        r3_slot(p, 2);
        return child(p);
    }
    r3_slot(p, n);
    return 0;
}
fn main() -> u64 {
    handle = 1;
    return stream(0);
}
@legacy;
