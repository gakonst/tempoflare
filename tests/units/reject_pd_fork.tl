// tl0c: error 118 line 32. #518's hole after ec878d8b: a death-signal
// token made before a fork, inherited by the child (fork(2) clears
// PR_SET_PDEATHSIG in the child), passed to its worker. PdArmed holds
// until a fork (tl0c/units.tl, "unit NAME = f until fork;"), so the child's
// read is 118; ok_pd_fork.tl arms after the fork.
unit PdArmed = pd_arm until fork;
var armed_by: u64;
var worked: u64;
fn pd_arm(pp: u64) -> PdArmed {
    armed_by = pp;
    return 1;
}
fn pd_fork() -> u64 {
    return syscall6(57, 0, 0, 0, 0, 0, 0);
}
fn worker(w: u64, a: PdArmed) -> u64 {
    worked = w + a;
    exit(0);
    return 0;
}
fn spawn(n: u64) -> u64 {
    let a = pd_arm(7);
    let me = 0;
    let s = 0;
    while s < n fuel 8 {
        let pid = pd_fork();
        if pid == 0 {
            me = s + 1;
        }
        s = s + 1;
    }
    return worker(me, a);
}
fn main() -> u64 {
    return spawn(0);
}
@legacy;
