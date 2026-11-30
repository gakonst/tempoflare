// Fixed shape of reject_pd_fork.tl: each process makes its PdArmed after
// its last fork (the child arms itself, and so does the parent past the
// loop), and a child arming right after its fork passes its own.
// Runs: exit 0.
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
    return 0;
}
fn spawn(n: u64) -> u64 {
    let me = 0;
    let s = 0;
    while s < n fuel 8 {
        let pid = pd_fork();
        if pid == 0 {
            let c = pd_arm(7);
            return worker(s + 1, c);
        }
        s = s + 1;
    }
    let a = pd_arm(7);
    return worker(me, a);
}
fn main() -> u64 {
    return spawn(0);
}
@legacy;
