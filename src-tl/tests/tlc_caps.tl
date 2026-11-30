// tlc_caps PROGRAM ARGS...: runs PROGRAM with ARGS (execve, the same stdin,
// stdout and stderr), for src-tl/tests/tlc_caps.run's runs of $B/tlc_caps:
// tlc built by scripts/test.sh with check.tl's capacity bounds lowered
// (CK_NT, CK_NREC, CK_KEYS, CK_KST, CK_ROWS) and prover.tl's (MAX_ROWS), so that small programs reach
// each limit diagnostic a real program's size does not.

var tc_av: [u8; 528];

fn main() -> ! {
    let n = argc();
    if n < 2 || n > 65 {
        exit(2);
    }
    let av = bufaddr(tc_av);
    let i = 1;
    while i < n fuel 64 {
        store64(av + (i - 1) * 8, sys_argv(i));
        i = i + 1;
    }
    store64(av + (n - 1) * 8, 0);
    sys_execve(av);
    exit(127);
    return 0;
}
