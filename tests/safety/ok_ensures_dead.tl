// @ensures past a call that never returns (tl0c/ensures.tl): a return
// after exit(..) or a call of a function declared -> ! on the same path
// is not reached, so it owes no clause ("rt_fatal(99); return 0;").
var g: u64;

fn die(code: u64) -> ! {
    exit(code);
    return 0;
}

@ensures(g == 7 && result == 1)
fn set7(c: u64) -> u64 {
    if c > 5 {
        die(9); return 0;
    }
    if c > 4 {
        exit(8); return 2;
    }
    g = 7;
    return 1;
}

fn main() -> u64 {
    g = syscall6(39, 0, 0, 0, 0, 0, 0);
    return set7(syscall6(39, 1, 0, 0, 0, 0, 0)) - 1;
}
