// @ensures past a call that never returns: a return after a branch that
// only sometimes leaves is reached, so it still owes the clause.
// Expected: tl0c: error 130 line 12: @ensures(g == 7) not proven at this return
var g: u64;

@ensures(g == 7)
fn set7(c: u64) -> u64 {
    if c > 5 {
        if c > 9 {
            exit(9);
        }
        return 0;
    }
    g = 7;
    return 1;
}

fn main() -> u64 {
    g = syscall6(39, 0, 0, 0, 0, 0, 0);
    set7(syscall6(39, 1, 0, 0, 0, 0, 0));
    return 0;
}
