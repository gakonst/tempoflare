// @ensures relating two globals: a call that stores b after "a = b;"
// ends a == b, and a condition with || gives nothing.
// Expected: tl0c: error 130 line 15: @ensures(a == b) not proven at this return
var a: u64;
var b: u64;

fn touch() -> u64 {
    b = 5;
    return 0;
}

@ensures(a == b)
fn sync(x: u64) -> u64 {
    if a == b || x > 3 {
        return 1;
    }
    a = b;
    touch();
    return 0;
}

fn main() -> u64 {
    a = syscall6(39, 0, 0, 0, 0, 0, 0);
    b = syscall6(39, 1, 0, 0, 0, 0, 0);
    return sync(syscall6(39, 2, 0, 0, 0, 0, 0));
}
