// @ensures relating two globals (tl0c/ensures.tl): after "a = b;" a == b
// holds while neither is stored again or clobbered by a call, and an if
// condition "a == b" (an atom of its &&) gives a == b in its branch: a
// cache's generation matches the source's at every return.
var a: u64;
var b: u64;
var c: u64;

@ensures(a == b)
fn sync(x: u64) -> u64 {
    if a == b && x > 3 {
        return 1;
    }
    a = b;
    c = x;
    return 0;
}

@ensures(a == b when result == 0)
fn sync2(x: u64) -> u64 {
    if x > 3 {
        return 1;
    }
    a = b;
    return 0;
}

fn main() -> u64 {
    a = syscall6(39, 0, 0, 0, 0, 0, 0);
    b = syscall6(39, 1, 0, 0, 0, 0, 0);
    sync(syscall6(39, 2, 0, 0, 0, 0, 0));
    return sync2(syscall6(39, 3, 0, 0, 0, 0, 0));
}
