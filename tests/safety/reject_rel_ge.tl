// x >= y gives y <= x, not y < x, so lt(y, x) breaks lt's @pre when
// x = y. The rule mutation test (the relation from >= made strict)
// accepted this call.
@pre(p < q) fn lt(p: u64, q: u64) -> u64 {
    return p;
}

fn f(x: u64, y: u64) -> u64 {
    if x >= y {
        return lt(y, x);
    }
    return 0;
}

fn main() -> u64 {
    return f(1, 1);
}
