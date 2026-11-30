// @roots takes nothing or (report); any other argument is 60, like any
// malformed attribute.
// Expected: tl0c: error 60 line 4
@roots(full) fn rpc_dispatch(m: u64) -> u64 {
    return m;
}

fn main() -> u64 {
    return rpc_dispatch(0);
}
