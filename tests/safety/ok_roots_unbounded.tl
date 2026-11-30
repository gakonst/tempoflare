// @roots(report) with a root whose cost is unbounded (it recurses):
// check0 lists it as 78 and does not count it as finite on its roots
// line (finite 0), since no bound could be written for it. The rule
// mutation test (cost <= SF_INF counted as finite) printed finite 1; the
// regression suite did not notice.
// Runs: exit 0
// Expected: build0 ok; check0 exit 1 with violation 78 line 8
fn m_walk(d: u64) -> u64 {
    if d == 0 {
        return 0;
    }
    return m_walk(d - 1);
}

@roots(report) fn rpc_dispatch(m: u64, a: u64) -> u64 {
    if m == 1 {
        return m_walk(a);
    }
    return 0;
}

fn main() -> u64 {
    return rpc_dispatch(1, 2);
}
@legacy;
