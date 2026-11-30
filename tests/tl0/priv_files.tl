// expect: exit 176
// File-private items (tl0c/scope.tl): this test holds three files split by
// the ASCII file separator byte (0x1c) that scripts/build0.sh puts between
// files. Files A and B each have a priv helper; C has a public helper, a
// public N and a global named priv (priv is a contextual word).
priv var buf: [u8; 4];
priv fn helper() -> u64 {
    return 1;
}
fn a_get() -> u64 {
    buf[0] = 5;
    return helper() + buf[0];
}
@legacy;

priv fn helper() -> u64 {
    return 10;
}
priv const N = 3;
fn b_get() -> u64 {
    let helper_v = helper();
    return helper_v + N;
}
// A field named like a priv item stays a field.
struct Q { helper: u64, N: u64, }
priv var q: Q;
fn b_q() -> u64 {
    q.helper = 4;
    q.N = 3;
    return q.helper + q.N;
}
@legacy;

fn helper() -> u64 {
    return 100;
}
const N = 50;
var priv: u64;
fn main() -> u64 {
    let priv_l = 0;
    priv = priv_l;
    return a_get() + b_get() + b_q() + helper() + N + priv;
}
@legacy;
