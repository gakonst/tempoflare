// tl0c: error 60 line 4.
// Only @untrusted (or @range, @capacity, @keyed, @stage, @cache) may stand
// alone before a var: a function attribute there is 60, as before.
@modifies_assumed("test") var t_v: u64;

fn main() -> u64 {
    return t_v;
}
