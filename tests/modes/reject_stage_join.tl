// tl0c: error 156 line 15.
// A call with no declared result stage carries its arguments' stages: a
// transaction-stage value through an unstaged helper is still one (156).
@stage(tx) var tok: u64;

fn pass(x: u64) -> u64 {
    return x + 1;
}

@stage(k: chain) fn need(k: u64) -> u64 {
    return k;
}

fn main() -> u64 {
    return need(pass(tok));
}
@legacy;
