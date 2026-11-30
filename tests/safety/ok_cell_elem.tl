// A nonce cell kept in an array global, named by @cell(nonce, nn) on its
// setter: the name in the attribute takes no address (tl0c/ensures.tl
// es_inmod), so the setter's and the reader's g[x] clauses still prove
// from cell facts. Before this, the @cell mention turned nn's cell facts
// off and both clauses were 130.
// Runs: exit 0
const NN = 16;
@cell(nonce) var nn: [u64; NN];

@cell(nonce, nn) @pre(i < NN) @ensures(nn[i] == n && result == 0) @modifies(nn)
fn set_nonce(i: u64, n: u64) -> u64 {
    nn[i] = n;
    return 0;
}

@pre(i < NN) @ensures(result == nn[i] && nn[i] == old(nn[i])) @modifies()
fn nonce_of(i: u64) -> u64 {
    return nn[i];
}

@unspecced("test driver: sets one nonce and reads it back")
fn main() -> u64 {
    set_nonce(3, 9);
    if nonce_of(3) != 9 {
        return 1;
    }
    return 0;
}
