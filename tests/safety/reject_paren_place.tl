// A parenthesized array as an assignment target: the checker finds stores
// to g[k] by its name, so (g)[k] = E would be a store it does not see.
// Expected: tl0c: error 36 line 7
var g: [u64; 4];

fn main() -> u64 {
    (g)[1] = 3;
    return g[1];
}
