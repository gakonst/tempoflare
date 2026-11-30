// A module attribute @trusted("reason"); (anywhere at item level) trusts
// every function of its file, so the unproven index compiles. Runs: exit 0.
@trusted("test: a trusted module");

var a: [u64; 8];

fn main() -> u64 {
    let i = a[0] + 3;
    return a[i];
}
