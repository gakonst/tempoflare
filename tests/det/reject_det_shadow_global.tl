// Without a local of its name, the global's address is still tainted: 204.
// Expected: tl0c: error 204 line 7
@deterministic;
var src: u64;
fn keep() -> u64 { src = arena_alloc(64); return 0; }
fn off(x: u64) -> u64 {
    return 8 * src + (x & 255);
}
fn main() -> u64 { keep(); return off(3) & 0; }
@legacy;
