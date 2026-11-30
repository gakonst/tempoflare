// A parameter or let shadows a global of its name: the global holds an
// arena address, but the local does not, so "8 * src" is no address
// arithmetic (204 before the shadowing rule).
@deterministic;
var src: u64;
fn keep() -> u64 { src = arena_alloc(64); return 0; }
fn off(src: u64) -> u64 { return 8 * (src & 255); }
fn off2(x: u64) -> u64 {
    let src = x & 255;
    return 8 * src;
}
fn main() -> u64 { keep(); return (off(3) + off2(4)) & 0; }
@legacy;
