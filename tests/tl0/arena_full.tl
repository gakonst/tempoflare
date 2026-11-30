// expect: exit 1
fn main() -> u64 { let a = arena_alloc(17179869184); store8(a + 17179869183, 1); return load8(a + 17179869183); }
@legacy;
