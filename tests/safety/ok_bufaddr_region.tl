// bufaddr(g) of a global array is a region of g's bytes, as g itself, so a
// raw access through it proves for an offset below g's size. check0
// reports unproven 0 for main's accesses.
// Runs: exit 0.
var bbuf: [u8; 64];
fn main() -> u64 {
    let p = bufaddr(bbuf);
    store8(p + 63, 1);
    if load8(p + 63) != 1 {
        return 1;
    }
    return 0;
}
@legacy;
