// tl0c: error 184: an attribute is #[name], #[name(..)], #![name] or
// #![name(..)] (here a word follows the name).
#[total extra] fn f() -> u64 {
    return 0;
}
fn main() -> u64 {
    return f();
}
@legacy;
