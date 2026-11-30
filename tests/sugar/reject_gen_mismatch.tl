// tl0c: error 184: T<'G> needs T to be a unit of generation G (here
// AEnt belongs to 'A, not 'B).
gen 'A ends by a_end protects a_n;
gen 'B ends by b_end protects b_n;
unit AEnt<'A>;
var a_n: u64;
var b_n: u64;
fn a_end() -> u64 {
    a_n = 0;
    return 0;
}
fn b_end() -> u64 {
    b_n = 0;
    return 0;
}
fn get() -> AEnt<'B> {
    return 1;
}
fn main() -> u64 {
    get();
    return 0;
}
@legacy;
