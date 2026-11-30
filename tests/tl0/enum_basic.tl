// expect: exit 42
// Enums (src-tl/tl0c/enum.tl): variants, default and explicit values,
// count, names, enum-indexed tables, casts, typed parameters, returns and
// lets, and match with or-patterns, _ and a scrutinee evaluated once.
enum Halt { None "", Revert "Revert", Oog "OutOfGas", Jump "InvalidJump", Under "StackUnderflow", }
priv enum Kind { A, B = 7, C, }
var g: Halt;
var calls: u64;
var msgs: [u8; Halt] = {
    Halt.Under => "stack underflow",
    Halt.None => "",
    Halt.Jump => "invalid jump destination",
    Halt.Revert => "execution reverted",
    Halt.Oog => "out of gas",
};
// The length of entry k of a '|' table.
fn nth_len(t: u64, k: u64) -> u64 {
    let p = 0;
    let i = 0;
    while i < k fuel 32 {
        while load8(t + p) != '|' fuel 64 {
            p = p + 1;
        }
        p = p + 1;
        i = i + 1;
    }
    let n = 0;
    while load8(t + p + n) != '|' fuel 64 {
        n = n + 1;
    }
    return n;
}
fn pick(x: u64) -> Halt {
    if x == 0 {
        return Halt.Jump;
    }
    return Halt(x);
}
fn next(h: Halt) -> Halt {
    calls = calls + 1;
    return h;
}
fn code(h: Halt) -> u64 {
    match h {
        Halt.None => { return 10; }
        Halt.Revert | Halt.Oog => { return 11; }
        Halt.Jump => { return 12; }
        Halt.Under => { return 13; }
    }
    return 0;
}
fn kc(k: Kind) -> u64 {
    match k {
        Kind.A => { return 1; }
        _ => { return k; }
    }
    return 0;
}
fn main() -> u64 {
    g = pick(0);
    if code(g) != 12 { return 1; }
    if nth_len(bufaddr(Halt.names), Halt.Jump) != 11 { return 2; }
    if nth_len(bufaddr(msgs), Halt.Jump) != 24 { return 3; }
    if nth_len(bufaddr(msgs), Halt.None) != 0 { return 4; }
    if kc(Kind.C) != 8 { return 5; }
    if Kind.count != 3 || Halt.count != 5 { return 6; }
    if code(pick(4)) != 13 { return 7; }
    let r = 0;
    match next(Halt.Oog) {
        Halt.Oog => { r = 1; }
        _ => { r = 2; }
    }
    if r != 1 || calls != 1 { return 8; }
    let h = Halt.Revert;
    h = Halt.Under;
    if h != Halt.Under { return 9; }
    return 42;
}
@legacy;
