// MulV of a u64 and a u128 parameter: the checker proves the product fits
// from the parameter types, so every DST generator mode must draw
// arguments inside them (a u128 cut to 128 bits, a u64 from the pool's
// 64-bit entries); a wider draw made the interpreter's product overflow
// and trapped the DST in modes 1 to 4.
ledger mulv_typed;

state s0: u256;
state n: map[address] u128;

op mul(a: u64, b: u128) {
    let v = a * b;
    s0 = v;
}

op scale(p: address, b: u128, a: u64) {
    require a * b >= n[p] else Small;
    n[p] = b;
}
