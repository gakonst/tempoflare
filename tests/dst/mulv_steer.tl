// Steering from require b > a set the u64 parameter a from the u128 b,
// past 64 bits, so the product a * b (proved to fit from the types)
// overflowed in the interpreter and trapped the DST in mode 0.
ledger mulv_steer;

const C2: u256 = 5;

op o0(p: address, q: address, a: u64, b: u128, c: u256) {
    let v0 = a * b;
    require b > a else E5;
}
