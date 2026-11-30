// expect: exit 0
// expect: stdout "ok"
// adc / sbb chains over 4 limbs with carry() as the carry-in, the carry
// register kept across a write syscall and a call, and its value read as a
// whole register (it only ever holds 0 or 1).
var msg: [u8; 2];
fn id(x: u64) -> u64 { return x; }
fn main() -> u64 {
    let m = 0xffffffffffffffff;
    let r0 = adc(m, 1, 0);
    let r1 = adc(m, 0, carry());
    let r2 = adc(m, 0, carry());
    let r3 = adc(5, 0, carry());
    if r0 != 0 || r1 != 0 || r2 != 0 || r3 != 6 || carry() != 0 { return 1; }
    let s0 = sbb(0, 1, 0);
    let s1 = sbb(0, 0, carry());
    msg[0] = 111;
    msg[1] = 107;
    write(1, msg, 0, 2);
    let s2 = sbb(0, 0, carry());
    let k7 = id(7);
    let s3 = sbb(9, 0, carry());
    if s0 != m || s1 != m || s2 != m || s3 != 8 || k7 != 7 || carry() != 0 { return 2; }
    let c = 0;
    let x = adc(m, m, 1);
    c = carry();
    if x != m || c != 1 || carry() + 1 != 2 || (carry() >> 1) != 0 { return 3; }
    let y = sbb(1, 1, carry());
    if y != m || carry() != 1 || carry() * 3 != 3 { return 4; }
    let z = adc(1, 1, carry());
    if z != 3 || carry() != 0 { return 5; }
    return 0;
}
@legacy;
