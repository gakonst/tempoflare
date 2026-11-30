// @insns cycle estimates of the wide memory forms (gen.tl t0_vop): each
// VEX form is priced by its own uops.info ZEN4 value (tl0c/target_zen4.tl
// tz_f_cost, through tl0c/cost.tl ic_icost), not one vector class: a
// vmovdqu ymm load 0.5 cycle, a store 1, vptest 1, vpxor and vpor 0.25 (a
// load more with a memory source), the xmm forms below 32 bytes the same.
// Instruction counts are the decoder's, as for every other form. many's
// six bases are kept in registers, r8-r15 among them (the three-byte VEX
// prefix, c4 c1).
// Runs: exit 0.
@insns(40) @span(d, 64, s, 64) fn cp64(d: u64, s: u64) -> u64 { vcopy(d, s, 64); return 0; }
@insns(40) @span(d, 100, s, 100) fn cp100(d: u64, s: u64) -> u64 { vcopy(d, s, 100); return 0; }
@insns(40) @span(d, 24, s, 24) fn cp24(d: u64, s: u64) -> u64 { vcopy(d, s, 24); return 0; }
@insns(40) @span(d, 64) fn z64(d: u64) -> u64 { vzero(d, 64); return 0; }
@insns(40) @span(d, 16) fn z16(d: u64) -> u64 { vzero(d, 16); return 0; }
@insns(40) @span(a, 64) fn iz64(a: u64) -> u64 { return viszero(a, 64); }
@insns(40) @span(a, 24) fn iz24(a: u64) -> u64 { return viszero(a, 24); }
@insns(40) @span(a, 64, b, 64) fn eq64(a: u64, b: u64) -> u64 { return veq(a, b, 64); }
@insns(40) @span(a, 16, b, 16) fn eq16(a: u64, b: u64) -> u64 { return veq(a, b, 16); }
@insns(60)
@span(a, 32, b, 32)
fn sel(a: u64, b: u64) -> u64 {
    if veq(a, b, 32) {
        return 7;
    }
    if viszero(a, 32) || viszero(b, 32) {
        return 8;
    }
    return 10;
}

@insns(400)
@span(a, 64, b, 64, c, 64, d, 64, e, 64, f, 64)
fn many(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> u64 {
    let i = 0;
    let n = 0;
    while i < 4 fuel 4 {
        vcopy(b, a, 64);
        vcopy(c + 16, b + 16, 48);
        vzero(d, 32);
        n = wadd(n, veq(e, f, 64));
        n = wadd(n, viszero(c, 64));
        i = i + 1;
    }
    return n;
}

var ba: [u8; 64];
var bb: [u8; 64];
var bc: [u8; 64];
var bd: [u8; 64];
var be: [u8; 64];
var bf: [u8; 64];

fn main() -> u64 {
    let a = bufaddr(ba);
    let b = bufaddr(bb);
    store8(a + 5, 7);
    let r = many(a, b, bufaddr(bc), bufaddr(bd), bufaddr(be), bufaddr(bf));
    if r != 8 || cp64(b, a) != 0 || z64(a) != 0 || iz64(a) != 1 || eq64(a, b) != 0 || sel(a, b) != 8 {
        return 1;
    }
    return 0;
}
