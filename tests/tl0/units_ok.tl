// expect: exit 42
// Units (tl0c/units.tl): gas and wei mix with plain u64, not with each other.
unit Gas;
unit GasPrice;
unit Wei = Gas * GasPrice;
var used: Gas;
var paid: [Wei; 4];
fn charge(g: Gas, price: GasPrice) -> Wei {
    let w: Wei = g * price;
    return w;
}
fn main() -> u64 {
    let g: Gas = 21;
    used = used + g;
    paid[0] = charge(g, 2);
    let half = used / 2;
    let left: Gas = used - half - (used >> 6);
    if left < 100 && paid[0] == 42 {
        return paid[0];
    }
    return left;
}
@legacy;
