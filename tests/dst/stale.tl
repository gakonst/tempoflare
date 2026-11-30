ledger stale;
state bal: map[address] u256;
state total: u256;
invariant cap: total <= max_u128;
invariant conserve: sum(bal) == total;
op scribble(x: u256) {
    let a = x;
    let b = a;
    require b <= max_u256 else Never;
}
op f(to: address, x: u256) {
    require x <= max_u128 - total else Big;
    if x > 0 {
        let y = x;
    }
    bal[to] += y;
    total += y;
}
