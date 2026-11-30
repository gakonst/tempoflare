// Fixed shape of reject_t20_unchecked.tl: every address a TIP-20 entry
// point takes was proved one by np_is_tip20, in an if around the call or
// an early return before it. Runs: exit 0.
sealed Tip20Addr = np_is_tip20(a);
var mem: [u8; 64];
var moved: u64;
fn np_is_tip20(a: u64) -> u64 {
    return mem[a] == 0x20 && mem[a + 1] == 0xc0;
}
fn t20_move(tok: Tip20Addr, amount: u64) -> u64 {
    moved = moved + amount;
    return 0;
}
fn t20_transfer(tok: Tip20Addr, amount: u64) -> u64 {
    return t20_move(tok, amount);
}
fn dx_transfer(tok: u64, amount: u64) -> u64 {
    if np_is_tip20(tok) == 0 {
        return 1;
    }
    return t20_transfer(tok, amount);
}
fn dispatch(tok: u64, amount: u64) -> u64 {
    if np_is_tip20(tok) {
        return t20_transfer(tok, amount);
    }
    return 2;
}
// Two at once: "p(X) == 0 || p(Y) == 0" whose then block leaves.
fn swap(a: u64, b: u64, amount: u64) -> u64 {
    if np_is_tip20(a) == 0 || np_is_tip20(b) == 0 {
        return 3;
    }
    t20_move(a, amount);
    return t20_move(b, amount);
}
fn main() -> u64 {
    mem[0] = 0x20;
    mem[1] = 0xc0;
    let r = dx_transfer(0, 1) + dispatch(0, 1);
    if dx_transfer(8, 1) != 1 || dispatch(8, 1) != 2 || swap(0, 8, 1) != 3 || swap(0, 0, 1) != 0 || moved != 4 {
        return 1;
    }
    return r;
}
@legacy;
