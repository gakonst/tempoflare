// tl0c: error 116 line 31. A TIP-20 storage entry point called with an
// address nobody proved a TIP-20 (TIP20Token::from_address fails
// InvalidToken before any storage access).
// Shape of src-tl/node/pc_dex.tl's dx_transfer before tempolang#675.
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
// A Tip20Addr parameter passes on: its caller proved it.
fn t20_transfer(tok: Tip20Addr, amount: u64) -> u64 {
    return t20_move(tok, amount);
}
fn dx_transfer_from(tok: u64, amount: u64) -> u64 {
    if np_is_tip20(tok) == 0 {
        return 1;
    }
    return t20_transfer(tok, amount);
}
fn dx_transfer(tok: u64, amount: u64) -> u64 {
    // the bug: no np_is_tip20(tok) first
    let r = 0;
    if amount == 0 {
        return r;
    }
    return t20_transfer(tok, amount);
}
fn main() -> u64 {
    mem[0] = 0x20;
    mem[1] = 0xc0;
    dx_transfer_from(0, 1);
    return dx_transfer(8, 1);
}
@legacy;
