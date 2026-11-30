// tl0c: error 112 line 15. The parent's block number stored as an
// account's nonce (src-tl/node/import.tl's imp_p_number is a BlockNum,
// state_set_account's nonce a Nonce; tl0c/units.tl).
unit Nonce;
unit BlockNum;
var imp_p_number: BlockNum;
var stored: u64;
fn state_set_account(addr: u64, nonce: Nonce) -> u64 {
    stored = nonce;
    return 0;
}
fn main() -> u64 {
    imp_p_number = 9;
    let n: Nonce = 1;
    return state_set_account(0, imp_p_number) + state_set_account(0, n);
}
@legacy;
