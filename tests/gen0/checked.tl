// gen0 unit test (tests/gen0/run.sh): checked narrow reads. The reference
// reads a u64 (u32, ...) that has a persistent word to itself with
// from_word, which fails with under_overflow, Panic(0x11), when the stored
// word does not fit (precompiles-macros storable_primitives.rs); gen0 range
// checks such a cell: a field alone in its word ("field 24 8", as
// StorageCredits' balances) or a whole word declared "checked W" (as the
// NonceManager's nonces). A packed field is masked, as the reference's
// packed read is, and stays unchecked.

ledger checked;

state bal: map[address] u256;
state cred: map[address] u256;
state ptr: u256;
state lo: u256;
state hi: u256;
state out: u256;

op get_bal(a: address) {
    out = bal[a];
}

op bump() {
    if ptr < 1000 {
        ptr += 1;
    }
}

op get_lo() {
    out = lo;
}

op set_hi(x: u64) {
    hi = x;
}

node account t_acct;
node slot bal = 1 checked 8;
node slot cred = direct field 24 8;
node slot ptr = 2 checked 4;
node slot lo = 3 field 24 8;
node slot hi = 3 field 16 8;
node pad 3 field 0 16 kept;
node ghost out;
node entry bump;
node abi_group checked;
node abi get_bal = 0x11111111 returns out;
node abi get_lo = 0x22222222 returns out;
node abi set_hi = 0x44444444;
node view cred = 0x33333333;
node read cred;
