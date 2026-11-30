// gen0 rejects (width_view): a view of a 16-byte field returns it as a
// uint64, dropping its high 8 bytes.

ledger bad_view_width_field;

state total: map[address] u256;

op set(a: address, x: u64) {
    total[a] = x;
}

node account t_acct;
node slot total = 5 field 16 16;
node entry set;
node abi_group bad_view;
node view total = 0x70a08231;
