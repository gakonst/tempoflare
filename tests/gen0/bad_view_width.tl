// gen0 rejects (width_view): a view returns its cell as a uint64, and total
// is a whole word with no "checked W": the view would drop its high bytes
// where the reference's u64::from_word reverts (the width class of #673).

ledger bad_view_width;

state total: map[address] u256;

op set(a: address, x: u64) {
    total[a] = x;
}

node account t_acct;
node slot total = 5;
node entry set;
node abi_group bad_view;
node view total = 0x70a08231;
