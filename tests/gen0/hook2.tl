// gen0 unit test (tests/gen0/run.sh): two hooks on one op ("node hook OP
// CELL host FN" on two ghost cells), as tip20_node.tl's approve: the abi
// call arms both, each host runs where the op writes its ghost, in the
// op's order between the cell's read and its write, and the first one's
// failure skips the second and the write.

ledger hook2;

state bal: map[address] u256;
state seen_old: u256;
state seen_new: u256;

op set(sender: address, who: address, v: u256) {
    seen_old = bal[who];
    seen_new = v;
    bal[who] = v;
}

node account t_acct;
node slot bal = 3;
node ghost seen_old;
node ghost seen_new;
node abi_group hook2 else t_rest;
node abi set = 0x66666666 caller sender mut;
node hook set seen_old host t_old;
node hook set seen_new host t_new;
