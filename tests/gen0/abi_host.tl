// gen0 unit test (tests/gen0/run.sh): an abi group's prelude host ("node
// abi_group G else F host H"), as the TIP-20's: H(c20, inp, n) runs after
// the input's gas and before n < 4, np_abi_ok and the selector; PcStatus.Ok goes
// on, any other status is the call's, with no storage read.

ledger abi_host;

state bal: map[address] u256;
// the call's return word (a ghost, not storage)
state out: u256;

op balance_of(who: address) {
    out = bal[who];
}

node account t_acct;
node slot bal = 9;
node ghost out;
node abi_group abi_host else t_rest host t_pre;
node abi balance_of = 0x70a08231 returns out word;
