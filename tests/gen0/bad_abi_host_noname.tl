// gen0 unit test (tests/gen0/run.sh): an abi group's host without its
// name is rejected at binding (exit 4).

ledger bad_abi_host_noname;

state out: u256;

op item() {
    out = 1;
}

node account t_acct;
node ghost out;
node abi_group abi_host else t_rest host;
node abi item = 0x11111111 returns out word;
