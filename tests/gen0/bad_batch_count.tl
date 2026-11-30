// Unbounded initial u256 count may be max; nonempty input overflows;
// no reset certificate.
ledger batch_count;
state count: u256;
op batch(xs: address[524288]) {
    for x in xs {
        count += 1;
    }
}
node account t_acct;
node ghost count;
node abi_group batch_count;
node abi batch = 0x55555555 returns count;
