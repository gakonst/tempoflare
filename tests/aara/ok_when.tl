// aara: 'node event OP .. when P N' declarations of one parameter fire for
// at most one value, so their logs take the worst value, not the sum: two
// values each logging per element of xs bound log by 1 + |xs|, not 2|xs|.
ledger aara_when;

state kind: map[address] u256;

op set_kinds(sender: address, k: u256, xs: list[address; <= 64]) rollback
    cost (log 1 + len(xs)) {
    for x in xs {
        kind[x] = k;
    }
}

node event set_kinds = 0x01 (sender, xs) 1 each xs when k 0;
node event set_kinds = 0x02 (sender, xs) 1 each xs when k 1;
node event set_kinds = 0x03 (sender) k;
