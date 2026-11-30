// gen0 must reject (tests/gen0/run.sh): "node checked" takes no words (it
// makes the module checked tl0, with no @legacy marker).
ledger walk_cells;

state head: map[u64] u128;
state next: map[u128] u128;
state prev: map[u128] u128;
state amt: map[u128] u256;
state total: u256;

op tally(list: u64) {
    total = 0;
    walk v from head[list] next next {
        if amt[v] <= 1000000 && total <= 1000000000 {
            total += amt[v];
        }
    }
}

node account t_acct;
node slot head = 1 checked 16;
node slot prev = 2 field 0 16;
node slot next = 2 field 16 16;
node slot amt = 2 word 1;
node ghost total;
node abi_group walk_cells;
node abi tally = 0x13131313 arg list uint64 returns total word;
node checked total;
