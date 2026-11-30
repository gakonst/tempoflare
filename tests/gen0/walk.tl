// gen0 unit test (tests/gen0/run.sh): a walk over a linked list of
// records (slot 2, keyed by a u128 id: next in word 0's low 16 bytes and
// prev, unread, in its high ones; the amount in word 1), from a u128 head
// cell (slot 1, keyed by a u64 list id, a checked u128 word). Each link's
// reads are metered and read afresh.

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
