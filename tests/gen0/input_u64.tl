// gen0 unit test (tests/gen0/run.sh): a lazy bool host input keyed by a
// u64 ("node input C host FN metered" on map[u64] bool) in an unpacked
// program, as tip20_node.tl's policy_known: FN(k0) runs only where the op
// reads it, after the op's earlier require, with the key's word at k0, and
// leaves its verdict in np_flag.

ledger input_u64;

extern known: map[u64] bool;
state bal: map[address] u256;

op set(sender: address, id: u64) {
    require bal[sender] != 0 else Empty;
    if id >= 2 {
        require known[id] else Unknown;
    }
    bal[sender] = id;
}

node account t_acct;
node slot bal = 3;
node input known host t_known metered;
node revert Empty = 0x11111111;
node revert Unknown = 0x22222222;
node abi_group input_u64;
node abi set = 0x66666666 caller sender arg id uint64 mut;
