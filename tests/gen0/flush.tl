// gen0 must accept (tests/gen0/run.sh): node flush OP CELL, OP's write of
// CELL storing its packed word at once and keeping it loaded (the node runs
// the generated validator_config_v2_node module's initializeIfMigrated,
// which tests/node/pcvec/vc2_init.txt checks), and a numeric metered host
// input in a packed program, which flushes the pending word first
ledger rfl;
const NO: address = 0;
const K: u64 = 1;
state owner: address;
state cnt: u256;
state flag: u256;
extern ext_word: map[u64] u256;

op init(sender: address) rollback {
    require flag == 0 else Done;
    if owner == NO {
        cnt = ext_word[K];
        owner = sender;
    }
    require owner == sender else Done;
    flag = 1;
}
node account t_acct;
node slot owner = 0 field 12 20;
node slot cnt = 0 field 4 8;
node slot flag = 0 field 0 4;
node input ext_word host t_word metered;
node flush init owner;
node abi_group rfl;
node abi init = 0x77777777 caller sender mut;
node revert Done = 0x12345678;
