// gen0 must reject: node flush OP CELL on a cell that is not a packed field
// (only a packed word is pending until the op's end)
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
node slot cnt = 1;
node pad 0 field 4 8 whole;
node slot flag = 0 field 0 4;
node input ext_word host t_word metered;
node flush init cnt;
node abi_group rfl;
node abi init = 0x77777777 caller sender mut;
node revert Done = 0x12345678;
