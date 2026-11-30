// gen0 unit test (tests/gen0/run.sh): a bool cell reads as its stored
// word's != 0, the reference's FromWord for bool (precompiles
// storage/types/primitives.rs: Ok(!word.is_zero())). A bare "if CELL"
// compares with 1, so without the rule a stored word of 2 read false where
// the reference reads true (found moving AccountKeychain's
// isKeyAuthorizationWitnessBurned to gen0: tests/node/pcvec/keychain_views).

ledger bool_word;

state flag: bool;
state pf: bool;
state pn: u256;
state out: bool;

op get_flag() {
    if flag {
        out = true;
    } else {
        out = false;
    }
}

op get_pf() {
    if pf {
        out = true;
    } else {
        out = false;
    }
}

node account t_acct;
node slot flag = 5;
node slot pf = 6 field 31 1;
node slot pn = 6 field 23 8;
node pad 6 field 0 23 kept;
node ghost out;
node abi_group bool_word;
node abi get_flag = 0x11111111 returns out;
node abi get_pf = 0x22222222 returns out;
