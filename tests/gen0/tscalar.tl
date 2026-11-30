// gen0 unit test (tests/gen0/run.sh): transient scalars ("node slot C = N
// transient", src-tl/gen0.tl) in a program with packed persistent cells, as
// account_keychain.tl's transaction_key and tx_origin beside its key rows.
// An abi call reads a transient scalar with one np_tload, writes it with
// one np_tstore at the call's end when it changed, and stores its packed
// word as well.

ledger tscalar;

state tk: address;
state origin: address;
state kind: map[address] u256;
state owner: map[address] u256;

op claim(sender: address, k: u64) {
    require tk == 0 else Taken;
    require origin == sender else NotOrigin;
    tk = sender;
    kind[sender] = k;
    owner[sender] = 1;
}

node account t_acct;
node slot kind = 5 field 31 1;
node slot owner = 5 field 30 1;
node pad 5 field 0 30 whole;
node slot tk = 4 transient;
node slot origin = 6 transient;
node abi_group tscalar_abi;
node abi claim = 0x11111111 caller sender;
node revert Taken = 0x0000aaaa;
node revert NotOrigin = 0x0000bbbb;
