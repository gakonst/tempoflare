// gen0 unit test (tests/gen0/run.sh): a metered abi op of an unpacked
// program with bool host inputs (a scalar and a keyed one, "node input C
// host FN metered"), a host step at the op's write of a ghost ("node hook
// OP CELL host FN") and a log after it ("node emit OP host FN"), as
// receive_policy_guard.tl's burn_blocked_receipt. The inputs run lazily in
// the op's order, after the balance read; the hook runs where the op writes
// the ghost, between the reads and the balance's write.

ledger hook;

extern paused: bool;
extern allowed: map[address] bool;

state bal: map[bytes32] u256;
state burnt: u256;
invariant solvent: sum(bal) == burnt;

op burn(sender: address, k: bytes32) {
    let amount = bal[k];
    require amount > 0 else Empty;
    require !paused else Paused;
    require allowed[sender] else Denied;
    burnt -= amount;
    bal[k] = 0;
}

node account t_acct;
node slot bal = 3;
node ghost burnt;
node input paused host t_paused metered;
node input allowed host t_allowed metered;
node revert Empty = 0x11111111;
node revert Paused = 0x22222222;
node revert Denied = 0x33333333;
node abi_group hook else t_rest;
node abi burn = 0x55555555 caller sender mut arg k bytes t_key;
node hook burn burnt host t_hook;
node emit burn host t_log;
