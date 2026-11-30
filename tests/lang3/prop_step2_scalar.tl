ledger prop_step2_scalar;
// Rejected at parse: a two-variable invariant reads only cells m[a][b].
state witnesses: map[address][bytes32] bool;
state paused: bool;

invariant burned_once[a: address][w: bytes32]: witnesses[a][w] && !paused when old(witnesses[a][w]);

op burn(sender: address, w: bytes32) {
    witnesses[sender][w] = true;
}
