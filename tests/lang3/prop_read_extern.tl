ledger prop_read_extern;
// Rejected at parse: an extern is an input, not storage.
state x: u256;
extern gate: bool;

op set(v: u256)
    ensures read(gate)
{
    x = v;
}
