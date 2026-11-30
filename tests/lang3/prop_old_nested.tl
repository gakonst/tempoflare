ledger prop_old_nested;
// Rejected at parse: old() inside old() (both already read the pre-state).
state x: u256;

op set(v: u256)
    ensures x == old(old(x))
{
    x = v;
}
