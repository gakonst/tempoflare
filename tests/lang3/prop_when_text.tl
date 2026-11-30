ledger prop_when_text;
// Rejected: the completes clause's x - y may underflow at the require. The
// diagnostic names the clause's pre-state reads as written (x - y), not
// as other expressions (it printed a - a - a - a - a).
state x: u256;
state y: u256;

op h(a: u256)
    completes when a <= x - y
{
    require a <= x else Short;
    x -= y;
}
