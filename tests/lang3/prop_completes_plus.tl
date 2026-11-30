ledger prop_completes_plus;
// Rejected: the completes clause's x + a is checked at the first require,
// before the require bounds a, so it may overflow. tlc check rendered the
// obligation through the clause's pre-state read of x (expression kind
// 13), which it had no case for, and crashed (SIGILL) instead of reporting.
state x: u256;
state y: u256;

op h(a: u256)
    completes when x + a <= y
{
    require a <= max_u256 - x else Overflow;
    x += a;
}
