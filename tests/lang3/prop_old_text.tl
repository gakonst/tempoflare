ledger prop_old_text;
// Rejected: g's ensures computes old(bal[who]) - a + 1, which overflows
// when bal[who] is max_u256 and a is 0. The diagnostic renders the read
// inside old() as old(bal[who]) (it printed x - x - x - a + 1).
state x: u256;
state bal: map[address] u256;

op h(a: u256)
    ensures x == old(x) + a
{
    require a <= max_u256 - x else Overflow;
    x += a;
}

op g(who: address, a: u256)
    ensures bal[who] == old(bal[who]) - a + 1
{
    require a <= bal[who] else Short;
    bal[who] -= a;
}
