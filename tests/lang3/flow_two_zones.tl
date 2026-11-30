// lang3 flow (rejected at parse): an op belongs to at most one zone.
ledger zone_two;

state abal: map[address] u256 secret(za);

op f(who: address) zone(za) declassifier(zb) {
    abal[who] = 0;
}
