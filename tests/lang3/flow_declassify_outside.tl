// lang3 flow (rejected): declassify outside a declassifier. An ordinary op of
// zone za lowers a secret balance to publish it; only an op marked
// declassifier(za) may.
ledger zone_declassify;

state zbalance: map[address] u256 secret(za);
state published: u256;

op publish(who: address) zone(za) {
    published = declassify(zbalance[who]);
}
