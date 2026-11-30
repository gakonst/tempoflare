// lang2 key nodes: u256 map cells as u64 keys, two-deep keys, map2 cells
// as keys, const-keyed cells, params >= 8 inside cell keys, interning.
ledger keys2;

const SLOT: u64 = 7;

state ptr: u256;
state ring: map[u64] u256;
state seen: map[u64] u256;
state index_of: map[address] u256;
state slot: map[u64] u256;
state grid: map[u64][u64] u256;
state tag_of: map[u64] bytes32;
state by_tag: map[bytes32] u256;
state head: map[u64] bytes32;

op touch(a: address, v: u256) {
    seen[ring[ptr]] = v;
    slot[index_of[a]] += 1;
    slot[ring[SLOT]] = slot[index_of[a]];
    by_tag[tag_of[grid[SLOT][ptr]]] = v;
}

op wide(p0: u64, p1: u64, p2: u64, p3: u64, p4: u64, p5: u64, p6: u64, p7: u64, p8: u64, p9: u64, p10: u64) {
    by_tag[tag_of[p7]] = 1;
    by_tag[tag_of[p8]] = 2;
    by_tag[head[p10]] = 3;
}
