// aara: a walk over a linked list has a size of its own, its length |v|
// (no input bounds it): the head's read once, each pass the body and the
// next link's read. A clause names it len(v).
ledger aara_walk lang2;

state head: u128;
state next: map[u128] u128;
state qty: map[u128] u256;
state acc: u256;

op total() cost (sload 1 + 2 * len(v), sstore len(v), keccak 2 * len(v)) {
    walk v from head next next {
        acc = qty[v];
    }
}
