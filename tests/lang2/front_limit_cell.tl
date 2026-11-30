// tlc's DK_LIMIT diagnostic renders a cell key and its state by put_keyref.
ledger lim;
state admin_of: map[bytes32] bytes32;
state members: map[bytes32] u256;
op f(r: bytes32, x: bytes32) {
    admin_of[r] = x;
    members[admin_of[r]] = 1;
}
