// tests/keys.tl of lane/precompiles 6c13b26: scalar-cell map keys and
// bytes32/address equality (needs lane/lang2-front parse.tl).
// Language cover for scalar-cell map keys and bytes32/address equality.
ledger keys;

const NONE: address = 0;
const TAG: bytes32 = 0x139c2898040ef16910dc9f44dc697df79363da767d8bc92f2e310312b816e46d;

state counter: u256;
state owner_of: map[u64] bytes32;
state admin: address;
state credit: map[address] u256;
state head: bytes32;
state seen: map[bytes32] u256;

invariant counter_bound: counter <= 18446744073709551615;

op create(tag: bytes32) {
    require tag != 0 else ZeroTag;
    require counter < 18446744073709551615 else Overflow;
    owner_of[counter] = tag;
    counter += 1;
}

op claim(sender: address, amount: u256) {
    require admin != NONE else NoAdmin;
    require sender == admin else Unauthorized;
    require amount <= max_u256 - credit[admin] else Overflow;
    credit[admin] += amount;
}

op set_admin(who: address) {
    require who != admin else Same;
    admin = who;
}

op push(h: bytes32, v: u256) {
    require head != h else Replay;
    if head == TAG {
        seen[head] = 0;
    } else {
        seen[head] = v;
    }
    head = h;
}
