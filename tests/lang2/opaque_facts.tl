// lang2 feature (f): guards and paths over bytes32/address (in)equality facts.
ledger opq;

const NONE: address = 0;
const TAG: bytes32 = 0x139c2898040ef16910dc9f44dc697df79363da767d8bc92f2e310312b816e46d;

state admin: address;
state head: bytes32;
state total: u256;
state owner: map[bytes32] bytes32;

guard nonzero_admin: who != NONE before admin;

op set_admin(who: address) {
    require who != 0 else ZeroAdmin;
    admin = who;
}

op push(h: bytes32) {
    require head != h else Replay;
    if head == h {
        total -= 1;
    }
    head = h;
}

op tag_only(h: bytes32) {
    require h == TAG else NotTag;
    if h != TAG {
        total -= 1;
    }
    head = h;
}

op claim(t: bytes32, who: bytes32) {
    require owner[t] != who else Same;
    if who == owner[t] {
        total -= 1;
    }
    owner[t] = who;
}
