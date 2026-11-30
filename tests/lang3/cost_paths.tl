// lang3: cost bounds over branches. The bound covers the worst path: the
// then branch does 2 storage operations (read flag, write b[who]), the else
// branch 6 (flag, c in the require, c += x reads and writes c, a = c reads
// c and writes a). Reads of extern cells are inputs, not storage.
ledger costs;

state a: u256;
state b: map[address] u256;
state c: u256;
state flag: bool;
extern limit: u256;

op pick(who: address, x: u256) cost 6 {
    require x <= limit else TooMuch;
    if flag {
        b[who] = x;
    } else {
        require c <= max_u256 - x else Overflow;
        c += x;
        a = c;
    }
}

op unbounded(who: address, x: u256) {
    b[who] = x;
}
