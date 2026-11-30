// Past bug class (a), fixed: the nested-list decoder is one loop over a
// fixed stack of MAX_DEPTH open lists, bounded by the message capacity
// (never by a length the peer sends); too deep or malformed input is an
// error value, not a trap. @consensus: no allocation, no reachable trap.
// Runs: exit 12 ([[1], [], 2] has 2 leaves; 20 nested lists are refused).
const MSG_CAP = 256;
const MAX_DEPTH = 16;
// Each step consumes a byte or closes a list.
const STEPS = 2 * MSG_CAP;
const ERR = 18446744073709551615;
var msg: [u8; MSG_CAP];
var ends: [u64; MAX_DEPTH];

// The number of single-byte leaves in msg[0..end) (short lists only), or ERR.
@consensus @bound(30000) fn count_leaves(end: u64) -> u64 {
    if end > MSG_CAP {
        return ERR;
    }
    let pos = 0;
    let sp = 0;
    let n = 0;
    let step = 0;
    while step < STEPS fuel STEPS {
        let closed = 0;
        if sp > 0 {
            let top = sp - 1;
            if top >= MAX_DEPTH {
                return ERR;
            }
            if ends[top] <= pos {
                if ends[top] < pos {
                    return ERR;
                }
                sp = top;
                closed = 1;
            }
        }
        if closed == 0 {
            if pos >= end {
                break;
            }
            let b = msg[pos];
            if b >= 0xc0 {
                if b >= 0xf8 {
                    return ERR;
                }
                if sp >= MAX_DEPTH {
                    return ERR;
                }
                let len = b - 0xc0;
                pos = pos + 1;
                ends[sp] = pos + len;
                sp = sp + 1;
            } else {
                if b >= 0x80 {
                    return ERR;
                }
                if n >= MSG_CAP {
                    return ERR;
                }
                n = n + 1;
                pos = pos + 1;
            }
        }
        step = step + 1;
    }
    if sp != 0 {
        return ERR;
    }
    return n;
}

fn main() -> u64 {
    // [[1], [], 2]
    msg[0] = 0xc4;
    msg[1] = 0xc1;
    msg[2] = 0x01;
    msg[3] = 0xc0;
    msg[4] = 0x02;
    let a = count_leaves(5);
    // 20 nested lists: c0+19 c0+18 ... c0
    let i = 0;
    while i < 20 fuel 20 {
        msg[i] = 0xc0 + 19 - i;
        i = i + 1;
    }
    if count_leaves(20) != ERR {
        return 99;
    }
    return a + 10;
}
@legacy;
