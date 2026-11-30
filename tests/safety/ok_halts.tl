// reject_total_halt.tl fixed: the bad length is refused with an error
// value, so body_last is @total (no trap and no halt); the halt primitive
// says why it may stop the process, and a function that may halt says so.
// Runs: exit 0
const MSG_CAP = 64;
const E_LEN = 18446744073709551615;
var msg: [u8; MSG_CAP];

@halts("stops the process: a broken startup invariant") fn halt(code: u64) -> ! {
    exit(code);
    return 0;
}

@total fn body_last() -> u64 {
    let n = msg[0];
    if n >= MSG_CAP {
        return E_LEN;
    }
    return msg[n];
}

@halts("startup: a table that does not fit stops the process") fn setup(n: u64) -> u64 {
    if n > MSG_CAP {
        halt(2);
    }
    return n;
}

fn main() -> u64 {
    setup(8);
    msg[0] = 200;
    if body_last() != E_LEN {
        return 1;
    }
    return 0;
}
