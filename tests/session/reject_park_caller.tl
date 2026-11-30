// tl0c: error 124 line 62. A job table of child processes: step names
// the table; run reaches it only through step, so it runs while children
// are parked too, and its error exit without the drain leaves them running
// after the parent (#669, in a helper).
session Child {
    -> Running by ch_spawn;
    Running -> by ch_park;
    -> Running by ch_unpark;
    Running -> by ch_reap;
    parks pids;
    drain ch_abort;
    callers;
    outlives;
}
const JOBS = 4;
var pids: [u64; JOBS];
var bad: u64;
fn ch_spawn(n: u64) -> Running {
    return n;
}
fn ch_park(s: u64, c: Running) -> u64 {
    pids[s] = c;
    return 0;
}
fn ch_unpark(s: u64) -> Running {
    let p = pids[s];
    pids[s] = 0;
    return p;
}
fn ch_reap(c: Running) -> u64 {
    return 0;
}
fn ch_abort(code: u64) -> u64 {
    let s = 0;
    while s < JOBS fuel JOBS {
        let c = ch_unpark(s);
        if c != 0 {
            ch_reap(c);
        }
        s = s + 1;
    }
    return die(code);
}
fn die(c: u64) -> u64 {
    exit(c);
    return 0;
}
fn step(s: u64) -> u64 {
    return pids[s];
}
fn run() -> u64 {
    let s = 0;
    while s < JOBS fuel JOBS {
        let c = ch_spawn(s + 7);
        if c == 0 {
            ch_abort(3);
        }
        ch_park(s, c);
        s = s + 1;
    }
    if step(1) == 0 {
        exit(4);
    }
    s = 0;
    while s < JOBS fuel JOBS {
        let c = ch_unpark(s);
        if c != 0 {
            ch_reap(c);
        }
        s = s + 1;
    }
    return 0;
}
fn main() -> u64 {
    return run();
}
@legacy;
