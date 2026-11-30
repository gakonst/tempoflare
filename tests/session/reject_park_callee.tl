// tl0c: error 124 line 81. "callees;": check runs inside run's loop while the children are parked
// and exits past the drain (#651's shape: drivers/node_follow.tl do_block
// exited 7 on a first bad block while the Y workers ran): 124
// (tests/session/ok_park_callee).
session Child {
    -> Running by ch_spawn;
    Running -> by ch_park;
    -> Running by ch_unpark;
    Running -> by ch_reap;
    parks pids;
    drain ch_abort;
    callers;
    callees;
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
// Ends every child: no return before its loop.
fn ch_stop() -> u64 {
    let s = 0;
    while s < JOBS fuel JOBS {
        let c = ch_unpark(s);
        if c != 0 {
            ch_reap(c);
        }
        s = s + 1;
    }
    return 0;
}
fn ch_start() -> u64 {
    let s = 0;
    while s < JOBS fuel JOBS {
        let c = ch_spawn(s + 7);
        if c == 0 {
            ch_abort(3);
        }
        ch_park(s, c);
        s = s + 1;
    }
    return 0;
}
fn setup(n: u64) -> u64 {
    if n > 100 {
        exit(2);
    }
    return 0;
}
fn check(i: u64) -> u64 {
    if i == bad + 50 {
        exit(7);
    }
    return 0;
}
fn run(n: u64) -> u64 {
    setup(n);
    ch_start();
    let i = 0;
    while i < n fuel 8 {
        check(i);
        i = i + 1;
    }
    ch_stop();
    setup(n);
    return 0;
}
fn main() -> u64 {
    if run(4) != 0 {
        exit(9);
    }
    return 0;
}
@legacy;
