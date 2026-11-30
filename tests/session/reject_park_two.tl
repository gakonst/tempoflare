// tl0c: error 124 line 72. A function that names two park tables, an
// outlives one (pids) and then one whose tokens end with the process
// (tags), exits holding the first's children: its exits are the outlives
// table's, whichever it names last (a validator function naming the build
// child's slot and then the voter's slots was checked against the voter's).
session Child {
    -> Running by ch_spawn;
    Running -> by ch_park;
    -> Running by ch_unpark;
    Running -> by ch_reap;
    parks pids;
    drain ch_abort;
    outlives;
}
const JOBS = 4;
var pids: [u64; JOBS];
var bad: u64;
session Tag {
    -> TagOn by tg_on;
    TagOn -> by tg_park;
    parks tags;
}
var tags: [u64; JOBS];
fn tg_on(n: u64) -> TagOn {
    return n;
}
fn tg_park(s: u64, t: TagOn) -> u64 {
    tags[s] = t;
    return 0;
}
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
    if pids[1] == 0 && tags[0] == 0 {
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
