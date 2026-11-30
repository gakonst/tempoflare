// tl0c: error 120 line 10. A drain empties the table before an exit for
// tokens that outlive the process: without "outlives;" there is none to
// run, so a drain line is malformed.
session Sub {
    -> SubOn by sb_on;
    SubOn -> by sb_park;
    -> SubOn by sb_unpark;
    SubOn -> by sb_end;
    parks subs;
    drain sb_abort;
}
const SLOTS = 4;
var subs: [u64; SLOTS];
var live: u64;
fn sb_on(k: u64) -> SubOn {
    return k;
}
fn sb_park(s: u64, t: SubOn) -> u64 {
    subs[s] = t;
    live = live + 1;
    return 0;
}
fn sb_unpark(s: u64) -> SubOn {
    let t = subs[s];
    subs[s] = 0;
    return t;
}
fn sb_end(t: SubOn) -> u64 {
    live = live - 1;
    return 0;
}
fn sb_abort(c: u64) -> u64 {
    exit(c);
    return 0;
}
fn main() -> u64 {
    let s = 0;
    while s < SLOTS fuel SLOTS {
        let t = sb_on(s + 1);
        if t == 0 {
            return 1;
        }
        sb_park(s, t);
        s = s + 1;
    }
    let u = sb_unpark(1);
    if u != 0 {
        sb_end(u);
    }
    if live != 3 {
        exit(2);
    }
    exit(0);
    return 0;
}
@legacy;
