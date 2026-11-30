// Warm sites: a first-use block or an @once region is allocated at startup
// when it has surely run before the run phase: main's startup prefix (its
// top-level statements before the first that may reach a run-phase entry)
// surely calls it (tab_m, through setup), or every run-phase entry that
// reaches it is @after(I) with I an @init function that reaches it
// (log_m: setup calls it only under a condition, but on_msg is
// @after(setup)). check0 lists them as warm lines, outside the
// static-allocation meter's run_lazy. cold_m (first used by on_late, which
// has no @after, and only called conditionally at startup) and big_m (a
// high-water block: a later call may outgrow it) still count.
// Runs: exit 3.
var tab: u64;
var cold: u64;
var big: u64;
var bcap: u64;
var log_p: u64;
var flag: u64;

fn tab_m() -> u64 {
    if tab == 0 {
        tab = arena_alloc(64);
    }
    return tab;
}

fn cold_m() -> u64 {
    if cold == 0 {
        cold = arena_alloc(64);
    }
    return cold;
}

@once fn log_m() -> u64 {
    if log_p != 0 {
        return log_p;
    }
    log_p = arena_alloc(32);
    return log_p;
}

@mem_grow("the high-water idiom under test, not its growth (215)") fn big_m(n: u64) -> u64 {
    if big == 0 || bcap < n {
        big = arena_alloc(n);
        bcap = n;
    }
    return big;
}

@init fn setup() -> u64 {
    tab_m();
    if flag == 0 {
        log_m();
        cold_m();
    }
    big_m(64);
    return 0;
}

@run @after(setup) fn on_msg(x: u64) -> u64 {
    store64(tab_m(), x);
    store64(log_m(), x);
    return 1;
}

@run fn on_late(x: u64) -> u64 {
    store64(tab_m(), x);
    store64(cold_m(), x);
    return 1;
}

@run @after(setup) fn on_grow(n: u64) -> u64 {
    store64(big_m(n), n);
    return 1;
}

fn main() -> u64 {
    setup();
    return on_msg(5) + on_late(6) + on_grow(16);
}
@legacy;
