// Asynchronous state root stubs for follower builds without the full state
// (store/trie_async.tl needs store/state.tl): an A line is refused (exit 8).

@deterministic;

var ta_on: u64;
var ta_canary: u64;
var ta_shipped: u64;
var ta_stale: u64;
var ta_checked: u64;
var ta_bad: u64;
var ta_first_bad: u64;
var ta_wr_us: u64;
var ta_vbusy_us: u64;
var ta_vidle_us: u64;
var ta_rpid: u64;
var ta_rbusy_us: u64;
var ta_pid: u64;
var ta_rq_root: RcptRoot;
var ta_rq_bloom: u64;
var ta_nw: u64;
var ta_minc: u64;
var ta_root_us: Micros;
var ta_idle_us: u64;
var ta_max_us: u64;
var ta_nbig: u64;

@trusted("stub: a follower build without the full state refuses an A line and halts (exit 8)") fn ta_start() -> ! {
    exit(8);
    return 1;
}

fn ta_ship(num: u64, root32: StateRoot) -> u64 {
    return 0;
}

fn ta_finish() -> u64 {
    return 0;
}

