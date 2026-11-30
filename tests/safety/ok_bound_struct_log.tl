// The fix of reject_bound_struct_log.tl: the logger keeps each slot's
// value in a table indexed by the tracer's slot id, written as the log is
// written, so a step is one lookup and the struct log fits STEP_COST steps
// per traced step.
// Runs: exit 3 (the SLOAD of slot 9 reads the 3 the SSTORE wrote).
const MAX_STEPS = 2097152;      // steps the tracer records (exec/trace.tl TR_MAXST)
const MAX_SLOTS = 65536;        // slot ids the tracer hands out
const STEP_COST = 16;           // steps the logger may spend per traced step
const OP_SLOAD = 84;
const OP_SSTORE = 85;
var st_op: [u8; MAX_STEPS];
var st_slot: [u64; MAX_STEPS];
var st_val: [u64; MAX_STEPS];
var cur: [u64; MAX_SLOTS];      // each slot's value as of the step logged
var out: u64;

fn log_step(s: u64) -> u64 {
    let op = st_op[s];
    let k = st_slot[s] % MAX_SLOTS;
    if op == OP_SLOAD || op == OP_SSTORE {
        out = out + cur[k];
    }
    if op == OP_SSTORE {
        cur[k] = st_val[s];
    }
    return 0;
}

@bound(STEP_COST * MAX_STEPS) fn m_trace_struct(n: u64) -> u64 {
    let k = 0;
    while k < MAX_SLOTS fuel MAX_SLOTS {
        cur[k] = 0;
        k = k + 1;
    }
    let s = 0;
    out = 0;
    while s < n && s < MAX_STEPS fuel MAX_STEPS {
        log_step(s);
        s = s + 1;
    }
    return out;
}

@bound(16) fn m_block_number() -> u64 {
    return 7;
}

@roots fn rpc_dispatch(m: u64, n: u64) -> u64 {
    if m == 1 {
        return m_block_number();
    }
    if m == 2 {
        return m_trace_struct(n);
    }
    return 0;
}

fn main() -> u64 {
    st_op[0] = OP_SSTORE;
    st_slot[0] = 9;
    st_val[0] = 3;
    st_op[1] = OP_SLOAD;
    st_slot[1] = 9;
    return rpc_dispatch(2, 2);
}

@legacy;
