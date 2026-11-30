// Past bug class: an RPC answer quadratic in its input (tempolang#183). The
// struct logger rescanned every earlier step for a contract's slots at each
// SLOAD / SSTORE step, so debug_traceCall over 20000 SLOADs took 23 s
// (351 ms after the fix). RPC methods are the roots of the @roots method
// switch, so the struct log must carry a bound in the tracer's real limit,
// STEP_COST steps for each of at most MAX_STEPS steps, and the rescan
// (MAX_STEPS per step) fails it.
// Expected: tl0c: error 62 line 38 (m_trace_struct costs more than its bound)
const MAX_STEPS = 2097152;      // steps the tracer records (exec/trace.tl TR_MAXST)
const STEP_COST = 16;           // steps the logger may spend per traced step
const OP_SLOAD = 84;
const OP_SSTORE = 85;
var st_op: [u8; MAX_STEPS];
var st_slot: [u64; MAX_STEPS];
var st_val: [u64; MAX_STEPS];
var out: u64;

// The value slot k held before step s: the last SSTORE to it, else 0.
fn slot_before(s: u64, k: u64) -> u64 {
    let j = s;
    while j > 0 fuel MAX_STEPS {
        j = j - 1;
        if st_op[j] == OP_SSTORE && st_slot[j] == k {
            return st_val[j];
        }
    }
    return 0;
}

fn log_step(s: u64) -> u64 {
    let op = st_op[s];
    if op == OP_SLOAD || op == OP_SSTORE {
        out = out + slot_before(s, st_slot[s]);
    }
    return 0;
}

@bound(STEP_COST * MAX_STEPS) fn m_trace_struct(n: u64) -> u64 { // <- error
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
