// JSON-RPC error state for builds without node/rpc.tl (drivers/rpc_call_check.tl):
// the error API node/rpc.tl defines (rpc_fail, rpc_fail_buf, rpc_set_data,
// rpc_set_data_json), keeping the error in globals the driver writes out.
// A build with node/rpc.tl drops this file.

@deterministic;

var rpc_e_on: u64;          // an error is set
var rpc_e_neg: u64;         // 1: the code is negative
var rpc_e_code: u64;        // its magnitude
var rpc_e_msg: u64;         // arena RPC_E_CAP
var rpc_e_mn: u64;
var rpc_e_data: u64;        // mmap RPC_E_DCAP: data bytes (hex) or raw JSON
var rpc_e_dn: u64;
var rpc_e_dkind: u64;       // 0 none, 1 bytes written as "0x..", 2 raw JSON
var rpc_req_base: u64;      // the request line's first byte (serde error columns), 0 unknown
const RPC_E_CAP = 65536;

// node/rpc_state_*.tl's seam for rpc_call.tl (this build runs on the full
// state, which holds every read).
@total fn rpc_sim_missed() -> u64 {
    return 0;
}
const RPC_E_DCAP = 16777216;

@total fn rpc_e_init() -> u64 {
    if rpc_e_msg == 0 {
        rpc_e_msg = nd_alloc(RPC_E_CAP);
        rpc_e_data = nd_mmap(RPC_E_DCAP);
    }
    return 0;
}

@total fn rpc_e_clear() -> u64 {
    rpc_e_init();
    rpc_e_on = 0;
    rpc_e_mn = 0;
    rpc_e_dn = 0;
    rpc_e_dkind = 0;
    return 0;
}

@span(p, n) fn rpc_fail_buf(neg: u64, code: u64, p: u64, n: u64) -> u64 {
    rpc_e_init();
    if rpc_e_msg == 0 {
        return 1;
    }
    rpc_e_on = 1;
    rpc_e_neg = neg;
    rpc_e_code = code;
    let m = n;
    if m > RPC_E_CAP {
        m = RPC_E_CAP;
    }
    mem_copy(rpc_e_msg, p, m);
    rpc_e_mn = m;
    rpc_e_dn = 0;
    rpc_e_dkind = 0;
    return 1;
}

// lit: a NUL-terminated message in a cap-byte array (callers pass the
// array's size).
@span(lit, cap) fn rpc_fail(neg: u64, code: u64, lit: u64, cap: u64) -> u64 {
    rpc_fail_buf(neg, code, lit, 0);
    if rpc_e_msg == 0 {
        return 1;
    }
    let n = 0;
    while n < cap && n < RPC_E_CAP && load8(lit + n) != 0 fuel RPC_E_CAP {
        store8(rpc_e_msg + n, load8(lit + n));
        n = n + 1;
    }
    rpc_e_mn = n;
    return 1;
}

@span(p, n) fn rpc_set_data(p: u64, n: u64) -> u64 {
    rpc_e_init();
    if rpc_e_data == 0 {
        return 0;
    }
    let m = n;
    if m > RPC_E_DCAP {
        m = RPC_E_DCAP;
    }
    mem_copy(rpc_e_data, p, m);
    rpc_e_dn = m;
    rpc_e_dkind = 1;
    return 0;
}

@span(p, n) fn rpc_set_data_json(p: u64, n: u64) -> u64 {
    rpc_set_data(p, n);
    rpc_e_dkind = 2;
    return 0;
}

var rpc_e_k_code: [u8; 8] = "code";
var rpc_e_k_msg: [u8; 8] = "message";
var rpc_e_k_data: [u8; 8] = "data";

// The error object {"code":..,"message":..,"data":..} with the rj writer.
@total fn rpc_e_write() -> u64 {
    rj_obj();
    rj_key(rpc_e_k_code);
    rj_pre();
    if rpc_e_neg == 1 {
        rj_b('-');
    }
    rj_afterkey = 1;
    rj_num(rpc_e_code);
    rj_key(rpc_e_k_msg);
    if rpc_e_msg == 0 || rpc_e_data == 0 {
        rj_end_obj();
        return 0;
    }
    let mn = rpc_e_mn;
    if mn > RPC_E_CAP {
        mn = RPC_E_CAP;
    }
    let dn = rpc_e_dn;
    if dn > RPC_E_DCAP {
        dn = RPC_E_DCAP;
    }
    rj_str(rpc_e_msg, mn);
    if rpc_e_dkind == 1 {
        rj_key(rpc_e_k_data);
        rj_hex(rpc_e_data, dn);
    } else if rpc_e_dkind == 2 {
        rj_key(rpc_e_k_data);
        rj_json(rpc_e_data, dn);
    }
    rj_end_obj();
    return 0;
}

// node/rpc_call.tl's traced runs (node/rpc_trace_call.tl) are not linked here.
fn rc_tr_begin() -> u64 {
    return 0;
}

fn rc_tr_done(t: u64) -> u64 {
    return 0;
}

// node/rpc_override.tl where it is not linked: no overrides.
var ro_n: u64;
fn ro_env(base: u64) -> u64 { return base; }
fn ro_check() -> u64 { return 0; }
fn ro_apply() -> u64 { return 0; }
fn ro_begin(num: u64) -> u64 { return 0; }
fn ro_end() -> u64 { return 0; }
