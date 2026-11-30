// Precompile 0x01 ecrecover over crypto/ecrecover.tl (0x06-0x08 bn254 call
// crypto/bn254_precompile.tl straight from pc_call). pc_* contract as in
// precompile.tl: return 0 ok / 1 failure, set pc_gas, pc_out, pc_out_len.

@deterministic;

var pcb_in: [u8; 192];

// pcb_in[0..n) = the input bytes [s, s+n), zero past its end.
@pre(n <= 192 && s <= 64)
@span(buf, len) fn pcb_load(buf: u64, off: Off, len: Len, s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 192 {
        pcb_in[i] = pc_in(buf, off, len, s + i) & 255;
        i = i + 1;
    }
    return 0;
}

// --- 0x01 ecrecover ---

@span(buf, len) fn pc_ecrecover(buf: u64, off: Off, len: Len) -> u64 {
    pcb_load(buf, off, len, 0, 128);
    let i = 0;
    while i < 31 fuel 31 {
        if pcb_in[32 + i] != 0 {
            return 0;
        }
        i = i + 1;
    }
    let v = pcb_in[63];
    if v != 27 && v != 28 {
        return 0;
    }
    i = 0;
    while i < 32 fuel 32 {
        ec_in[i] = pcb_in[i];
        ec_in[32 + i] = pcb_in[64 + i];
        ec_in[64 + i] = pcb_in[96 + i];
        i = i + 1;
    }
    if ecrecover_address(v) == 0 {
        return 0;
    }
    i = 0;
    while i < 32 fuel 32 {
        if i < 12 {
            span_st8(pc_outp(), PC_OUT_CAP, i, 0);
        } else {
            span_st8(pc_outp(), PC_OUT_CAP, i, ec_addr[i - 12]);
        }
        i = i + 1;
    }
    pc_out_len = 32;
    return 0;
}

