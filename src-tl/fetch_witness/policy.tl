// A separate adapter; shared checked byte kernels remain unchanged.
// Exact shell request order: first account appearance, duplicate S slots
// retained, history account appended if absent. JSON IDs reset per chunk.
const FW_BATCHES = 4096;
const FW_JOBS = 32;
var fw_history: [u8; 43] = "0x0000f90827f1c53a10cb7a02335b175320002935";
var fw_base: u64;
var fw_base_n: u64;
var fw_block: u64;
var fw_start: u64;
@capacity(WF_ITEMS, fatal) var fw_rn: u64;
var fw_rb: [u64; WF_ITEMS];
var fw_ra: [u64; WF_ITEMS];
@capacity(WF_SLOTS, fatal) var fw_sn: u64;
var fw_sr: [u64; WF_SLOTS];
var fw_ss: [u64; WF_SLOTS];
var fw_batch: u64;
var fw_jobs: u64;
@capacity(FW_BATCHES, fatal) var fw_bn: u64;
var fw_lo: [u64; FW_BATCHES];
var fw_hi: [u64; FW_BATCHES];
var fw_request: [u64; FW_BATCHES];
var fw_length: [u64; FW_BATCHES];
var fw_result: [u64; FW_BATCHES];
var fw_size: [u64; FW_BATCHES];
var fw_tries: [u64; FW_BATCHES];
var fw_ready: [u64; FW_BATCHES];
var fw_complete: [u64; FW_BATCHES];
@capacity(WF_SLOTS, fatal) var fw_node_n: u64;
var fw_node_b: [u64; WF_SLOTS];
var fw_node_p: [u64; WF_SLOTS];
fn fw_req(addr: u64) -> u64 {
    let i = fw_start;
    while i < fw_rn && i < WF_ITEMS fuel WF_ITEMS {
        if wf_eq(fw_ra[i], addr) { return i; } i = i + 1;
    }
    if fw_rn >= WF_ITEMS { wf_die(3); }
    fw_rb[fw_rn] = fw_block; fw_ra[fw_rn] = addr;
    fw_rn = fw_rn + 1; return fw_rn - 1;
}
// Validate a real slot extent without changing its spelling/case. Existing
// wfb_hex intentionally normalizes; request slots must retain reference bytes.
fn fw_slottext(p: u64) -> u64 {
    let n = wf_strlen(p);
    if fwp_slot_is_word(wf_mem(p, n), n) != 0 { wf_die(2); }
    return p;
}
fn fw_slot(r: u64, s: u64) -> u64 {
    if fw_sn >= WF_SLOTS { wf_die(3); }
    fw_sr[fw_sn] = r; fw_ss[fw_sn] = s; fw_sn = fw_sn + 1; return 0;
}
fn fw_history_slot() -> u64 {
    let r = fw_req(wf_dup(bufaddr(fw_history), 42));
    if fw_block == 0 { return wf_die(2); }
    wf_n = 0; wf_num((fw_block - 1) % 8191, 16);
    let digits = wf_save(); let len = wf_n; wf_n = 0;
    let i = len; while i < 64 fuel 64 { wf_c('0'); i = i + 1; }
    wf_text(digits); let slot = wf_save(); i = 0;
    while i < fw_sn && i < WF_SLOTS fuel WF_SLOTS {
        if fw_sr[i] == r && wf_eq(fw_ss[i], slot) { return 0; } i = i + 1;
    }
    return fw_slot(r, slot);
}
fn fw_plan() -> u64 {
    wf_scan = fw_base; wf_size = fw_base_n; wf_pos = 0; let open = 0; let it = 0;
    while it < WF_CAP && wf_line() fuel WF_CAP {
        it = it + 1;
        if wf_tag('B') {
            if open != 0 || wf_nf < 2 { wf_die(2); }
            fw_block = wf_decimal(wf_field(1)); if fw_block == 0 { wf_die(2); }
            fw_start = fw_rn; open = 1;
        } else if wf_tag('A') || wf_tag('S') {
            if open == 0 || wf_nf < 2 { wf_die(2); }
            let r = fw_req(wf_addr(wf_field(1)));
            if wf_tag('S') { if wf_nf < 3 { wf_die(2); } fw_slot(r, fw_slottext(wf_field(2))); }
        } else if wf_tag('R') {
            if open == 0 { wf_die(2); } fw_history_slot(); open = 0;
        }
    }
    if it == WF_CAP { wf_die(3); }
    if open != 0 { wf_die(2); }
    return 0;
}
// Deduplicate text nodes per block, preserving first request/proof order.
// The 0x prefix and case are preserved, as jq -r does in the reference.
fn fw_node(block: u64, p: u64) -> u64 {
    let i = 0;
    while i < fw_node_n && i < WF_SLOTS fuel WF_SLOTS {
        if fw_node_b[i] == block && wf_eq(fw_node_p[i], p) { return 0; } i = i + 1;
    }
    if fw_node_n >= WF_SLOTS { wf_die(3); }
    fw_node_b[fw_node_n] = block; fw_node_p[fw_node_n] = p; fw_node_n = fw_node_n + 1; return 0;
}
fn fw_output() -> u64 {
    // No partial output on proof/validation failure; preserve base byte lines.
    wf_n = 0; wf_scan = fw_base; wf_size = fw_base_n; wf_pos = 0; let it = 0;
    while it < WF_CAP && wf_line() fuel WF_CAP {
        it = it + 1;
        if wf_tag('B') { fw_block = wf_decimal(wf_field(1)); }
        if wf_tag('R') {
            let i = 0;
            while i < fw_node_n && i < WF_SLOTS fuel WF_SLOTS {
                if fw_node_b[i] == fw_block { wf_c('W'); wf_c(' '); wf_text(fw_node_p[i]); wf_c(10); }
                i = i + 1;
            }
        }
        wf_line_out();
        // awk print adds an LF to an unterminated final base line.
        if wf_le > wf_ls && load8(wf_mem(wadd(fw_base, wf_le - 1), 1)) != 10 { wf_c(10); }
    }
    if it == WF_CAP { wf_die(3); }
    let n = wf_n;
    if wf_buf == 0 || n > WF_CAP { wf_die(3); }
    return sys_write_all(1, wf_buf, n);
}
