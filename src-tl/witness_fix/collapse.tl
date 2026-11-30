var wf_sum_state: [u8; 7] = "state";
var wf_sum_bad: [u8; 11] = "state_bad";
var wf_sum_blocks: [u8; 8] = "blocks=";
var wf_sum_matched: [u8; 9] = "matched=";
var wf_sum_badcount: [u8; 6] = "bad=";
var wf_sum_unavailable: [u8; 14] = "unavailable=";
var wf_sum_noheader: [u8; 12] = "no_header=";
var wf_s0_collapse: [u8; 3] = "G ";
var wf_s1_collapse: [u8; 18] = "state_unavailable";
var wf_s2_collapse: [u8; 2] = "1";
var wf_s3_collapse: [u8; 3] = "0x";

var wf_state: u64;
var wf_grind: u64;
@capacity(WF_ITEMS, fatal) var wf_needn: u64;
var wf_needs: [u8; WFP_NEED_BYTES];
var wf_need_scratch: [u8; 136];
var wf_prev: u64;
var wf_hash: [u8; 32];
var wf_key: [u8; 32];
fn wf_need(block: u64, addr: u64, prefix: u64) -> u64 {
    let an = wf_strlen(addr); let pn = wf_strlen(prefix);
    if an > WF_CAP || pn > WF_CAP { return wf_die(1); }
    if wfp_need_record(bufaddr(wf_need_scratch), block, wf_mem(addr, an), an, wf_mem(prefix, pn), pn) != 0 { wf_die(1); }
    let index = wfp_need_add(bufaddr(wf_needs), WFP_NEED_BYTES, wf_needn, bufaddr(wf_need_scratch));
    if index == U64_ALL { wf_die(3); }
    if index == wf_needn {
        if wf_needn >= WF_ITEMS { wf_die(3); }
        wf_needn = wf_needn + 1;
    }
    return 0;
}
@span(return, 136) fn wf_need_at(i: u64) -> u64 {
    if i >= wf_needn || i >= WF_ITEMS { wf_die(1); }
    return bufaddr(wf_needs) + i * WFP_NEED_STRIDE;
}
// A need record's line: its address is 42 bytes at 16, its prefix the
// length at 8 (1 to 64, as wfp_need_record wrote it) at 64.
fn wf_need_line(i: u64) -> u64 {
    let record = wf_need_at(i);
    let pn = load64(record + 8);
    if pn > 64 { return wf_die(1); }
    wf_bytes(bufaddr(wf_s0_collapse), 2); wf_num(load64(record), 10); wf_c(' '); wf_bytes(record + 16, 42);
    wf_c(' '); wf_bytes(record + 64, pn); wf_c(10); return 0;
}
var wf_summary_values: [u8; 40];
fn wf_state_run() -> u64 {
    let size = wf_lens[0];
    wf_cmd(wf_state); wf_run(wf_mem(wf_files[0], size), size, wf_timeout);
    if wf_status != 0 || wf_captured == 0 { wf_die(1); }
    wf_scan = wf_capture; wf_size = wf_captured; wf_pos = 0; wf_needn = 0; let summary = 0;
    let it = 0;
    while it < WF_CAP && wf_line() fuel WF_CAP {
        if wf_nf != 0 {
            if summary != 0 { wf_die(1); }
            if wf_eqn(wf_field(0), bufaddr(wf_sum_bad), 9) { wf_die(1); }
            if wf_eqn(wf_field(0), bufaddr(wf_sum_state), 5) {
                let s = wf_ls; let e = wf_le;
                if e < s { return wf_die(2); }
                let len = e - s;
                if len > WF_CAP { return wf_die(2); }
                let status = wfp_summary(wf_mem(wadd(wf_scan, s), len), len, bufaddr(wf_record), bufaddr(wf_summary_values));
                if status == 2 { wf_die(2); }
                if status != 0 { wf_die(1); }
                let unavailable = load64(bufaddr(wf_summary_values) + 24);
                if (unavailable == 0 && wf_needn != 0) || (unavailable != 0 && wf_needn == 0) { wf_die(1); }
                summary = 1;
            } else if wf_nf > 0 && wf_eqn(wf_field(0), bufaddr(wf_s1_collapse), 17) {
                if wf_nf != 6 || !wf_eqn(wf_field(4), bufaddr(wf_s2_collapse), 1) { wf_die(1); }
                let block = wf_decimal(wf_field(1));
                wf_n = 0; wf_bytes(bufaddr(wf_s3_collapse), 2); wf_text(wf_field(3)); let addr = wf_addr(wf_save());
                let prefix = wf_field(5); let n = wf_strlen(prefix);
                if n == 0 || n > 64 { wf_die(1); }
                wf_hex(prefix, n); wf_need(block, addr, prefix);
            } else { wf_die(1); }
        }
        it = it + 1;
    }
    if it == WF_CAP { return wf_die(3); }
    if summary == 0 { wf_die(1); }
    if wfp_need_sort(bufaddr(wf_needs), WFP_NEED_BYTES, wf_needn) != 0 { wf_die(1); }
    return 0;
}
fn wf_grind_one(i: u64) -> u64 {
    let record = wf_need_at(i);
    let block = load64(record);
    let prefix_n = load64(record + 8);
    if prefix_n > 64 { return wf_die(1); }
    let addr = wf_dup(record + 16, 42);
    wf_n = 0; wf_need_line(i); let input = wf_save(); let n = wf_n;
    wf_cmd(wf_grind); wf_run(wf_mem(input, n), n, wf_timeout);
    if wf_status != 0 { wf_die(1); }
    wf_scan = wf_capture; wf_size = wf_captured; wf_pos = 0; let slot = 0;
    let it = 0;
    while it < WF_CAP && wf_line() fuel WF_CAP {
        if wf_nf > 0 {
            if slot != 0 || wf_nf != 5 || !wf_tag('G') { wf_die(1); }
            if wf_decimal(wf_field(1)) != block || !wf_eq(wf_addr(wf_field(2)), addr) || !wf_eqn(wf_field(4), record + 64, prefix_n) { wf_die(1); }
            slot = wf_hex(wf_field(3), 64);
        }
        it = it + 1;
    }
    if it == WF_CAP { return wf_die(3); }
    if slot == 0 { return wf_die(1); }
    let sn = wf_strlen(slot);
    if sn > WF_CAP || wfp_key(wf_mem(slot, sn), sn, bufaddr(wf_key)) != 0 { wf_die(1); }
    keccak256(bufaddr(wf_key), 32, bufaddr(wf_hash));
    if wfp_prefix(bufaddr(wf_hash), record + 64, prefix_n) != 0 { wf_die(1); }
    return wf_slot(wf_req(block, addr), slot);
}
fn wf_collapse() -> u64 {
    let round = 0;
    while round < 64 fuel 64 {
        wf_state_run();
        if wf_needn == 0 { return 0; }
        wf_n = 0; let i = 0;
        while i < wf_needn && i < WF_ITEMS fuel WF_ITEMS { wf_need_line(i); i = i + 1; }
        let need = wf_save();
        if wf_prev != 0 && wf_eq(need, wf_prev) { wf_die(1); }
        wf_prev = need; i = 0;
        while i < wf_needn && i < WF_ITEMS fuel WF_ITEMS { wf_grind_one(i); i = i + 1; }
        wf_proofs(); wf_inject(); wf_reqn = 0; wf_sn = 0; round = round + 1;
    }
    return wf_die(3);
}
