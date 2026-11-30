var wf_s0_rewrite: [u8; 13] = "accountProof";
var wf_s1_rewrite: [u8; 13] = "storageProof";
var wf_s2_rewrite: [u8; 4] = "key";
var wf_s3_rewrite: [u8; 6] = "proof";
var wf_s4_rewrite: [u8; 65] = "0000000000000000000000000000000000000000000000000000000000000000";
var wf_s5_rewrite: [u8; 65] = "0000000000000000000000000000000000000000000000000000000000000001";
var wf_s6_rewrite: [u8; 65] = "b10e2d527612073b26eecdfd717e6a320cf44b4afac2b0732d9fcbe2b7fa0cf6";
var wf_s7_rewrite: [u8; 43] = "0xc077e00000000000000000000000000000000000";
var wf_s8_rewrite: [u8; 44] = "0xc077e00000000000000000000000000000000000 ";
var wf_s9_rewrite: [u8; 44] = "0xc077e00000000000000000000000000000000000 ";

@capacity(WF_FILES, fatal) var wf_fn: u64;
var wf_paths: [u64; WF_FILES];
var wf_files: [u64; WF_FILES];
var wf_lens: [u64; WF_FILES];
@capacity(WF_SLOTS, fatal) var wf_addn: u64;
var wf_ab: [u64; WF_SLOTS];
var wf_ak: [u64; WF_SLOTS]; // W, S or Y
var wf_at: [u64; WF_SLOTS];
@capacity(WF_SLOTS, fatal) var wf_seen_n: u64;
var wf_seen: [u64; WF_SLOTS];
var wf_seen_kind: [u64; WF_SLOTS];
var wf_seen_addr: [u64; WF_SLOTS];
var wf_epochs: [u64; WF_ITEMS];
@capacity(WF_ITEMS, fatal) var wf_en: u64;
fn wf_add(block: u64, kind: u64, text: u64) -> u64 {
    let i = 0;
    while i < wf_addn fuel WF_SLOTS {
        if wf_ab[i] == block && wf_ak[i] == kind && wf_eq(wf_at[i], text) { return 0; }
        i = i + 1;
    }
    if wf_addn >= WF_SLOTS { wf_die(3); }
    wf_ab[wf_addn] = block; wf_ak[wf_addn] = kind; wf_at[wf_addn] = text;
    wf_addn = wf_addn + 1; return 0;
}
fn wf_proof_add(block: u64, nodes: u64) -> u64 {
    let m = j_len(nodes);
    if m > WF_SLOTS { return wf_die(3); }
    let i = 0;
    while i < m fuel WF_SLOTS {
        wf_add(block, 'W', wf_jhex(j_at(nodes, i), 0)); i = i + 1;
    }
    return 0;
}
fn wf_proofs() -> u64 {
    let lo = 0; wf_method = 0; let batch = wf_batch; let it = 0;
    if batch == 0 || batch > WF_ITEMS { return wf_die(2); }
    while lo < wf_reqn && lo < WF_ITEMS && it < WF_ITEMS fuel WF_ITEMS {
        it = it + 1;
        let hi = lo + batch; if hi > wf_reqn { hi = wf_reqn; }
        let request = wf_proof_json(lo, hi); let n = wf_n;
        wf_post(request, n, lo, hi);
        let i = lo;
        while i < hi fuel WF_ITEMS {
            let r = wf_response[i]; wf_proof_add(wf_rb[i], j_get_buf(r, bufaddr(wf_s0_rewrite), 12));
            // Follow request-slot ordering, not server response ordering.
            let s = 0; let sp = j_get_buf(r, bufaddr(wf_s1_rewrite), 12);
            while s < wf_sn fuel WF_SLOTS {
                if wf_sr[s] == i {
                    let k = 0; let m = j_len(sp);
                    if m > WF_SLOTS { return wf_die(3); }
                    while k < m fuel WF_SLOTS {
                        let item = j_at(sp, k);
                        if wf_eq(wf_word(j_get_buf(item, bufaddr(wf_s2_rewrite), 3)), wf_ss[s]) { wf_proof_add(wf_rb[i], j_get_buf(item, bufaddr(wf_s3_rewrite), 5)); }
                        k = k + 1;
                    }
                }
                s = s + 1;
            }
            i = i + 1;
        }
        lo = hi;
    }
    return 0;
}
fn wf_emit_add(block: u64, post: u64) -> u64 {
    // Proofs precede prestate S; poststate Y precedes R, exactly once.
    let pass = 0;
    while pass < 2 fuel 2 {
        let i = 0;
        while i < wf_addn fuel WF_SLOTS {
            let kind = wf_ak[i];
            if wf_ab[i] == block && ((post == 1 && pass == 0 && kind == 'Y') || (post == 0 && ((pass == 0 && kind == 'W') || (pass == 1 && kind == 'S')))) {
                wf_c(kind); wf_c(' '); wf_text(wf_at[i]); wf_c(10);
            }
            i = i + 1;
        }
        pass = pass + 1;
    }
    return 0;
}
fn wf_inject() -> u64 {
    let f = 0;
    while f < wf_fn fuel WF_FILES {
        wf_scan = wf_files[f]; wf_size = wf_lens[f]; wf_pos = 0;
        let block = 0; let pre = 0; let post = 0; wf_n = 0; let it = 0;
        while it < WF_CAP && wf_line() fuel WF_CAP {
            it = it + 1;
            if wf_tag('B') { block = wf_decimal(wf_field(1)); pre = 0; post = 0; }
            if (wf_tag('H') || wf_tag('R')) && pre == 0 { wf_emit_add(block, 0); pre = 1; }
            if wf_tag('R') && post == 0 { wf_emit_add(block, 1); post = 1; }
            wf_line_out();
        }
        let n = wf_n;
        wf_copy(wf_mem(wf_files[f], n), wf_mem(wf_buf, n), n); wf_lens[f] = n; f = f + 1;
    }
    wf_addn = 0; return 0;
}
fn wf_observed(kind: u64, addr: u64, slot: u64) -> u64 {
    let i = 0;
    while i < wf_seen_n fuel WF_SLOTS {
        if wf_seen_kind[i] == kind && wf_eq(wf_seen_addr[i], addr) {
            if kind == 'A' || wf_eq(wf_seen[i], slot) { return 1; }
        }
        i = i + 1;
    }
    return 0;
}
fn wf_initial(epoch: u64) -> u64 {
    wf_scan = wf_files[0]; wf_size = wf_lens[0]; wf_pos = 0;
    let block = 0; let it = 0;
    while it < WF_CAP && wf_line() fuel WF_CAP {
        it = it + 1;
        if wf_tag('B') {
            block = wf_decimal(wf_field(1)); if block == 0 || block == U64_ALL { wf_die(2); }
            wf_seen_n = 0;
            if (block + 1) % epoch == 0 {
                if wf_en >= WF_ITEMS { wf_die(3); }
                wf_epochs[wf_en] = block; wf_en = wf_en + 1;
            }
        }
        if wf_tag('A') || wf_tag('S') {
            if wf_seen_n >= WF_SLOTS { wf_die(3); }
            let kind = load8(wf_mem(wf_fp[0], 1)); let addr = wf_addr(wf_field(1)); let slot = 0;
            if kind == 'S' { slot = wf_hex(wf_field(2), 64); }
            wf_seen_kind[wf_seen_n] = kind; wf_seen_addr[wf_seen_n] = addr; wf_seen[wf_seen_n] = slot;
            wf_seen_n = wf_seen_n + 1;
        }
        if wf_tag('X') || wf_tag('Z') {
            let addr = wf_addr(wf_field(1));
            if wf_observed('A', addr, 0) == 0 { wf_req(block, addr); }
        }
        if wf_tag('Y') {
            let addr = wf_addr(wf_field(1)); let slot = wf_hex(wf_field(2), 64);
            if wf_observed('S', addr, slot) == 0 { wf_slot(wf_req(block, addr), slot); }
        }
    }
    wf_proofs(); wf_inject(); wf_reqn = 0; wf_sn = 0; return 0;
}
fn wf_count(p: u64) -> u64 {
    let n = wfb_count(wf_mem(p, 64));
    if n == U64_ALL { wf_die(3); }
    return n;
}
fn wf_increment(p: u64) -> u64 {
    if wfb_increment(wf_mem(p, 64)) != 0 { wf_die(3); }
    return 0;
}
fn wf_committee() -> u64 {
    let e = 0;
    while e < wf_en fuel WF_ITEMS {
        let block = wf_epochs[e];
        let zero = wf_dup(bufaddr(wf_s4_rewrite), 64);
        let one = wf_dup(bufaddr(wf_s5_rewrite), 64);
        if block == 0 { return wf_die(2); }
        let n0 = wf_count(wf_storage(one, block - 1));
        let n1 = wf_count(wf_storage(one, block)); if n1 > n0 { n0 = n1; }
        if n0 > WF_SLOTS - 2 { wf_die(3); }
        let base = wf_dup(bufaddr(wf_s6_rewrite), 64);
        let req = wf_req(block, wf_dup(bufaddr(wf_s7_rewrite), 42));
        let i = 0;
        let limit = n0 + 2;
        while i < limit && i < WF_SLOTS fuel WF_SLOTS {
            let slot = base;
            if i == 0 { slot = zero; } else if i == 1 { slot = one; }
            let before = wf_storage(slot, block - 1); let after = wf_storage(slot, block);
            wf_n = 0; wf_bytes(bufaddr(wf_s8_rewrite), 43); wf_text(slot); wf_c(' '); wf_text(before);
            wf_add(block, 'S', wf_save());
            wf_n = 0; wf_bytes(bufaddr(wf_s9_rewrite), 43); wf_text(slot); wf_c(' '); wf_text(after);
            wf_add(block, 'Y', wf_save()); wf_slot(req, wf_dupm(slot, 64));
            if i >= 2 { wf_increment(base); }
            i = i + 1;
        }
        wf_proofs(); wf_inject(); wf_reqn = 0; wf_sn = 0; e = e + 1;
    }
    return 0;
}

