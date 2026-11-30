// Live fetch orchestration. Only explicitly marked leaves are checked;
// Linux ABI adapters and delegated helper behavior remain outside them.
// Limits (fail closed): 64 MiB/file, 1 MiB/string, 1024 blocks/batch,
// 4096 remembered proof sets, signed-63-bit heights, 16 MiB scratch/turn.
var fl_rpc: u64;
var fl_root: u64;
var fl_node: u64;
var fl_source: u64;
var fl_crypto: u64;
var fl_tlc: u64;
var fl_build_stdin: u64;
var fl_proofs: u64;
var fl_poll: u64;
var fl_batch: u64;
var fl_fin: u64;
var fl_witness: u64;
var fl_keep: u64;
var fl_epoch: u64;
var fl_next: u64;
var fl_end: u64;
var fl_last: u64;
var fl_held: u64;
var fl_pseen: u64;
var fl_request: u64;
var fl_response: u64;
var fl_result: u64;
var fl_q: u64;
var fl_raw: u64;
var fl_s: u64;
var fl_w: u64;
var fl_fixlog: u64;
var fl_want: u64;
var fl_new: u64;
var fl_norm: u64;
var fl_want2: u64;
var fl_statebin: u64;
var fl_grindbin: u64;
var fl_seen_height: [u64; 1101];
var fl_seen_valid: [u64; 1101];
var fl_seen_hash: [u8; 145332];
var fl_fh: [u64; 1024];
var fl_fc: [u64; 1024];
var fl_fp: [u64; 1024];
var fl_fn: u64;
var fl_token_end: u64;
var fl_proof_scan: [u8; 24];

fn fl_hexnum(n: u64) -> u64 { return fl_cat(bufaddr(fls_hexpre), fl_fmt(n, 16)); }
@total @span(p, n) @pre(n <= FL_FILE) fn fl_line_end(p: u64, n: u64, i: u64) -> u64 {
    while i < n fuel FL_FILE { if load8(p + i) == 10 { break; } i = i + 1; } return i;
}
// Span covers the actual response/file, not an assumed C-string extent.
@span(p, n) fn fl_token(p: u64, n: u64, i: u64) -> u64 {
    if n > FL_FILE || i > n { return fl_die(70); }
    let start = i;
    i = flb_token_end(p, n, i);
    if i < start || i > n { return fl_die(70); }
    fl_token_end = i; return fl_copy(p + start, i - start);
}
@total @span(p, n) @pre(n <= FL_FILE) fn fl_skip_space(p: u64, n: u64, i: u64) -> u64 {
    while i < n fuel FL_FILE { let c = load8(p + i); if c != 32 && c != 9 { break; } i = i + 1; } return i;
}
@span(p, n) fn fl_trim(p: u64, n: u64) -> u64 {
    if n > FL_FILE { return fl_die(70); }
    let k = flb_trim_end(p, n); if k > n { return fl_die(70); }
    return fl_copy(p, k);
}
fn fl_jq(input: u64, output: u64, mode: u64, program: u64) -> u64 {
    fl_args(bufaddr(fls_jq)); fl_arg(mode); fl_arg(program);
    return fl_run(input, output, 0, 120000);
}
fn fl_jqtext(input: u64, program: u64) -> u64 {
    if fl_jq(input, fl_q, bufaddr(fls_jq_r), program) != 0 { return fl_die(1); }
    let n = fl_load(fl_q); return fl_trim(fl_dat(n), n);
}
fn fl_rpc_call(method: u64, params: u64, timeout: u64) -> u64 {
    let body = fl_cat(fl_cat(fl_cat(fl_cat(bufaddr(fls_rpc_prefix), method), bufaddr(fls_rpc_mid)), params), bufaddr(fls_rpc_end));
    let bn = fl_len(body); fl_save(fl_request, fl_sp(body, bn), bn);
    if fl_post(timeout) != 0 {
        fl_text(2, bufaddr(fls_rpc_error_pre)); fl_text(2, method); fl_text(2, bufaddr(fls_rpc_error_end)); return fl_die(1);
    }
    if fl_jq(fl_response, fl_result, bufaddr(fls_jq_r), bufaddr(fls_q_result)) != 0 { return fl_die(1); }
    return 0;
}
fn fl_post(timeout: u64) -> u64 {
    let i = 0;
    while i < 20 fuel 20 {
        fl_args(bufaddr(fls_curl)); fl_arg(bufaddr(fls_curl_flags)); fl_arg(bufaddr(fls_curl_m)); fl_arg(timeout);
        fl_arg(bufaddr(fls_curl_X)); fl_arg(bufaddr(fls_POST)); fl_arg(bufaddr(fls_curl_H)); fl_arg(bufaddr(fls_ctype));
        fl_arg(bufaddr(fls_curl_data)); fl_arg(fl_cat(bufaddr(fls_at), fl_request)); fl_arg(fl_rpc);
        if fl_run(0, fl_response, 0, 65000) == 0 { return 0; }
        i = i + 1; if i < 20 { fl_pause(1000); }
    }
    return 1;
}
fn fl_head() -> u64 {
    fl_rpc_call(bufaddr(fls_head_method), bufaddr(fls_params_empty), bufaddr(fls_30));
    let n = fl_load(fl_result); return fl_num(fl_trim(fl_dat(n), n));
}
fn fl_field(height: u64, field: u64) -> u64 {
    let params = fl_cat(fl_cat(bufaddr(fls_block_pre), fl_hexnum(height)), bufaddr(fls_block_end));
    fl_rpc_call(bufaddr(fls_block_method), params, bufaddr(fls_30));
    return fl_jqtext(fl_result, field);
}
// Preserve shell's ordering and descendant finalization rule. The jq sort
// is data parsing, not shell orchestration. Store certificate rows in TL.
fn fl_fins(first: u64, count: u64) -> u64 {
    let req = bufaddr(fls_open); let i = 0;
    // Callers pass a signed-63-bit height and at most BATCH <= 1024 blocks.
    if count > 1024 || first > 9223372036854775807 { return fl_die(70); }
    while i < count fuel 1024 {
        if i != 0 { req = fl_cat(req, bufaddr(fls_comma)); }
        let h = fl_fmt(first + i, 10);
        req = fl_cat(req, fl_cat(fl_cat(fl_cat(fl_cat(bufaddr(fls_fin_pre), h), bufaddr(fls_fin_mid)), h), bufaddr(fls_fin_end)));
        i = i + 1;
    }
    req = fl_cat(req, bufaddr(fls_close)); let rn = fl_len(req); fl_save(fl_request, fl_sp(req, rn), rn);
    if fl_post(bufaddr(fls_60)) != 0 { fl_text(2, bufaddr(fls_fins_error)); return fl_die(1); }
    // Preserve response while the finalized-head request uses response.
    let rsn = fl_load(fl_response); fl_save(fl_raw, fl_dat(rsn), rsn);
    fl_rpc_call(bufaddr(fls_block_method), bufaddr(fls_final_params), bufaddr(fls_30));
    let fh = fl_num(fl_jqtext(fl_result, bufaddr(fls_q_number)));
    fl_args(bufaddr(fls_jq)); fl_arg(bufaddr(fls_jq_r)); fl_arg(bufaddr(fls_jq_argjson)); fl_arg(bufaddr(fls_fh)); fl_arg(fl_fmt(fh, 10)); fl_arg(bufaddr(fls_q_fins));
    if fl_run(fl_raw, fl_q, 0, 120000) != 0 { return fl_die(1); }
    let n = fl_load(fl_q); let d = fl_dat(n); fl_fn = 0; i = 0; let rounds = 0;
    while i < n && rounds < FL_FILE fuel FL_FILE {
        rounds = rounds + 1;
        let e = fl_line_end(d, n, i); if e < i || e > n { return fl_die(70); }
        if e == i { i = e + 1; continue; }
        if fl_fn >= 1024 { return fl_die(70); }
        let h = fl_num(fl_token(d, e, i)); i = fl_skip_space(d, e, fl_token_end);
        let cert = fl_token(d, e, i); i = fl_skip_space(d, e, fl_token_end);
        let parent = fl_token(d, e, i);
        fl_fh[fl_fn] = h; fl_fc[fl_fn] = cert; fl_fp[fl_fn] = parent; fl_fn = fl_fn + 1; i = e + 1;
    }
    return fl_fn;
}
@total fn fl_seen(height: u64) -> u64 {
    let i = height % 1101;
    if fl_seen_valid[i] != 0 && fl_seen_height[i] == height { return bufaddr(fl_seen_hash) + i * 132; }
    return 0;
}
@total @span(hash, n) fn fl_remember(height: u64, hash: u64, n: u64) -> u64 {
    if n > 130 { return 1; }
    let i = height % 1101;
    let p = bufaddr(fl_seen_hash) + i * 132;
    flb_copy(p, 132, hash, n);
    fl_seen_height[i] = height; fl_seen_valid[i] = 1;
    // Match rm "$((b - 1100))" precisely, including reorg replay.
    if height >= 1100 {
        let old = (height - 1100) % 1101;
        if fl_seen_height[old] == height - 1100 { fl_seen_valid[old] = 0; }
    }
    return 0;
}
fn fl_proof_call(input: u64) -> u64 {
    fl_args(bufaddr(fls_sh)); fl_arg(fl_cat(fl_root, bufaddr(fls_proofpath))); fl_arg(fl_rpc);
    // Proof helper failure is nonfatal, including its partial stdout.
    let st = fl_run(input, fl_q, 0, 3600000);
    let n = fl_load(fl_q); if fl_write(1, fl_dat(n), n) != 0 { return fl_die(2); }
    if st != 0 { fl_text(2, bufaddr(fls_proof_error)); } return 0;
}
// These stages accept only complete LF records. Every byte sent to
// fl_write is a checked subspan; file creation/error cleanup stays above.
@total @span(p, n) fn fl_proof_normalize(fd: u64, p: u64, n: u64, begin: u64, end: u64) -> u64 {
    if n > FL_FILE || end > n || begin > end { return 1; }
    let i = begin; let rounds = 0;
    while i < end && rounds < FL_FILE fuel FL_FILE {
        rounds = rounds + 1;
        let e = fl_line_end(p, end, i); let start = i;
        if e < i || e >= end { return 1; }
        if e - i >= 11 && flb_match_at(p, end, i, bufaddr(fls_missprefix), 11) != 0 { start = i + 11; }
        let upto = e + 1;
        if upto > n || start > upto { return 1; }
        if fl_write(fd, p + start, upto - start) != 0 { return 1; }
        i = upto;
    }
    return i != end;
}
@total @span(p, n, match, m) fn fl_proof_select(fd: u64, p: u64, n: u64, match: u64, m: u64) -> u64 {
    if n > FL_FILE || m >= FL_STR { return 1; }
    let i = 0; let rounds = 0;
    while i < n && rounds < FL_FILE fuel FL_FILE {
        rounds = rounds + 1;
        let e = fl_line_end(p, n, i);
        if e < i || e >= n { return 1; }
        let upto = e + 1;
        if upto > n || i > upto { return 1; }
        if flb_has(p + i, e - i, match, m) != 0 && fl_write(fd, p + i, upto - i) != 0 { return 1; }
        i = upto;
    }
    return i != n;
}
fn fl_proof_new() -> u64 {
    if fl_len(fl_proofs) == 0 || fl_last == U64_ALL { return 0; }
    // Missing/nonregular log behaves like shell -f. Never create it.
    if fl_sys(4, fl_proofs, bufaddr(fl_st), 0, 0) != 0 { return 0; }
    if (load64(bufaddr(fl_st) + 24) & 61440) != 32768 { return 0; }
    let n = fl_load(fl_proofs); let d = fl_dat(n);
    if flb_proof_tail(d, n, fl_pseen, bufaddr(fl_proof_scan)) != 0 { return fl_die(70); }
    let lines = load64(bufaddr(fl_proof_scan)); let begin = load64(bufaddr(fl_proof_scan) + 8); let end = load64(bufaddr(fl_proof_scan) + 16);
    if lines <= fl_pseen { return 0; }
    // flb_proof_tail's records: begin <= end <= n.
    if begin > end || end > n || begin > n { return fl_die(70); }
    fl_pseen = lines; fl_save(fl_new, d + begin, end - begin);
    // Strip only a leading proof_miss, matching sed. Keep complete lines.
    let fd = sys_open(fl_norm, 524865, 384); if fl_bad(fd) { return fl_die(74); }
    if fl_proof_normalize(fd, d, n, begin, end) != 0 { return fl_die(74); }
    sys_close(fd);
    // jq errors in original sed|jq|cat|awk pipeline do not fail proofs().
    fl_args(bufaddr(fls_jq)); fl_arg(bufaddr(fls_jq_c)); fl_arg(bufaddr(fls_q_miss));
    fl_run(fl_norm, fl_want2, bufaddr(fls_nullpath), 120000);
    let old_n = fl_load(fl_want);
    let old = rt_mmap(FL_FILE);
    if flb_copy_bytes(old, fl_dat(old_n), old_n) != 0 { return fl_die(70); }
    let n2 = fl_load(fl_want2);
    fd = sys_open(fl_norm, 524865, 384); if fl_bad(fd) { return fl_die(74); }
    let failed = fl_write(fd, old, old_n); if failed == 0 { failed = fl_write(fd, fl_dat(n2), n2); }
    sys_close(fd); fl_sys(11, old, FL_FILE, 0, 0); if failed != 0 { return fl_die(74); }
    fl_args(bufaddr(fls_jq)); fl_arg(bufaddr(fls_jq_R)); fl_arg(bufaddr(fls_jq_s)); fl_arg(bufaddr(fls_jq_r));
    fl_arg(bufaddr(fls_jq_argjson)); fl_arg(bufaddr(fls_Karg)); fl_arg(fl_fmt(fl_keep, 10)); fl_arg(bufaddr(fls_q_keep));
    if fl_run(fl_norm, fl_want, 0, 120000) != 0 { return fl_die(1); }
    let n3 = fl_load(fl_new); fd = sys_open(fl_norm, 524865, 384); if fl_bad(fd) { return fl_die(74); }
    let match = fl_cat(fl_cat(bufaddr(fls_proof_match_pre), fl_hexnum(fl_last)), bufaddr(fls_proof_match_end));
    let mn = fl_len(match);
    if fl_proof_select(fd, fl_dat(n3), n3, fl_sp(match, mn), mn) != 0 { return fl_die(74); }
    sys_close(fd); return fl_proof_call(fl_norm);
}
fn fl_again() -> u64 {
    if fl_last == U64_ALL { return 0; } fl_load(fl_want); if fl_n == 0 { return 0; }
    fl_args(bufaddr(fls_jq)); fl_arg(bufaddr(fls_jq_c)); fl_arg(bufaddr(fls_jq_arg)); fl_arg(bufaddr(fls_barg));
    fl_arg(fl_hexnum(fl_last)); fl_arg(bufaddr(fls_q_again));
    if fl_run(fl_want, fl_norm, 0, 120000) != 0 { return fl_die(1); }
    return fl_proof_call(fl_norm);
}
fn fl_build_state(grind: u64) -> u64 {
    // TLC keeps the historical file-list frontend contract. Only explicit
    // TL0C with no TLC selects framed stdin; never probe or retry a mode.
    if fl_build_stdin == 1 {
        fl_args(bufaddr(fls_env)); fl_arg(fl_cat(bufaddr(fls_TL0C_eq), fl_tlc));
        fl_arg(bufaddr(fls_sh)); fl_arg(fl_cat(fl_root, bufaddr(fls_buildpath)));
        fl_arg(bufaddr(fls_o)); if grind == 0 { fl_arg(fl_statebin); } else { fl_arg(fl_grindbin); }
    } else {
        fl_args(fl_tlc); fl_arg(bufaddr(fls_build0));
    }
    fl_arg(fl_cat(fl_source, bufaddr(fls_rt))); fl_arg(fl_cat(fl_source, bufaddr(fls_hex)));
    fl_arg(fl_cat(fl_crypto, bufaddr(fls_keccak))); fl_arg(fl_cat(fl_crypto, bufaddr(fls_keccakf)));
    fl_arg(fl_cat(fl_source, bufaddr(fls_mem)));
    fl_arg(fl_cat(fl_source, bufaddr(fls_shared_rlp))); fl_arg(fl_cat(fl_source, bufaddr(fls_rlp)));
    fl_arg(fl_cat(fl_source, bufaddr(fls_vectors)));
    if grind == 0 {
        fl_arg(fl_cat(fl_source, bufaddr(fls_nonce_unit)));
        fl_arg(fl_cat(fl_source, bufaddr(fls_iface))); fl_arg(fl_cat(fl_source, bufaddr(fls_witness_tl)));
        fl_arg(fl_cat(fl_source, bufaddr(fls_store))); fl_arg(fl_cat(fl_source, bufaddr(fls_state_api)));
        fl_arg(fl_cat(fl_source, bufaddr(fls_state_driver)));
    } else { fl_arg(fl_cat(fl_source, bufaddr(fls_grind_driver))); }
    if fl_build_stdin == 0 {
        fl_arg(bufaddr(fls_o)); if grind == 0 { fl_arg(fl_statebin); } else { fl_arg(fl_grindbin); }
    }
    let st = fl_run(0, bufaddr(fls_nullpath), 0, 3600000); if st != 0 { return fl_die(st); } return 0;
}
fn fl_fetch(count: u64) -> u64 {
    fl_args(bufaddr(fls_sh));
    if fl_witness == 1 { fl_arg(fl_cat(fl_node, bufaddr(fls_witness))); } else { fl_arg(fl_cat(fl_node, bufaddr(fls_fetch))); }
    fl_arg(fl_rpc); fl_arg(fl_fmt(fl_next, 10)); fl_arg(fl_fmt(count, 10));
    let dest = fl_raw; if fl_witness == 1 { dest = fl_w; }
    let st = fl_run(0, dest, 0, 3600000); if st != 0 { return fl_die(st); }
    if fl_witness == 1 {
        fl_args(bufaddr(fls_sh)); fl_arg(fl_cat(fl_node, bufaddr(fls_state))); fl_arg(fl_rpc); fl_arg(fl_w);
        st = fl_run(0, fl_s, 0, 3600000); if st != 0 { return fl_die(st); }
        fl_args(bufaddr(fls_sh)); fl_arg(fl_cat(fl_node, bufaddr(fls_fix))); fl_arg(fl_rpc); fl_arg(fl_statebin); fl_arg(fl_grindbin); fl_arg(fl_s);
        if fl_run(0, 0, fl_fixlog, 3600000) != 0 { let n = fl_load(fl_fixlog); if fl_write(2, fl_dat(n), n) != 0 { return fl_die(2); } }
    }
    return 0;
}
// Validate/read all rows before exposing this batch, as shell writes batch
// and updates its hash files before cat. R Z insertion uses current B height.
fn fl_emit() -> u64 {
    let path = fl_raw; if fl_witness == 1 { path = fl_s; }
    let n = fl_load(path); let d = fl_dat(n); let i = 0; let current = U64_ALL; fl_last = U64_ALL;
    // fl_data remains stable across both passes; hash slots copy strings.
    let rounds = 0;
    while i < n && rounds < FL_FILE fuel FL_FILE {
        rounds = rounds + 1;
        let e = fl_line_end(d, n, i); if e < i || e > n { return fl_die(70); }
        if e > i + 1 && i + 1 < n && load8(d + i) == 'B' && load8(d + i + 1) == 32 {
            current = fl_num(fl_token(d, e, i + 2)); let start = fl_skip_space(d, e, fl_token_end);
            let h = fl_token(d, e, start); let hn = fl_len(h);
            if fl_remember(current, fl_sp(h, hn), hn) != 0 { return fl_die(70); } fl_last = current;
        }
        i = e + 1;
    }
    if fl_fin == 0 && fl_witness == 0 {
        if fl_write(1, d, n) != 0 { return fl_die(2); } return 0;
    }
    i = 0; current = U64_ALL; rounds = 0;
    while i < n && rounds < FL_FILE fuel FL_FILE {
        rounds = rounds + 1;
        let e = fl_line_end(d, n, i); if e < i || e > n { return fl_die(70); }
        let tag = load8(d + i); let drop = 0;
        if e > i + 1 && i + 1 < n && load8(d + i + 1) == 32 {
            if tag == 'B' { current = fl_num(fl_token(d, e, i + 2)); }
            if fl_witness == 1 && (tag == 'H' || tag == 'X' || tag == 'Y' || tag == 'Z') { drop = 1; }
            if drop == 0 && fl_fin == 1 && tag == 'R' {
                let j = 0; let cert = bufaddr(fl_empty);
                while j < fl_fn fuel 1024 { if fl_fh[j] == current { cert = fl_fc[j]; break; } j = j + 1; }
                if fl_eq(cert, bufaddr(fls_dash)) == 0 {
                    if fl_text(1, bufaddr(fls_Zline)) != 0 || fl_text(1, cert) != 0 || fl_text(1, bufaddr(fls_nl)) != 0 { return fl_die(2); }
                }
            }
        }
        if drop == 0 {
            if fl_write(1, d + i, e - i) != 0 || fl_text(1, bufaddr(fls_nl)) != 0 { return fl_die(2); }
        }
        i = e + 1;
    }
    return 0;
}
fn fl_poll_wait() -> u64 {
    fl_args(bufaddr(fls_sleep)); fl_arg(fl_poll);
    // Bound pathological/infinite sleeps to 25 hours, with group cleanup.
    let status = fl_run(0, 0, 0, 90000000);
    if status != 0 { return fl_die(status); } return 0;
}
fn fl_poll_loop() -> u64 {
    let polls = 0;
    while polls < 1073741824 && (fl_end == 0 || fl_next < fl_end) fuel 1073741824 {
        polls = polls + 1;
        // Permanent config/paths/env are below floor. Reset every poll so
        // following forever does not retain argv/JSON strings indefinitely.
        fl_used = fl_floor; fl_proof_new();
        let count = fl_batch;
        if fl_end != 0 && fl_next < fl_end && count > fl_end - fl_next { count = fl_end - fl_next; }
        let parent = bufaddr(fl_empty);
        if fl_fin == 1 {
            count = fl_fins(fl_next, count);
            if count == 0 { fl_poll_wait(); continue; }
            parent = fl_fp[0]; if fl_eq(parent, bufaddr(fls_dash)) { parent = bufaddr(fl_empty); }
        } else {
            let head = fl_head();
            if fl_next > head { fl_poll_wait(); continue; }
            if head - fl_next + 1 < count { count = head - fl_next + 1; }
        }
        let previous = wsub(fl_next, 1); let seen = fl_seen(previous);
        if seen != 0 && fl_len(parent) == 0 { parent = fl_field(fl_next, bufaddr(fls_q_parent)); }
        if seen != 0 && fl_eq(parent, seen) == 0 {
            let k = previous; let steps = 0;
            // At most 1101 cached heights below previous are consecutive.
            while steps < 1101 && k > 0 && fl_seen(k) != 0 fuel 1101 {
                steps = steps + 1;
                let h = fl_field(k, bufaddr(fls_q_hash));
                if fl_eq(h, bufaddr(fls_null)) { k = U64_ALL; break; }
                if fl_eq(h, fl_seen(k)) { break; } k = k - 1;
            }
            if k == U64_ALL || k == previous {
                if fl_held != fl_next {
                    fl_text(2, bufaddr(fls_parent_pre)); fl_text(2, fl_fmt(fl_next, 10)); fl_text(2, bufaddr(fls_parent_mid));
                    fl_text(2, parent); fl_text(2, bufaddr(fls_parent_not)); fl_text(2, fl_fmt(previous, 10)); fl_text(2, bufaddr(fls_parent_end));
                }
                fl_held = fl_next; fl_poll_wait(); continue;
            }
            fl_text(2, bufaddr(fls_reorg_pre)); fl_text(2, fl_fmt(fl_next, 10)); fl_text(2, bufaddr(fls_reorg_mid)); fl_text(2, fl_fmt(k + 1, 10)); fl_text(2, bufaddr(fls_nl));
            fl_next = k + 1; continue;
        }
        fl_held = U64_ALL; fl_fetch(count); fl_emit(); fl_again();
        if count > 9223372036854775807 || fl_next > 9223372036854775807 - count { return fl_die(64); } fl_next = wadd(fl_next, count);
    }
    if polls >= 1073741824 { return fl_die(70); }
    return 0;
}
