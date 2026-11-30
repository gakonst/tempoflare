// Launcher constants and local formatting helpers. No raw env/key diagnostics.
var v_HOME: [u8; 32] = "HOME";
var v_RPC: [u8; 32] = "RPC";
var v_BIN_DIR: [u8; 32] = "BIN_DIR";
var v_BIN: [u8; 32] = "BIN";
var v_CACHE: [u8; 32] = "CACHE";
var v_AGE: [u8; 32] = "AGE";
var v_SECRET: [u8; 32] = "SECRET";
var v_ON_REMOVED: [u8; 32] = "ON_REMOVED";
var v_TL_FOLLOW_BIN: [u8; 32] = "TL_FOLLOW_BIN";
var v_SNAP: [u8; 32] = "SNAP";
var v_RPC_WAIT: [u8; 32] = "RPC_WAIT";
var v_REFRESH: [u8; 32] = "REFRESH";
var v_DEVP2P: [u8; 32] = "DEVP2P";
var v_MEMPOOL: [u8; 32] = "MEMPOOL";
var v_MEMPOOL_PRE: [u8; 32] = "MEMPOOL_PRE";
var v_HTTP: [u8; 32] = "HTTP";
var v_RPC_RING: [u8; 32] = "RPC_RING";
var v_SPEC: [u8; 32] = "SPEC";
var v_BUILD_MS: [u8; 32] = "BUILD_MS";
var v_BLOCK_MS: [u8; 32] = "BLOCK_MS";
var v_RECW: [u8; 32] = "RECW";
var v_VXLOG: [u8; 32] = "VXLOG";
var v_GOSSIP: [u8; 32] = "GOSSIP";
var v_OVERLAP: [u8; 32] = "OVERLAP";
var v_STREAM: [u8; 32] = "STREAM";
var v_BP: [u8; 32] = "BP";
var v_DEVP2P_PEERS: [u8; 32] = "DEVP2P_PEERS";
var v_SECONDS_RUN: [u8; 32] = "SECONDS_RUN";
var v_TMO_MS: [u8; 32] = "TMO_MS";
var v_VERBOSE: [u8; 32] = "VERBOSE";
var v_DROP3: [u8; 32] = "DROP3";
var v_FETCH_MS: [u8; 32] = "FETCH_MS";
var v_DROP1: [u8; 32] = "DROP1";
var v_DROP1K: [u8; 32] = "DROP1K";
var v_ALONE_MS: [u8; 32] = "ALONE_MS";
var v_root: [u8; 32] = "TL_LAUNCHER_ROOT";
var v_default_rpc: [u8; 64] = "http://127.0.0.1:10005";
var v_default_bindir: [u8; 32] = "/mixnet/net/bin";
var v_default_age: [u8; 32] = "/devnet/bin/age";
var v_default_secret: [u8; 64] = "tempo-localnet-signing-key-secret";
var v_binary: [u8; 32] = "/sx_validator_full-";
var v_follower_binary: [u8; 32] = "/node_follow_full-";
var v_journal: [u8; 32] = "/../journal-";
var v_follow: [u8; 16] = "follow";
var v_dash: [u8; 2] = "-";
var v_zero: [u8; 2] = "0";
var v_one: [u8; 2] = "1";
var v_space: [u8; 2] = " ";
var v_nl: [u8; 2] = "\n";
var v_comma: [u8; 2] = ",";
var v_local: [u8; 8] = "local";
var v_tmpbase: [u8; 32] = "/tmp/tl-launcher-";
var v_null: [u8; 16] = "/dev/null";
var v_input: [u8; 16] = ".input";
var v_node: [u8; 16] = ".node";
var v_mempool: [u8; 16] = ".mempool";
var v_removed: [u8; 16] = ".removed";
var v_snap: [u8; 16] = ".snap";
var v_lock: [u8; 16] = ".lock";
var v_key: [u8; 32] = "/signing.key";
var v_share: [u8; 32] = "/signing.share";
var v_enode: [u8; 32] = "/enode.key";
var v_atomic: [u8; 32] = ".launcher-part-";
var v_capture: [u8; 16] = "/capture";
var v_parsed: [u8; 16] = "/parsed";
var v_decrypted: [u8; 16] = "/key";
var v_sh: [u8; 16] = "sh";
var v_nice: [u8; 16] = "nice";
var v_minus_n: [u8; 8] = "-n";
var v_git: [u8; 16] = "git";
var v_minus_C: [u8; 8] = "-C";
var v_revparse: [u8; 16] = "rev-parse";
var v_short: [u8; 16] = "--short";
var v_HEAD: [u8; 8] = "HEAD";
var v_mkdir: [u8; 16] = "mkdir";
var v_minus_p: [u8; 8] = "-p";
var v_curl: [u8; 16] = "curl";
var v_sf: [u8; 8] = "-sf";
var v_minus_m: [u8; 8] = "-m";
var v_minus_X: [u8; 8] = "-X";
var v_POST: [u8; 8] = "POST";
var v_minus_H: [u8; 8] = "-H";
var v_content: [u8; 64] = "content-type: application/json";
var v_data: [u8; 16] = "--data";
var v_request: [u8; 160] = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\",\"params\":[\"finalized\",false]}";
var v_build: [u8; 80] = "/scripts/node-devnet/build-validator.sh";
var v_seed: [u8; 16] = "seed/tlc";
var v_val_input: [u8; 80] = "/scripts/node-devnet/val-input.sh";
var v_feed: [u8; 80] = "/scripts/node-devnet/mempool-feed.sh";
var v_follow_script: [u8; 80] = "/scripts/mixnet/tl-follow.sh";
var v_result: [u8; 16] = "result";
var v_number: [u8; 16] = "number";
var v_timestamp: [u8; 16] = "timestamp";
var v_config: [u8; 16] = "config";
var v_Block: [u8; 8] = "Block";
var v_Time: [u8; 8] = "Time";
var v_b0: [u8; 8] = "b0";
var v_b: [u8; 2] = "b";
var v_t: [u8; 2] = "t";
var v_Dkey: [u8; 16] = "D key ";
var v_Dport: [u8; 16] = "D port ";
var v_Dforks: [u8; 16] = "D forks ";
var v_Dpeer: [u8; 16] = "D peer ";
var v_G: [u8; 4] = "G ";
var v_M: [u8; 4] = "M ";
var v_H: [u8; 4] = "H ";
var v_P: [u8; 4] = "P ";
var v_K: [u8; 4] = "K ";
var v_T: [u8; 4] = "T ";
var v_W: [u8; 4] = "W ";
var v_U: [u8; 8] = "U 1\n";
var v_O: [u8; 4] = "O ";
var v_Z: [u8; 4] = "Z ";
var v_I: [u8; 4] = "I ";
var v_error: [u8; 96] = "tl-launcher: operation failed (unactivated implementation; see gate notes)\n";
var v_warning: [u8; 80] = "tl-validator-full: cache top-up failed, starting from the cache\n";
var v_json_large: [u8; 96] = "tl-launcher: JSON input exceeds supported parser capacity (268435455 bytes)\n";
var v_cleanup_error: [u8; 80] = "tl-launcher: cleanup failed; prior status ";

fn vl_numenv(key: u64, def: u64) -> u64 { return lp_decimal(lp_default(key, lp_dec(def))); }
fn vl_line(tag: u64, value: u64) -> u64 { return lp_cat(lp_cat(tag, value), bufaddr(v_nl)); }
fn vl_optional(tag: u64, key: u64) -> u64 {
    let value = lp_get(key);
    if lp_len(value) == 0 { return bufaddr(lp_empty); }
    return vl_line(tag, value);
}
fn vl_lines(tag_str: u64, values_str: u64) -> u64 {
    let tn = lp_len(tag_str); let n = lp_len(values_str);
    if tn >= LP_CAP || n >= LP_CAP { return rt_fatal(70); }
    let tag = lp_sp(tag_str, tn); let values = lp_sp(values_str, n);
    let dst = rt_alloc(LP_CAP);
    let used = vl_lines_bytes(dst, LP_CAP, tag, tn, values, n);
    if used == U64_ALL { return rt_fatal(70); }
    return dst;
}
// Exact suffix length comes from the fixed tag or an owned byte slice.
@total @span(suffix, n) @pre(n < LP_CAP)
fn vl_suffix(node: u64, suffix: u64, n: u64) -> u64 {
    let m = j_len(node);
    if j_kind(node) != JNode.Str || m < n { return 0; }
    return flb_eq(j_sptr(node, m - n, n), suffix, n);
}

// These leaves have real caller-owned spans. They do not discover unknown
// C-string capacities, open files, fork, signal, or acquire allocator trust.
var vl_format_buf: [u8; 32];
var vl_cached_state: u64;
var vl_cached_value: u64;
var vl_cached_last: u64;

@total @span(p, cap) @pre(cap <= LP_CAP)
fn vl_cstrn(p: u64, cap: u64) -> u64 {
    let i = 0;
    while i < cap fuel LP_CAP {
        if load8(p + i) == 0 { return i; }
        i = i + 1;
    }
    return U64_ALL;
}

@total @span(dst, cap, src, n) @pre(cap <= LP_CAP && n < LP_CAP)
fn vl_append(dst: u64, cap: u64, used: u64, src: u64, n: u64) -> u64 {
    if used >= cap { return U64_ALL; }
    let room = cap - used;
    if n >= room { return U64_ALL; }
    // Keep the owned offset/capacity pair visible to the span checker;
    // the existing checked prefix returns exactly room bytes, not LP_CAP.
    let tail = flb_prefix(dst + used, cap - used, room);
    flb_copy(tail, room, src, n);
    return used + n;
}

@total @span(dst, cap) @pre(cap <= LP_CAP)
fn vl_append_num(dst: u64, cap: u64, used: u64, value: u64) -> u64 {
    if flb_fmt(bufaddr(vl_format_buf), 32, value, 10) != 0 { return U64_ALL; }
    let n = vl_cstrn(bufaddr(vl_format_buf), 32);
    if n >= 32 { return U64_ALL; }
    return vl_append(dst, cap, used, bufaddr(vl_format_buf), n);
}

// Serialize nonempty comma-separated fields directly into one real owned
// output span. Whitespace is data here (unlike RPC shell-IFS tokenization).
@total @span(dst, cap, tag, tn, values, n) @pre(cap <= LP_CAP && tn < LP_CAP && n < LP_CAP)
fn vl_lines_bytes(dst: u64, cap: u64, tag: u64, tn: u64, values: u64, n: u64) -> u64 {
    let i = 0; let used = 0; let fields = 0;
    if cap == 0 { return U64_ALL; }
    store8(dst, 0);
    while i < n && fields < LP_CAP fuel LP_CAP {
        fields = fields + 1;
        let start = i;
        i = lp_find_byte(values, n, i, ',');
        if i > start && i <= n {
            if start > n { return U64_ALL; }
            let part_n = i - start;
            let part = flb_prefix(values + start, n - start, part_n);
            used = vl_append(dst, cap, used, tag, tn);
            if used == U64_ALL { return U64_ALL; }
            used = vl_append(dst, cap, used, part, part_n);
            if used == U64_ALL { return U64_ALL; }
            used = vl_append(dst, cap, used, bufaddr(v_nl), 1);
            if used == U64_ALL { return U64_ALL; }
        }
        if i >= n { break; }
        i = i + 1;
    }
    if i < n { return U64_ALL; }
    return used;
}

@total fn vl_rpc_sep(c: u64) -> u64 {
    return c == ',' || c == ' ' || c == 9 || c == 10;
}
// Output is the actual [start,end) token interval. An empty interval means
// exhaustion. Carriage return deliberately remains data, like shell IFS.
@total @span(p, n, out, 16) @pre(n < LP_CAP)
fn vl_rpc_token(p: u64, n: u64, offset: u64, out: u64) -> u64 {
    let i = offset;
    if i > n { i = n; }
    while i < n fuel LP_CAP {
        if vl_rpc_sep(load8(p + i)) == 0 { break; }
        i = i + 1;
    }
    let start = i;
    while i < n fuel LP_CAP {
        if vl_rpc_sep(load8(p + i)) != 0 { break; }
        i = i + 1;
    }
    store64(out, start);
    store64(out + 8, i);
    return i;
}

// Projection only: the legacy caller owns parser-child isolation and I/O.
// Reuse lib/json's existing bounded parser/accessors; no second JSON parser.
@total @span(dst, cap) @pre(cap <= LP_CAP)
fn vl_json_project(mode: u64, root: u64, dst: u64, cap: u64) -> u64 {
    if mode == 0 {
        let result = j_get_buf(root, bufaddr(v_result), 6);
        if result == 0 { return U64_ALL; }
        let h = 0;
        if j_kind(result) != JNode.Null {
            let number = j_get_buf(result, bufaddr(v_number), 6);
            if number != 0 { h = j_hex_u64(number); }
        }
        return vl_append_num(dst, cap, 0, h);
    }
    let timestamp = j_get_buf(root, bufaddr(v_timestamp), 9); let gt = 0;
    if j_kind(timestamp) == JNode.Str { gt = j_hex_u64(timestamp); }
    if j_kind(timestamp) == JNode.Num { gt = j_num(timestamp); }
    let used = vl_append_num(dst, cap, 0, gt);
    if used == U64_ALL { return U64_ALL; }
    used = vl_append(dst, cap, used, bufaddr(v_space), 1);
    if used == U64_ALL { return U64_ALL; }
    let prefix = used;
    let config = j_get_buf(root, bufaddr(v_config), 6);
    let count = j_len(config); let i = 0;
    if count > J_STEPS { return U64_ALL; }
    while i < count && i < J_STEPS fuel J_STEPS {
        let key = j_key(config, i); let value = j_val(config, i); i = i + 1;
        if j_kind(value) != JNode.Num { continue; }
        let tag = 0;
        if vl_suffix(key, bufaddr(v_Block), 5) { tag = 1; }
        if vl_suffix(key, bufaddr(v_Time), 4) { tag = 2; }
        if tag != 0 {
            if used != prefix { used = vl_append(dst, cap, used, bufaddr(v_comma), 1); }
            if used == U64_ALL { return U64_ALL; }
            // Keep each real one-byte source span, rather than merge
            // two array addresses into an untracked scalar pointer.
            if tag == 1 { used = vl_append(dst, cap, used, bufaddr(v_b), 1); }
            else { used = vl_append(dst, cap, used, bufaddr(v_t), 1); }
            if used == U64_ALL { return U64_ALL; }
            used = vl_append_num(dst, cap, used, j_num(value));
            if used == U64_ALL { return U64_ALL; }
        }
    }
    if used == prefix { used = vl_append(dst, cap, used, bufaddr(v_b0), 2); }
    return used;
}

// Preserve cache grammar and the original strict digit threshold. Grouping
// (c - '0') intentionally fixes the old intermediate-overflow SIGILL for
// near-max heights. The I/O wrapper owns chunk boundaries and EOF.
@total @span(p, n) @pre(n <= 65536)
fn vl_cache_chunk(p: u64, n: u64) -> u64 {
    let state = vl_cached_state; let value = vl_cached_value;
    let last = vl_cached_last; let i = 0;
    while i < n fuel 65536 {
        let c = load8(p + i); i = i + 1;
        if c == 10 {
            if state >= 2 && state <= 4 { last = value; }
            state = 0; value = 0; continue;
        }
        if state == 0 {
            if c == ' ' || c == 9 { continue; }
            if c == 'B' { state = 1; } else { state = 5; }
        } else if state == 1 {
            if c == ' ' || c == 9 { state = 2; } else { state = 5; }
        } else if state == 2 || state == 3 {
            if state == 2 && (c == ' ' || c == 9) { continue; }
            if c >= '0' && c <= '9' && value < 1844674407370955161 {
                value = value * 10 + (c - '0'); state = 3;
            } else { state = 4; }
        }
    }
    vl_cached_state = state; vl_cached_value = value;
    vl_cached_last = last; return 0;
}

@total @span(p, n, out, cap) @pre(n <= 4096 && cap >= 65)
fn vl_key_plain(p: u64, n: u64, out: u64, cap: u64) -> u64 {
    let i = 0; let count = 0;
    while i < n fuel 4096 {
        let c = load8(p + i); store8(p + i, 0); i = i + 1;
        if c == ' ' || c == 10 { continue; }
        if count >= 66 { return 1; }
        if count >= 2 {
            store8(out + count - 2, c);
        }
        count = count + 1;
    }
    store8(out + 64, 0); return count != 66;
}

@total @span(p, 32, out, cap) @pre(cap >= 65)
fn vl_key_hex(p: u64, out: u64, cap: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        let byte = load8(p + i); store8(p + i, 0);
        let hi = byte / 16; let lo = byte % 16;
        let hc = '0' + hi; let lc = '0' + lo;
        if hi >= 10 { hc = 'a' + hi - 10; }
        if lo >= 10 { lc = 'a' + lo - 10; }
        store8(out + 2 * i, hc); store8(out + 2 * i + 1, lc); i = i + 1;
    }
    store8(out + 64, 0); return 0;
}

@total @span(p, n) @pre(n <= 4096)
fn vl_zero(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4096 { store8(p + i, 0); i = i + 1; }
    return 0;
}
