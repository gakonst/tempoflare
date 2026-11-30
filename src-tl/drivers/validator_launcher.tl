// Genuine launcher entrypoint, NOT wired into the original launch script.
// Static source only: compile/native/differential gates have NOT run.
// Usage: validator-launcher SLOT GENESIS [JOURNAL]
// New staging requirement: TL_LAUNCHER_ROOT absolute repository root.
// Source list: rt, sys, fetch_live/bytes, exec/span, lib/json, launcher/linux,
// launcher/config, this file. Root is not guessed from cwd or PATH.
var vl_root: u64; var vl_slot: u64; var vl_genesis: u64;
var vl_journal: u64; var vl_bindir: u64; var vl_binary: u64;
var vl_rpcs: u64; var vl_rpc: u64; var vl_best: u64;
var vl_cache: u64; var vl_node: u64; var vl_temp: u64;
var vl_capture: u64; var vl_parsed: u64; var vl_keyfile: u64;
var vl_null: u64; var vl_sk: u64; var vl_commit: u64;
var vl_feed_pid: u64; var vl_refresh_pid: u64;
var vl_age: u64; var vl_secret: u64;
var vl_cleanup_failed: u64;
var vl_cleanup_causebuf: [u8; 24];
var vl_data: [u8; LP_CAP];
var vl_keybuf: [u8; 4096];
var vl_skbuf: [u8; 65];
var vl_copytemp: u64; var vl_portstr: u64;
var vl_rpc_interval: [u8; 16];

fn vl_command(script: u64) -> u64 {
    lp_args(); lp_arg(bufaddr(v_sh)); lp_arg(lp_cat(vl_root, script)); return 0;
}
fn vl_run(outfd: u64, errfd: u64, timeout: u64) -> u64 {
    return lp_wait(lp_spawn(vl_null, outfd, errfd), timeout);
}
fn vl_openout(path: u64) -> u64 { return lp_age_fd(sys_open(path, 524865, 384)); }
fn vl_capture_file(timeout: u64) -> u64 {
    let fd = vl_openout(vl_capture);
    if lp_bad(fd) { return 1; }
    let st = vl_run(fd, vl_null, timeout); sys_close(fd);
    // Even an interrupted transfer must not disguise an already oversized
    // body as an unavailable endpoint and silently select a lower head.
    if lp_path_abi(4, vl_capture, 0) == 0 {
        if load64(bufaddr(lp_stat) + 48) >= JS_CAP { return 65; }
    }
    if st != 0 { return 1; }
    return 0;
}
fn vl_capture_run(timeout: u64) -> u64 {
    if vl_capture_file(timeout) != 0 { return 1; }
    return lp_read(vl_capture, bufaddr(vl_data), LP_CAP - 1);
}
// Parser input is NOT a launcher string. Map only in disposable parser
// child, read bounded chunks into the existing parser's supported JS_CAP
// span, and reserve one byte to distinguish EOF from capacity exhaustion.
// Return 65 explicitly for oversized input; never treat it as offline RPC.
@total fn vl_min(a: u64, b: u64) -> u64 {
    if a < b { return a; }
    return b;
}
fn vl_json_read(path: u64) -> u64 {
    let input = sys_open(path, 524288, 0);
    if lp_bad(input) { return 1; }
    // Use the same checked mapping path as js_read_all. Allocation failure
    // halts only this disposable parser child; its parent reports failure.
    js_in = rt_mmap(JS_CAP);
    let buf = js_ib();
    js_len = 0; let turns = 0; let result = 1;
    while turns < 1073741824 fuel 1073741824 {
        turns = turns + 1;
        let at = js_len;
        let take = vl_min(JS_CAP - at, 65536);
        let dst = flb_prefix(buf + at, JS_CAP - at, take);
        let r = syscall6(0, input, dst, take, 0, 0, 0);
        if r == LP_EINTR { continue; }
        if lp_bad(r) { break; }
        if r > take || r > 65536 { break; }
        if r == 0 { result = 0; break; }
        let next = at + r;
        if next >= JS_CAP { result = 65; break; }
        js_len = next;
    }
    sys_close(input);
    j_in = js_in; j_n = js_len; return result;
}
// Run strict existing JSON parser in a child: malformed peer JSON or number
// cannot abort the launcher. Output is bounded and private, not raw logs.
// mode 0 -> finalized height; mode 1 -> genesis timestamp + ordered forks.
fn vl_json(mode: u64, path: u64) -> u64 {
    let fd = vl_openout(vl_parsed);
    if lp_bad(fd) { return 1; }
    let pid = lp_fork();
    if pid == 0 {
        lp_unblock();
        syscall6(33, vl_null, 1, 0, 0, 0, 0);
        syscall6(33, vl_null, 2, 0, 0, 0, 0);
        let read_status = vl_json_read(path);
        if read_status != 0 { exit(read_status); }
        j_init();
        let root = j_parse();
        let output = rt_alloc(LP_CAP);
        let n = vl_json_project(mode, root, output, LP_CAP);
        if n == U64_ALL || n > LP_CAP { exit(1); }
        if lp_write(fd, output, n) != 0 { exit(1); }
        exit(0);
    }
    sys_close(fd);
    if lp_bad(pid) { return 1; }
    let status = lp_wait(pid, 10000);
    if status == 65 { return 65; }
    if status != 0 { return 1; }
    if lp_read(vl_parsed, bufaddr(vl_data), LP_CAP - 1) != 0 { return 1; }
    let got = lp_n;
    if got >= LP_CAP { return 1; }
    vl_data[got] = 0; return 0;
}
fn vl_pick(rounds: u64) -> u64 {
    let round = 0;
    while round < 1048576 fuel 1048576 {
        round = round + 1;
        vl_best = U64_ALL;
        if lp_eq(vl_rpcs, bufaddr(v_dash)) { return 1; }
        let n = lp_len(vl_rpcs); let i = 0; let tokens = 0;
        if n >= LP_CAP { return 1; }
        let rpcs = lp_sp(vl_rpcs, n);
        while i < n && tokens < LP_CAP fuel LP_CAP {
            tokens = tokens + 1;
            // Exact comma/IFS policy lives in the checked byte scanner.
            i = vl_rpc_token(rpcs, n, i, bufaddr(vl_rpc_interval));
            let start = load64(bufaddr(vl_rpc_interval));
            if start == i { break; }
            let endpoint = lp_slice(rpcs, n, start, i);
            lp_args(); lp_arg(bufaddr(v_curl)); lp_arg(bufaddr(v_sf));
            lp_arg(bufaddr(v_minus_m)); lp_arg(lp_dec(5));
            lp_arg(bufaddr(v_minus_X)); lp_arg(bufaddr(v_POST));
            lp_arg(bufaddr(v_minus_H)); lp_arg(bufaddr(v_content));
            lp_arg(bufaddr(v_data)); lp_arg(bufaddr(v_request)); lp_arg(endpoint);
            let captured = vl_capture_file(6000);
            if captured == 65 { return 65; }
            if captured != 0 { continue; }
            let parsed = vl_json(0, vl_capture);
            if parsed == 65 { return 65; }
            if parsed != 0 { continue; }
            let height = lp_decimal(bufaddr(vl_data));
            if vl_best == U64_ALL || height > vl_best {
                vl_best = height; vl_rpc = lp_assign(bufaddr(v_RPC), endpoint);
            }
        }
        if vl_best != U64_ALL { return 0; }
        if round >= rounds || lp_signal() != 0 { return 1; }
        lp_sleep(1000);
    }
    return 1;
}
// Streaming cache scan: last B record, including an unterminated last line.
// The accepted B height is unsigned decimal; nonstandard awk coercions not
// retained. Large transaction lines do not need to fit a line buffer.
fn vl_cache_height() -> u64 {
    let fd = sys_open(vl_cache, 524288, 0);
    if lp_bad(fd) { return 0; }
    vl_cached_state = 0; vl_cached_value = 0; vl_cached_last = 0;
    let it = 0;
    while it < 1073741824 fuel 1073741824 {
        it = it + 1;
        let r = syscall6(0, fd, bufaddr(lp_buf), 65536, 0, 0, 0);
        if r == LP_EINTR { continue; }
        if r == 0 {
            if vl_cached_state >= 2 && vl_cached_state <= 4 { vl_cached_last = vl_cached_value; }
            break;
        }
        if lp_bad(r) || r > 65536 { vl_cached_last = 0; break; }
        vl_cache_chunk(bufaddr(lp_buf), r);
    }
    sys_close(fd); return vl_cached_last;
}

fn vl_input(rpc: u64, outfd: u64, timeout: u64) -> u64 {
    vl_command(bufaddr(v_val_input)); lp_arg(vl_genesis); lp_arg(rpc);
    return vl_run(outfd, U64_ALL, timeout);
}
fn vl_prepare_input() -> u64 {
    if vl_cache_height() > 0 {
        let picked = vl_pick(2);
        if picked == 65 { return 65; }
        if picked == 0 {
            if vl_input(vl_rpc, vl_null, 20000) != 0 { lp_text(2, bufaddr(v_warning)); }
        }
        return lp_atomic(vl_cache, vl_node, vl_copytemp, bufaddr(lp_empty));
    }
    let picked = vl_pick(vl_numenv(bufaddr(v_RPC_WAIT), 10));
    if picked == 65 { return 65; }
    let endpoint = bufaddr(v_dash);
    if picked == 0 && vl_best > 0 {
        endpoint = vl_rpc;
        let first = vl_input(endpoint, vl_null, 0);
        if first != 0 { return first; }
    }
    let fd = vl_openout(vl_node);
    if lp_bad(fd) { return 1; }
    let st = vl_input(endpoint, fd, 0); sys_close(fd); return st;
}
fn vl_prefix(mempool: u64, port: u64) -> u64 {
    // Construct final order directly: D Z O I G U W T K P H M original.
    let prefix = bufaddr(lp_empty);
    if lp_eq(lp_default(bufaddr(v_DEVP2P), bufaddr(v_zero)), bufaddr(v_one)) {
        let parsed = vl_json(1, vl_genesis);
        if parsed != 0 { return parsed; }
        prefix = vl_line(bufaddr(v_Dkey), lp_cat(vl_slot, bufaddr(v_enode)));
        prefix = lp_cat(prefix, vl_line(bufaddr(v_Dport), lp_dec(port + 1)));
        prefix = lp_cat(prefix, vl_line(bufaddr(v_Dforks), bufaddr(vl_data)));
        prefix = lp_cat(prefix, vl_lines(bufaddr(v_Dpeer), lp_get(bufaddr(v_DEVP2P_PEERS))));
    }
    prefix = lp_cat(prefix, vl_optional(bufaddr(v_Z), bufaddr(v_STREAM)));
    prefix = lp_cat(prefix, vl_optional(bufaddr(v_O), bufaddr(v_OVERLAP)));
    prefix = lp_cat(prefix, vl_optional(bufaddr(v_I), bufaddr(v_BP)));
    prefix = lp_cat(prefix, vl_lines(bufaddr(v_G), lp_get(bufaddr(v_GOSSIP))));
    if lp_eq(lp_default(bufaddr(v_VXLOG), bufaddr(v_zero)), bufaddr(v_one)) { prefix = lp_cat(prefix, bufaddr(v_U)); }
    prefix = lp_cat(prefix, vl_optional(bufaddr(v_W), bufaddr(v_RECW)));
    prefix = lp_cat(prefix, vl_optional(bufaddr(v_T), bufaddr(v_BLOCK_MS)));
    prefix = lp_cat(prefix, vl_optional(bufaddr(v_K), bufaddr(v_BUILD_MS)));
    prefix = lp_cat(prefix, vl_optional(bufaddr(v_P), bufaddr(v_SPEC)));
    let http = lp_get(bufaddr(v_HTTP));
    if lp_len(http) != 0 {
        let ring = lp_get(bufaddr(v_RPC_RING));
        if lp_len(ring) != 0 { http = lp_cat(lp_cat(http, bufaddr(v_space)), ring); }
        prefix = lp_cat(prefix, vl_line(bufaddr(v_H), http));
    }
    if mempool == 1 || mempool == 2 {
        prefix = lp_cat(prefix, vl_line(bufaddr(v_M), lp_cat(vl_journal, bufaddr(v_mempool))));
    }
    return lp_atomic(vl_node, vl_node, vl_copytemp, prefix);
}
fn vl_follow() -> u64 {
    lp_set(bufaddr(v_SNAP), lp_cat(vl_journal, bufaddr(v_snap)));
    lp_set(bufaddr(v_TL_FOLLOW_BIN), lp_default(bufaddr(v_TL_FOLLOW_BIN),
        lp_cat(lp_cat(vl_bindir, bufaddr(v_follower_binary)), vl_commit)));
    vl_command(bufaddr(v_follow_script)); lp_arg(vl_genesis); lp_arg(vl_rpcs); lp_arg(bufaddr(v_zero));
    let exe = lp_resolve(lp_av[0]);
    if exe == 0 { return 127; }
    lp_unblock();
    lp_execve(exe, lp_av, lp_env);
    return 127;
}
fn vl_key() -> u64 {
    let key = lp_cat(vl_slot, bufaddr(v_key));
    // Only first two bytes determine plaintext (not the whole bounded read).
    let fd = sys_open(key, 524288, 0);
    if lp_bad(fd) { return 1; }
    let got = 0; let tries = 0;
    while got < 2 && tries < 1048576 fuel 1048576 {
        tries = tries + 1;
        let r = syscall6(0, fd, bufaddr(vl_keybuf) + got, 2 - got, 0, 0, 0);
        if r == LP_EINTR { continue; }
        if lp_bad(r) || r == 0 || r > 2 - got { break; }
        got = got + r;
    }
    sys_close(fd);
    if got == 2 && vl_keybuf[0] == '0' && vl_keybuf[1] == 'x' {
        if lp_read(key, bufaddr(vl_keybuf), 4096) != 0 { return 1; }
        let n = lp_n;
        if n > 4096 { return 1; }
        vl_sk = bufaddr(vl_skbuf);
        return vl_key_plain(bufaddr(vl_keybuf), n, bufaddr(vl_skbuf), 65);
    }
    // Direct TL PTY bridge owns/reaps its session itself; do not wrap it in
    // lp_wait (generic group cleanup cannot reach a child after setsid).
    // The passphrase is memory/PTY only; age gets the exact lp_env, without
    // exporting a previously absent default SECRET into later helpers.
    let secret_n = lp_len(vl_secret);
    if secret_n >= LP_CAP { return 1; }
    let secret = lp_sp(vl_secret, secret_n);
    let st = lp_age(vl_age, key, vl_keyfile, secret, secret_n);
    if st != 0 { lp_unlink(vl_keyfile); return 1; }
    let result = lp_read(vl_keyfile, bufaddr(vl_keybuf), 4096); lp_unlink(vl_keyfile);
    if result != 0 || lp_n != 32 { return 1; }
    vl_sk = bufaddr(vl_skbuf);
    return vl_key_hex(bufaddr(vl_keybuf), bufaddr(vl_skbuf), 65);
}
fn vl_build() -> u64 {
    if lp_executable(vl_binary) { return 0; }
    lp_args(); lp_arg(bufaddr(v_mkdir)); lp_arg(bufaddr(v_minus_p)); lp_arg(vl_bindir);
    if vl_run(U64_ALL, U64_ALL, 0) != 0 { return 1; }
    let lock = lp_lock(lp_cat(vl_binary, bufaddr(v_lock)));
    if lock == U64_ALL { return 1; }
    let st = 0;
    if lp_executable(vl_binary) == 0 {
        lp_args(); lp_arg(bufaddr(v_nice)); lp_arg(bufaddr(v_minus_n)); lp_arg(lp_dec(10));
        lp_arg(bufaddr(v_sh)); lp_arg(lp_cat(vl_root, bufaddr(v_build)));
        lp_arg(bufaddr(v_seed)); lp_arg(vl_binary);
        // The original build runs at R. Only this fork changes cwd.
        let pid = lp_fork();
        if pid == 0 {
            if lp_path_abi(80, vl_root, 0) != 0 { exit(126); }
            let exe = lp_resolve(lp_av[0]); if exe == 0 { exit(127); }
            lp_unblock(); lp_execve(exe, lp_av, lp_env); exit(127);
        }
        if lp_bad(pid) { st = 1; } else {
            st = lp_wait(pid, 0);
        }
    }
    sys_close(lock);
    if st != 0 || lp_executable(vl_binary) == 0 { return 1; }
    return 0;
}
fn vl_refresh() -> u64 {
    let parent = syscall6(39, 0, 0, 0, 0, 0, 0);
    let seconds = vl_numenv(bufaddr(v_REFRESH), 30);
    if seconds > 18446744073709551 { return U64_ALL; }
    let interval = seconds * 1000;
    let pid = lp_fork();
    if pid == 0 {
        // One outer owned refresh PG. Worker, parser and exec helpers all
        // inherit it; a hard-killed refresher cannot strand a separate PG.
        lp_same_group = 1;
        sys_close(lp_sigfd); lp_cancel = 0;
        if lp_signals() != 0 { exit(1); }
        let rounds = 0;
        while rounds < 1073741824 fuel 1073741824 {
            rounds = rounds + 1;
            let begin = lp_now();
            if begin > U64_ALL - interval { exit(1); }
            let end = begin + interval; let waits = 0;
            while lp_now() < end && waits < 1073741824 fuel 1073741824 {
                waits = waits + 1;
                if lp_signal() != 0 { exit(0); }
                lp_sleep(25);
            }
            if syscall6(62, parent, 0, 0, 0, 0, 0) != 0 { exit(0); }
            // Worker allocations and parser state disappear each round.
            let worker = lp_fork();
            if worker == 0 {
                sys_close(lp_sigfd); if lp_signals() != 0 { exit(1); }
                syscall6(33, vl_null, 1, 0, 0, 0, 0);
                syscall6(33, vl_null, 2, 0, 0, 0, 0);
                let picked = vl_pick(1);
                if picked == 65 { exit(65); }
                if picked == 0 { vl_input(vl_rpc, vl_null, 0); }
                exit(0);
            }
            if lp_bad(worker) { exit(1); }
            if lp_wait(worker, 0) == 65 { exit(65); }
            if lp_cancel != 0 { exit(0); }
        }
        exit(1);
    }
    if lp_bad(pid) { return U64_ALL; }
    return pid;
}
// Bytes [off, cap) of a cap-byte span to stderr.
@total @span(p, cap) @pre(cap <= LP_CAP)
fn vl_write_tail(p: u64, cap: u64, off: u64) -> u64 {
    if off >= cap { return 1; }
    let len = cap - off;
    let tail = flb_prefix(p + off, cap - off, len);
    return lp_write(2, tail, len);
}
fn vl_cleanup(cause: u64) -> u64 {
    // Deliberate improvement: synchronously stop/reap refresh and feed on
    // every path, not only removed+follow. See lifecycle gate limitations.
    // Include helpers whose wait failed, not just the two background slots.
    // Preserve registry and temporary files on unexpected unreapable errors.
    let failed = lp_stop_all();
    // PTY ownership is deliberately separate from the generic registry. A
    // failed age attempt may still own a child; retain files until it reaps.
    if lp_age_cleanup() != 0 { failed = 1; }
    if failed != 0 {
        vl_cleanup_failed = 1;
        // Preserve prior nonzero cause in a nonsecret diagnostic. Format
        // status without allocation/fatal helpers while children are owned.
        let n = cause; let at = 23;
        vl_cleanup_causebuf[at] = '0' + n % 10; n = n / 10;
        while n > 0 && at > 0 fuel 23 {
            at = at - 1; vl_cleanup_causebuf[at] = '0' + n % 10; n = n / 10;
        }
        lp_text(2, bufaddr(v_cleanup_error));
        vl_write_tail(bufaddr(vl_cleanup_causebuf), 24, at);
        lp_text(2, bufaddr(v_nl));
        return 125;
    }
    vl_feed_pid = 0; vl_refresh_pid = 0;
    if vl_sk != 0 {
        vl_zero(bufaddr(vl_skbuf), 65);
    }
    vl_zero(bufaddr(vl_keybuf), 4096);
    if vl_temp != 0 {
        lp_unlink(vl_keyfile); lp_unlink(vl_capture); lp_unlink(vl_parsed);
        lp_path_abi(84, vl_temp, 0);
    }
    if lp_owned_temp != 0 { lp_unlink(lp_owned_temp); lp_owned_temp = 0; }
    return 0;
}
fn vl_execute(port: u64) -> u64 {
    let share = lp_cat(vl_slot, bufaddr(v_share));
    if lp_exists(share) == 0 { share = bufaddr(v_dash); }
    let fd = lp_age_fd(sys_open(vl_node, 524288, 0));
    if lp_bad(fd) { return 1; }
    lp_args(); lp_arg(bufaddr(v_nice)); lp_arg(bufaddr(v_minus_n)); lp_arg(lp_dec(5));
    lp_arg(vl_binary); lp_arg(vl_portstr); lp_arg(vl_sk); lp_arg(share); lp_arg(vl_genesis);
    lp_arg(lp_default(bufaddr(v_SECONDS_RUN), lp_dec(1000000000))); lp_arg(vl_journal);
    lp_arg(lp_default(bufaddr(v_TMO_MS), lp_dec(2000)));
    lp_arg(lp_default(bufaddr(v_VERBOSE), bufaddr(v_zero)));
    lp_arg(lp_default(bufaddr(v_DROP3), bufaddr(v_zero)));
    lp_arg(lp_default(bufaddr(v_FETCH_MS), lp_dec(300)));
    lp_arg(lp_default(bufaddr(v_DROP1), bufaddr(v_zero)));
    lp_arg(lp_default(bufaddr(v_DROP1K), lp_dec(5)));
    lp_arg(lp_default(bufaddr(v_ALONE_MS), lp_dec(20000)));
    // SIGPIPE ignore, inherited across exec, matching trap '' PIPE.
    store64(bufaddr(lp_stat), 1); store64(bufaddr(lp_stat) + 8, 0);
    store64(bufaddr(lp_stat) + 16, 0); store64(bufaddr(lp_stat) + 24, 0);
    if lp_sig_abi(13, 13, bufaddr(lp_stat), 0) != 0 { sys_close(fd); return 1; }
    let pid = lp_spawn(fd, U64_ALL, U64_ALL); sys_close(fd);
    return lp_wait(pid, 0);
}
fn vl_start() -> u64 {
    // mktemp equivalent uses unpredictable bytes + exclusive mkdir(0700).
    let random = bufaddr(lp_stat);
    if lp_random_abi() != 8 { return 1; }
    let temp = lp_cat(bufaddr(v_tmpbase), lp_dec(load64(random)));
    if lp_path_abi(83, temp, 448) != 0 { return 1; }
    vl_temp = temp; vl_capture = lp_cat(temp, bufaddr(v_capture));
    vl_parsed = lp_cat(temp, bufaddr(v_parsed)); vl_keyfile = lp_cat(temp, bufaddr(v_decrypted));
    vl_root = lp_get(bufaddr(v_root));
    if lp_len(vl_root) == 0 { return 64; }
    let root = lp_sp(vl_root, 1);
    if load8(root) != '/' { return 64; }
    let home = lp_get(bufaddr(v_HOME));
    if lp_len(home) == 0 { return 64; }
    vl_slot = sys_argv(1); vl_genesis = sys_argv(2);
    if lp_len(vl_slot) == 0 || lp_len(vl_genesis) == 0 { return 64; }
    vl_rpcs = lp_assign(bufaddr(v_RPC), lp_default(bufaddr(v_RPC), bufaddr(v_default_rpc))); vl_rpc = vl_rpcs;
    vl_bindir = lp_assign(bufaddr(v_BIN_DIR), lp_default(bufaddr(v_BIN_DIR), lp_cat(home, bufaddr(v_default_bindir))));
    vl_age = lp_assign(bufaddr(v_AGE), lp_default(bufaddr(v_AGE), lp_cat(home, bufaddr(v_default_age))));
    vl_secret = lp_assign(bufaddr(v_SECRET), lp_default(bufaddr(v_SECRET), bufaddr(v_default_secret)));
    let slotlen = lp_len(vl_slot);
    if slotlen >= LP_CAP { return 64; }
    let slot = lp_sp(vl_slot, slotlen);
    let end = lp_basename_end(slot, slotlen);
    if end > slotlen { return 64; }
    let start = lp_after_last(flb_prefix(slot, slotlen, end), end, '/');
    vl_journal = sys_argv(3);
    if lp_len(vl_journal) == 0 {
        vl_journal = lp_cat(lp_cat(vl_bindir, bufaddr(v_journal)), lp_slice(slot, slotlen, start, end));
    }
    vl_node = lp_cat(vl_journal, bufaddr(v_node));
    vl_copytemp = lp_cat(lp_cat(vl_node, bufaddr(v_atomic)), lp_dec(syscall6(39, 0, 0, 0, 0, 0, 0)));
    lp_args(); lp_arg(bufaddr(v_git)); lp_arg(bufaddr(v_minus_C)); lp_arg(vl_root);
    lp_arg(bufaddr(v_revparse)); lp_arg(bufaddr(v_short)); lp_arg(bufaddr(v_HEAD));
    vl_commit = bufaddr(v_local);
    if vl_capture_run(10000) == 0 {
        let got = lp_n;
        if got >= LP_CAP { return 1; }
        let n = flb_trim_end(bufaddr(vl_data), got);
        vl_commit = lp_slice(bufaddr(vl_data), LP_CAP - 1, 0, n);
    }
    vl_binary = lp_assign(bufaddr(v_BIN), lp_default(bufaddr(v_BIN), lp_cat(lp_cat(vl_bindir, bufaddr(v_binary)), vl_commit)));
    if vl_build() != 0 { return 1; }
    let following = lp_eq(lp_default(bufaddr(v_ON_REMOVED), bufaddr(v_follow)), bufaddr(v_follow));
    if following && lp_exists(lp_cat(vl_journal, bufaddr(v_removed))) {
        if vl_cleanup(0) != 0 { return 125; }
        return vl_follow();
    }
    if vl_key() != 0 { return 1; }
    vl_cache = lp_default(bufaddr(v_CACHE), lp_cat(vl_journal, bufaddr(v_input)));
    lp_set(bufaddr(v_CACHE), vl_cache);
    let input_status = vl_prepare_input();
    if input_status != 0 { return input_status; }
    if lp_cancel != 0 { return 128 + lp_cancel; }
    // Original background refresh inherits assignments BEFORE MEMPOOL is
    // defaulted/falls back in the foreground shell; retain that boundary.
    vl_refresh_pid = vl_refresh();
    if vl_refresh_pid == U64_ALL { return 1; }
    let mempool_default = 1;
    if lp_eq(lp_default(bufaddr(v_DEVP2P), bufaddr(v_zero)), bufaddr(v_one)) { mempool_default = 2; }
    let mp = lp_assign(bufaddr(v_MEMPOOL), lp_default(bufaddr(v_MEMPOOL), lp_dec(mempool_default)));
    let mempool = 0;
    if lp_eq(mp, bufaddr(v_one)) { mempool = 1; }
    if lp_eq(mp, lp_dec(2)) { mempool = 2; }
    if mempool == 1 && lp_eq(vl_rpcs, bufaddr(v_dash)) {
        mempool = 2; lp_assign(bufaddr(v_MEMPOOL), lp_dec(2));
    }
    if mempool == 1 || mempool == 2 {
        let pre = lp_get(bufaddr(v_MEMPOOL_PRE));
        if lp_len(pre) == 0 { pre = 0; }
        let target = lp_cat(vl_journal, bufaddr(v_mempool));
        if lp_atomic(pre, target, vl_copytemp, bufaddr(lp_empty)) != 0 { return 1; }
    }
    let pos = lp_after_last(slot, slotlen, ':');
    vl_portstr = vl_slot + pos;
    let port = lp_decimal(vl_portstr);
    if port > 65534 { return 64; }
    let prefix_status = vl_prefix(mempool, port);
    if prefix_status != 0 { return prefix_status; }
    if mempool == 1 {
        vl_command(bufaddr(v_feed)); lp_arg(vl_rpcs); lp_arg(lp_cat(vl_journal, bufaddr(v_mempool)));
        vl_feed_pid = lp_spawn(vl_null, vl_null, vl_null);
        if vl_feed_pid == U64_ALL { return 1; }
    }
    let status = vl_execute(port);
    if vl_cleanup(status) != 0 { return 125; }
    if status == 3 && following {
        let fd = vl_openout(lp_cat(vl_journal, bufaddr(v_removed)));
        if lp_bad(fd) { return 1; }
        sys_close(fd); return vl_follow();
    }
    return status;
}
fn main() -> u64 {
    if lp_init_env() != 0 || lp_signals() != 0 { return 1; }
    vl_null = lp_age_fd(sys_open(bufaddr(v_null), 524290, 0));
    if lp_bad(vl_null) { return 1; }
    let st = vl_start();
    if vl_cleanup(st) != 0 { st = 125; }
    if lp_cancel != 0 { st = 128 + lp_cancel; }
    // Cleanup failure wins even over cancellation or a later successful
    // cleanup retry. Never turn an earlier ownership failure into success.
    if vl_cleanup_failed != 0 { st = 125; }
    if st == 65 { lp_text(2, bufaddr(v_json_large)); }
    if st == 1 || st == 64 || st == 125 || st == 127 { lp_text(2, bufaddr(v_error)); }
    return st;
}
