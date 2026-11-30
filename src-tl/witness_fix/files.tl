var wf_s0_files: [u8; 14] = ".witness-fix.";

// Stage all outputs only after the entire fetch/state computation succeeds.
// Reject symlinks, non-regular inputs and duplicate (dev,inode) aliases.
// Each rename is atomic, not a multi-file transaction: a rename failure can
// leave an already-renamed prefix updated. No rollback overwrites others.
// File f's working copy is WF_CAP bytes at wf_fmem + f * WF_CAP, its
// original at wf_fmem + (WF_FILES + f) * WF_CAP; the commit's check buffer
// follows them.
var wf_orig: [u64; WF_FILES];
var wf_olen: [u64; WF_FILES];
var wf_dev: [u64; WF_FILES];
var wf_ino: [u64; WF_FILES];
var wf_mode: [u64; WF_FILES];
var wf_stage: [u64; WF_FILES];
fn wf_same(a: u64, b: u64, n: u64) -> u64 {
    if n > WF_CAP { return wf_die(3); }
    return wfb_equal(wf_mem(a, n), wf_mem(b, n), n);
}
// The WF_CAP-byte block k of the file memory.
@span(return, 8388608) fn wf_fblock(k: u64) -> u64 {
    if k > 2 * WF_FILES { return wf_die(3); }
    return wf_mem(wadd(wf_fmem, k * WF_CAP), WF_CAP);
}
@span(dst, 8388608) fn wf_read(path: u64, dst: u64) -> u64 {
    let fd = sys_open(path, 131072, 0); // O_NOFOLLOW
    if slt(fd, 0) { wf_die(2); }
    if wf_sys(5, fd, bufaddr(wf_stat), 0, 0) != 0 { sys_close(fd); wf_die(2); }
    if (load64(bufaddr(wf_stat) + 24) & 61440) != 32768 { sys_close(fd); wf_die(2); }
    let n = 0; let it = 0;
    while it < WF_CAP fuel WF_CAP {
        it = it + 1;
        if n >= WF_CAP { sys_close(fd); return wf_die(3); }
        let r = syscall6(0, fd, dst + n, WF_CAP - n, 0, 0, 0);
        if r == 0 { sys_close(fd); return n; }
        if slt(r, 0) { if r != wsub(0, 4) { sys_close(fd); wf_die(2); } }
        else { if r > WF_CAP - n { sys_close(fd); return wf_die(2); } n = n + r; }
    }
    sys_close(fd); return wf_die(3);
}
fn wf_load(path: u64) -> u64 {
    if wf_fn >= WF_FILES { wf_die(3); }
    let p = wf_fblock(WF_FILES + wf_fn); let n = wf_read(path, p);
    if n >= WF_CAP { wf_die(3); }
    let d = load64(bufaddr(wf_stat)); let inode = load64(bufaddr(wf_stat) + 8);
    let i = 0;
    while i < wf_fn && i < WF_FILES fuel WF_FILES {
        if wf_dev[i] == d && wf_ino[i] == inode { wf_die(2); }
        i = i + 1;
    }
    let q = wf_fblock(wf_fn);
    if wf_fn >= WF_FILES { wf_die(3); }
    wf_paths[wf_fn] = path; wf_orig[wf_fn] = p; wf_olen[wf_fn] = n;
    wf_files[wf_fn] = q; wf_copy(q, p, n); wf_lens[wf_fn] = n;
    wf_dev[wf_fn] = d; wf_ino[wf_fn] = inode; wf_mode[wf_fn] = load64(bufaddr(wf_stat) + 24) & 4095;
    wf_fn = wf_fn + 1; return 0;
}
fn wf_cleanup() -> u64 {
    let i = 0;
    while i < wf_fn && i < WF_FILES fuel WF_FILES { if wf_stage[i] != 0 { wf_sys(87, wf_stage[i], 0, 0, 0); } i = i + 1; }
    return 0;
}
fn wf_commit() -> u64 {
    if wf_fn == 0 { return 0; }
    let i = 0; let check = wf_fblock(2 * WF_FILES);
    while i < wf_fn && i < WF_FILES fuel WF_FILES {
        let n = wf_read(wf_paths[i], check);
        if n != wf_olen[i] || load64(bufaddr(wf_stat)) != wf_dev[i] || load64(bufaddr(wf_stat) + 8) != wf_ino[i] || !wf_same(check, wf_orig[i], n) { wf_die(1); }
        i = i + 1;
    }
    i = 0;
    while i < wf_fn && i < WF_FILES fuel WF_FILES {
        let len = wf_lens[i];
        if len != wf_olen[i] || !wf_same(wf_files[i], wf_orig[i], len) {
            wf_n = 0; wf_text(wf_paths[i]); wf_bytes(bufaddr(wf_s0_files), 13); wf_num(syscall6(39, 0, 0, 0, 0, 0, 0), 10); wf_c('.'); wf_num(i, 10);
            let path = wf_save();
            let fd = sys_open(path, 131265, 384); // O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW, 0600
            if slt(fd, 0) { wf_cleanup(); wf_die(1); }
            wf_stage[i] = path;
            let failed = sys_write_all(fd, wf_mem(wf_files[i], len), len);
            if wf_sys(91, fd, wf_mode[i], 0, 0) != 0 { failed = 1; }
            if wf_sys(74, fd, 0, 0, 0) != 0 { failed = 1; }
            if sys_close(fd) != 0 { failed = 1; }
            if failed { wf_cleanup(); wf_die(1); }
        }
        i = i + 1;
    }
    i = 0;
    while i < wf_fn && i < WF_FILES fuel WF_FILES {
        if wf_stage[i] != 0 {
            if wf_sys(82, wf_stage[i], wf_paths[i], 0, 0) != 0 { wf_cleanup(); wf_die(1); }
            wf_stage[i] = 0;
        }
        i = i + 1;
    }
    return 0;
}
