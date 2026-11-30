// refck_state_disk3_m.tl: STATE_FILES=disk3's side of the refinement
// checker (src-tl/tests/refck_state.tl): node/state_disk3.tl over the record
// table (store/v3_rt.tl) and datadir v2. Each process makes a fresh empty
// datadir v2 (slot preimages kept) in its own directory under /tmp, opens
// it as the node input's F line does (prestate_load_file) and removes it
// at the end. Also the link-time words tests/node/state_disk/build.sh's
// generated sf_exec.tl and d3_shim.tl give a disk3 build.

@trusted("refinement checker: test-only driver code") fn sf_exec_full() -> u64 { return 0; }
var if_nohist: u64;
var if_root_here: u64;
var if_par_veto: u64;
@trusted("refinement checker: test-only driver code") fn imp_env(key: u64, klen: u64, def: u64) -> u64 { return def; }

var rkd_name: [u8; 8] = "disk3";
var rkd_dir: [u8; 4096];
var rkd_path: [u8; 4096];
var rkd_t0: [u8; 32] = "/tmp/refck_d3_";
var rkd_f1: [u8; 16] = "/state.v2";
var rkd_f2: [u8; 16] = "/wal.v2";
var rkd_f3: [u8; 16] = "/state.v2.wal";
var rkd_on: u64;
var rkd_m_open: [u8; 64] = "refck_state: disk3 store did not open: ";

@trusted("refinement checker: test-only driver code") fn rk_engine_name() -> u64 {
    return rk_puts(bufaddr(rkd_name));
}

// dir := /tmp/refck_d3_<pid>; rkd_path := dir + f (NUL-terminated)
@trusted("test driver: builds paths in this file's 4096-byte buffers") fn rkd_mk(f: u64) -> u64 {
    let d = bufaddr(rkd_dir);
    let p = bufaddr(rkd_path);
    let i = 0;
    while i < 4000 && load8(d + i) != 0 fuel 4096 {
        store8(p + i, load8(d + i));
        i = i + 1;
    }
    let j = 0;
    while j < 15 && load8(f + j) != 0 fuel 16 {
        store8(p + i, load8(f + j));
        i = i + 1;
        j = j + 1;
    }
    store8(p + i, 0);
    return p;
}

@trusted("test driver: the directory name from the pid, then mkdir(2)") fn rkd_mkdir() -> u64 {
    let d = bufaddr(rkd_dir);
    let i = 0;
    while i < 14 fuel 14 {
        store8(d + i, load8(bufaddr(rkd_t0) + i));
        i = i + 1;
    }
    let pid = syscall6(39, 0, 0, 0, 0, 0, 0);
    let dg = bufaddr(rkd_path) + 4000;
    let n = 0;
    let v = pid;
    while n == 0 || v > 0 fuel 20 {
        store8(dg + n, 48 + v % 10);
        v = v / 10;
        n = n + 1;
    }
    while n > 0 fuel 20 {
        n = n - 1;
        store8(d + i, load8(dg + n));
        i = i + 1;
    }
    store8(d + i, 0);
    syscall6(83, d, 448, 0, 0, 0, 0);
    return 0;
}

@trusted("refinement checker: test-only driver code") fn rk_engine_open(w: u64) -> u64 {
    rkd_mkdir();
    let p = rkd_mk(bufaddr(rkd_f1));
    let rc = v2w_create(p, 1);
    if rc == 0 {
        v2w_close();
        prestate_reset();
        rc = prestate_load_file(p);
    }
    if rc != 0 {
        rk_puts(bufaddr(rkd_m_open));
        put_num(rc);
        put(10);
        flush();
        rk_engine_close();
        exit(1);
    }
    rkd_on = 1;
    prestate_reset();
    return 0;
}

@trusted("refinement checker: test-only driver code") fn rk_engine_genesis(anchor20: u64) -> u64 {
    return 0;
}

// Engine canaries: store/v3_rt.tl's v3t_canary 1..9 (1 a read ignores the
// wipe, 2 a revert keeps created versions, 3 eviction drops a dirty entry).
@trusted("refinement checker: test-only driver code") fn rk_engine_canary(c: u64) -> u64 {
    if c >= 1 && c <= 9 {
        v3t_canary = c;
    }
    return 0;
}

@trusted("raw syscalls: unlink(2) of the datadir's files and rmdir(2) of its directory") fn rk_engine_close() -> u64 {
    if load8(bufaddr(rkd_dir)) == 0 {
        return 0;
    }
    syscall6(87, rkd_mk(bufaddr(rkd_f1)), 0, 0, 0, 0, 0);
    syscall6(87, rkd_mk(bufaddr(rkd_f2)), 0, 0, 0, 0, 0);
    syscall6(87, rkd_mk(bufaddr(rkd_f3)), 0, 0, 0, 0, 0);
    syscall6(84, bufaddr(rkd_dir), 0, 0, 0, 0, 0);
    return 0;
}
