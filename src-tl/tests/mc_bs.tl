// mc_bs: the block store's forked writer (src-tl/net/bstore.tl, "the forked
// writer") under the model checker (src-tl/tests/mc.tl). tests/conc/bs.files
// links the whole real file, instrumented, with the control-word helpers
// (bs_wcr / bs_wcw / bs_futex on BS_W_HEAD) and the ring entry's 16-byte
// head (bs_put64 / bs_get64 at s, s + 8, at, at + 8) written as the loads,
// stores and futex calls they are at their callers' lines, and bs_wstart's
// fork left to mc (the writer is participant 1).
//
//   mc_bs N BL MID PB RUNS TOUT   the run root opens a fresh store file and
//       runs the real bs_wstart; the producer (participant 0) stores N
//       blocks of BL bytes (heights 1..N) with the real bs_put (MID 1: a
//       bs_read of each right after its put, so it waits for the writer),
//       then bs_wdrain, a bs_read of every block, bs_wstop; the writer runs
//       the real bs_wloop. Checks: each put stored (1), each record read
//       back from the file whole, checksum verified (2), and its bytes (3),
//       the writer returned 0 (4); the ring is data (races on the entry
//       heads and the record bodies bs_mv stores), the control words have
//       one writer each, and with TOUT 0 no futex wait times out, so a lost
//       wake deadlocks.

var mb_n: u64;
var mb_bl: u64;
var mb_mid: u64;
var mb_path: [u8; 16] = "mc_bs.0.store";
var mb_blk: [u8; 64];
var mb_dig: [u8; 32];
var mb_rd: [u8; 256];

@trusted("mc harness: raw syscall unlink(path) on the harness's own 0-terminated mb_path") fn mb_unlink() -> u64 {
    return syscall6(87, bufaddr(mb_path), 0, 0, 0, 0, 0);
}

@trusted("mc harness: block i's bytes (BL <= 64) and digest in the harness's own buffers") fn mb_fill(i: u64) -> u64 {
    let j = 0;
    while j < mb_bl && j < 64 fuel 64 {
        store8(bufaddr(mb_blk) + j, (i * 31 + j) & 255);
        j = j + 1;
    }
    j = 0;
    while j < 32 fuel 32 {
        store8(bufaddr(mb_dig) + j, (i * 17 + j + 1) & 255);
        j = j + 1;
    }
    return 0;
}

@trusted("mc harness: block i read back into mb_rd (BS_HDR + BL bytes) and checked byte for byte") fn mb_check(i: u64) -> u64 {
    let e = bs_by_height(i + 1);
    if e == U64_ALL || bs_read(e, bufaddr(mb_rd), 256) != 1 {
        mc_fail(2, i, e);
        return 0;
    }
    mb_fill(i);
    let j = 0;
    while j < mb_bl && j < 64 fuel 64 {
        if load8(bufaddr(mb_rd) + BS_HDR + j) != load8(bufaddr(mb_blk) + j) {
            mc_fail(3, i, j);
        }
        j = j + 1;
    }
    return 0;
}

@trusted("mc harness: the run root's setup: a fresh store file, the real bs_open and bs_wstart (its fork left to mc)") fn mch_setup() -> u64 {
    mb_unlink();
    if bs_open(bufaddr(mb_path), 16) != 1 {
        exit(96);
    }
    if bs_wstart() != 1 {
        exit(96);
    }
    mc_shared(bs_wc, 4096);
    mc_quiet(bs_wc + BS_W_N, 16);
    mc_data(bs_wr, BS_WRN);
    return 0;
}

@trusted("mc harness") fn mch_np() -> u64 {
    return 2;
}

@trusted("mc harness: the producer: bs_put of N blocks, read back, bs_wstop, on the real code") fn mb_prod() -> u64 {
    // this process is the writer's producer (bs_wmine)
    bs_wme = bs_sysc(39, 0, 0);
    let i = 0;
    while i < mb_n && i < 16 fuel 16 {
        mb_fill(i);
        if bs_put(i + 1, bufaddr(mb_dig), 0, 0, bufaddr(mb_blk), mb_bl) != 1 {
            mc_fail(1, i, 0);
        }
        if mb_mid == 1 {
            mb_check(i);
        }
        i = i + 1;
    }
    bs_wdrain();
    i = 0;
    while i < mb_n && i < 16 fuel 16 {
        mb_check(i);
        i = i + 1;
    }
    bs_wstop();
    mc_result(bs_size);
    return 0;
}

@trusted("mc harness: the forked writer, on the real bs_wloop") fn mb_writer() -> u64 {
    let r = bs_wloop(bs_sysc(110, 0, 0));
    if r != 0 {
        mc_fail(4, r, 0);
    }
    return 0;
}

@trusted("mc harness") fn mch_proc(p: u64) -> u64 {
    if p == 0 {
        return mb_prod();
    }
    return mb_writer();
}

fn main() -> u64 {
    mb_n = mv_argnum(1, 3);
    mb_bl = mv_argnum(2, 8);
    mb_mid = mv_argnum(3, 0);
    let pb = mv_argnum(4, 2);
    let runs = mv_argnum(5, 1000000);
    let tout = mv_argnum(6, 0);
    if mb_n == 0 || mb_n > 16 || mb_bl == 0 || mb_bl > 64 {
        return 2;
    }
    if runs == 0 {
        runs = 1000000;
    }
    let sh = mv_argnum(18, 0);
    if sh > 9 {
        return 2;
    }
    // one store file per explorer (the shards run at once in one directory)
    mb_path[6] = '0' + sh;
    mc_set_shard(sh, mv_argnum(19, 1));
    let r = mc_explore(pb, runs, tout, 1);
    if mv_argnum(20, 0) == 1 {
        mc_dump_cov(2);
    }
    mb_unlink();
    return r;
}
