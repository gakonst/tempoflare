// drivers/cf_replica.tl: a replica Durable Object's state path on x86: a
// TLSNAP02 snapshot imported into the cf store (cf/snap_import.tl), then
// the Chain DO's per-block diffs (TLDIFF01, cf/store.tl cs_diff_apply)
// applied in order, each block's root checked against the diff's.
//
//   cf_replica <snapshot> <diff log>
//     diff log: what a follower with TL_CF_DIFF=<file> wrote (u64 length,
//     then the diff, per block). TL_CF_DEV=<file> keeps the replica's
//     device in a file (else memory).
// Prints "cf_replica import ..." and "cf_replica diffs=.. ok=.. bad=..
// head=.. root=.. us=.. bytes=.." and exits 1 unless every diff applied.

@trusted("test driver: a file read in chunks into its own buffers");

enum IfRes {
    Ok,
    Unavailable,
    Invalid,
    NotPrecompile,
}

const RB = 4194304;
var r_buf: [u8; RB];
var r_dbuf: [u8; 4194320];
var r_path: [u8; 4096];
var r_path2: [u8; 4096];
var r_w: [u8; 128] = "cf_replica import accounts slots codes chunks root_ok diffs ok bad head us bytes first_bad|";

fn r_word(k: u64) -> u64 {
    let i = 0;
    while k > 0 && i < 128 fuel 128 {
        if r_w[i] == ' ' {
            k = k - 1;
        }
        i = i + 1;
    }
    while i < 128 && r_w[i] != ' ' && r_w[i] != '|' fuel 128 {
        put(r_w[i]);
        i = i + 1;
    }
    return 0;
}
fn r_kv(k: u64, v: u64) -> u64 {
    put(' ');
    r_word(k);
    put('=');
    put_num(v);
    return 0;
}
fn r_arg(k: u64, dst: u64) -> u64 {
    let a = sys_argv(k);
    let j = 0;
    while j < 4095 fuel 4095 {
        let c = load8(a + j);
        store8(dst + j, c);
        if c == 0 {
            return j;
        }
        j = j + 1;
    }
    store8(dst + 4095, 0);
    return 4095;
}

fn main() -> u64 {
    if argc() < 3 {
        exit(2);
    }
    r_arg(1, bufaddr(r_path));
    r_arg(2, bufaddr(r_path2));
    cf_dev_open();
    cs_open();
    let t0 = cf_now_us();
    let fd = cf_file_open(bufaddr(r_path));
    if slt(fd, 0) == 1 {
        exit(3);
    }
    cfi_begin();
    let off = 0;
    while off < 1099511627776 fuel 1073741824 {
        let r = cf_file_read(fd, bufaddr(r_buf), RB, off);
        if slt(r, 1) == 1 || cfi_feed(bufaddr(r_buf), r) != 0 {
            break;
        }
        off = off + r;
    }
    cf_file_close(fd);
    let ib = cfi_end();
    r_word(0);
    put(' ');
    r_word(1);
    r_kv(2, cfi_na);
    r_kv(3, cfi_ns);
    r_kv(4, cfi_nc);
    r_kv(5, cfi_chunks);
    r_kv(6, ib == 0);
    r_kv(11, wsub(cf_now_us(), t0));
    put(10);
    flush();
    if ib != 0 {
        exit(1);
    }
    let t1 = cf_now_us();
    let dfd = cf_file_open(bufaddr(r_path2));
    if slt(dfd, 0) == 1 {
        exit(3);
    }
    let n = 0;
    let ok = 0;
    let bad = 0;
    let first_bad = 0;
    let bytes = 0;
    off = 0;
    while n < 100000000 fuel 100000000 {
        let lb = bufaddr(r_dbuf);
        if cf_file_read(dfd, lb, 8, off) != 8 {
            break;
        }
        let len = load64(lb);
        if len > 4194304 || cf_file_read(dfd, lb, len, off + 8) != len {
            bad = bad + 1;
            break;
        }
        off = off + 8 + len;
        bytes = bytes + len;
        let rc = cs_diff_apply(lb, len);
        if rc == 0 {
            ok = ok + 1;
        } else {
            if bad == 0 {
                first_bad = wadd(n, 1) * 10 + rc;
            }
            bad = bad + 1;
        }
        n = n + 1;
    }
    r_word(0);
    r_kv(7, n);
    r_kv(8, ok);
    r_kv(9, bad);
    r_kv(10, cs_head_num);
    r_kv(11, wsub(cf_now_us(), t1));
    r_kv(12, bytes);
    r_kv(13, first_bad);
    put(10);
    flush();
    if bad != 0 || n == 0 {
        exit(1);
    }
    return 0;
}
