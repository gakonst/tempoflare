// The oracle's trace mutator and compactor (built from rt.tl sys.tl
// oracle/trc.tl drivers/oracle_mutate.tl):
//
//   oracle_mutate IN.trc OUT.trc FLIP CELL INDEX [HEAD]
//
// copies the trace IN (v1, v2 or v3) to OUT as a v3 trace (OK replies to
// CELLS, EXTERNS and EXTERNS2 written as DELTAs where shorter, so
// "oracle_mutate IN OUT - - -" compacts a trace), changing it
// in at most two places so that a faithful replay of OUT reports exactly
// one divergence for each:
//
//   - FLIP: the reply of the first OP at step FLIP or later whose reply is
//     OK or REVERT is flipped (OK becomes REVERT "Mutated", a REVERT becomes
//     OK); the cells after it still match, so the op diverges once, on its
//     outcome;
//   - CELL, INDEX: in the compared CELLS reply after the first OP at step
//     CELL or later, the low bit of cell INDEX (modulo the cell list's
//     length) flips; an EDIT and a CELLS reload of the recorded values
//     follow, so the change is reported once, as one cell.
//
// A "-" turns FLIP or CELL off. With HEAD, OUT ends after the CELLS of the
// HEAD-th op (a shorter trace of the same session). Steps count as
// oracle/replay.tl counts them (OP, ENV and EDIT requests, the inserted
// EDIT included), so the "mutate:" lines name the steps the replay's
// divergence lines will show, then "mutate: N ops written". Exit status 0,
// or 2 on a bad trace or usage.

const MB_BUF = 1048576;
const MB_BUFN = 1048640;      // mb_bufb, mb_obufb: MB_BUF + 64
const MB_FW = 196608;
const MB_FW4 = 786432;
const MB_NONE = 18446744073709551615;
const MB_MUTATED = 0x6465746174754d; // "Mutated"
const MB_MAGIC1 = 0x31435254524f4c54;
const MB_MAGIC2 = 0x32435254524f4c54;

var mb_fd: u64;
var mb_bufb: [u8; MB_BUFN];
var mb_len: u64;
var mb_pos: u64;
var mb_eof: u64;
var mb_ofd: u64;
var mb_obufb: [u8; MB_BUFN];
var mb_olen: u64;
// The request and reply frames: MB_FW words of 32 bytes (TC_FWB) each.
var mb_rqb: [u8; TC_FWB];
var mb_rpb: [u8; TC_FWB];
var mb_tag: u64;
var mb_n: u64;
var mb_hdr: u64;

fn mb_die(c: u64) -> ! {
    flush();
    exit(c);
    return 0;
}

// Make k (at most 64) bytes available at mb_pos; 1 when they are.
fn mb_ensure(k: u64) -> u64 {
    let b = bufaddr(mb_bufb);
    let len = mb_len;
    let pos = mb_pos;
    if len > MB_BUF || pos > len || k > 64 {
        mb_die(2);
        return 0;
    }
    if len - pos >= k {
        return 1;
    }
    if mb_eof {
        return 0;
    }
    let rem = len - pos;
    if rem > 64 {
        mb_die(2);
        return 0;
    }
    let i = 0;
    while i < rem fuel 64 {
        let a = pos + i;
        if a >= MB_BUF {
            mb_die(2);
            return 0;
        }
        store8(b + i, load8(b + a));
        i = i + 1;
    }
    len = rem;
    mb_len = rem;
    mb_pos = 0;
    // Each read brings at least one byte, so k <= 64 reads do.
    let it = 0;
    while it < 64 && len < k fuel 64 {
        it = it + 1;
        let r = syscall6(SYS_READ, mb_fd, b + len, MB_BUF - len, 0, 0, 0);
        if slt(r, 0) == 1 {
            mb_die(2);
            return 0;
        }
        if r == 0 {
            mb_eof = 1;
            break;
        }
        if r > MB_BUF - len {
            mb_die(2);
            return 0;
        }
        len = len + r;
        mb_len = len;
    }
    return len >= k;
}

// The 8 bytes at mb_pos (mb_ensure(8) made them available), mb_pos past them.
fn mb_get64() -> u64 {
    let pos = mb_pos;
    if pos > MB_BUF - 8 {
        mb_die(2);
        return 0;
    }
    mb_pos = pos + 8;
    return load64(bufaddr(mb_bufb) + pos);
}

// One frame into (mb_tag, mb_n, words at w); 0 at a clean end of file.
@span(w, TC_FWB) fn mb_frame(w: u64) -> u64 {
    if !mb_ensure(8) {
        if mb_len != mb_pos {
            mb_die(2);
        }
        return 0;
    }
    let h = mb_get64();
    mb_tag = h & 4294967295;
    let n = h >> 32;
    mb_n = n;
    if n > MB_FW {
        mb_die(2);
        return 0;
    }
    let n4 = n * 4;
    if n4 > MB_FW4 {
        mb_die(2);
        return 0;
    }
    let i = 0;
    while i < n4 fuel MB_FW4 {
        if !mb_ensure(8) {
            mb_die(2);
        }
        store64(w + i * 8, mb_get64());
        i = i + 1;
    }
    return 1;
}

fn mb_oflush() -> u64 {
    let n = mb_olen;
    if n > MB_BUF {
        mb_die(2);
        return 0;
    }
    if sys_write_all(mb_ofd, bufaddr(mb_obufb), n) != 0 {
        mb_die(2);
    }
    mb_olen = 0;
    return 0;
}

fn mb_o64(v: u64) -> u64 {
    let ol = mb_olen;
    if ol > MB_BUF - 8 {
        mb_oflush();
        ol = 0;
    }
    store64(bufaddr(mb_obufb) + ol, v);
    mb_olen = ol + 8;
    return 0;
}

// The reply to request rq, as a DELTA where that is shorter.
@span(w, TC_FWB) fn mb_oreply(rq: u64, tag: u64, n: u64, w: u64) -> u64 {
    tc_enc(rq, tag, n, w);
    if tc_delta == 1 {
        return mb_oframe(tc_tag, tc_n, tc_obuf());
    }
    return mb_oframe(tc_tag, tc_n, w);
}

@span(w, TC_FWB) fn mb_oframe(tag: u64, n: u64, w: u64) -> u64 {
    if n > MB_FW {
        mb_die(2);
        return 0;
    }
    mb_o64(tag | (n << 32));
    let n4 = n * 4;
    if n4 > MB_FW4 {
        mb_die(2);
        return 0;
    }
    let i = 0;
    while i < n4 fuel MB_FW4 {
        mb_o64(load64(w + i * 8));
        i = i + 1;
    }
    return 0;
}

// A step number or "-" (MB_NONE) at the NUL-terminated string p.
@span(p, 4097) fn mb_num(p: u64) -> u64 {
    if load8(p) == '-' {
        return MB_NONE;
    }
    if load8(p) == 0 {
        mb_die(2);
    }
    let v = 0;
    let i = 0;
    while i < 20 && load8(p + i) != 0 fuel 20 {
        let c = load8(p + i);
        if c < '0' || c > '9' {
            mb_die(2);
        }
        v = wsub(wadd(wmul(v, 10), c), '0');
        i = i + 1;
    }
    if load8(p + i) != 0 {
        mb_die(2);
    }
    return v;
}

var mb_msg: [u8; 48] = "mutate: flip step cell step  index  ops written\n";
fn mb_put(o: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 48 {
        let j = wadd(o, i);
        if j >= 48 {
            mb_die(2);
            return 0;
        }
        put(mb_msg[j]);
        i = i + 1;
    }
    return 0;
}

fn main() -> u64 {
    if argc() != 6 && argc() != 7 {
        exit(2);
    }
    let inp = sys_argv(1);
    let outp = sys_argv(2);
    let flip = mb_num(sys_argv(3));
    let cell = mb_num(sys_argv(4));
    let index = mb_num(sys_argv(5));
    let head = MB_NONE;
    if argc() == 7 {
        head = mb_num(sys_argv(6));
    }
    if cell != MB_NONE && index == MB_NONE {
        exit(2);
    }
    let mb_rq = bufaddr(mb_rqb);
    let mb_rp = bufaddr(mb_rpb);
    mb_fd = sys_open(inp, 0, 0);
    if slt(mb_fd, 0) == 1 {
        mb_die(2);
    }
    if !mb_ensure(8) || (load64(bufaddr(mb_bufb)) != MB_MAGIC1 && load64(bufaddr(mb_bufb)) != MB_MAGIC2 && load64(bufaddr(mb_bufb)) != TC_MAGIC3) {
        mb_die(2);
    }
    mb_ofd = sys_open(outp, O_WRONLY_CREAT_TRUNC, 420);
    if slt(mb_ofd, 0) == 1 {
        mb_die(2);
    }
    tc_init();
    mb_o64(TC_MAGIC3);
    mb_pos = 8;
    // Input steps (for FLIP and CELL), output steps (what the replay shows),
    // the step of the last OP, whether the last request was an OP, the cell
    // list's length and the ops written.
    let step = 0;
    let ostep = 0;
    let opstep = 0;
    let oopstep = 0;
    let last_op = 0;
    let list = 0;
    let ops = 0;
    let it = 0;
    while it < 4000000000 fuel 4000000000 {
        it = it + 1;
        if !mb_frame(mb_rq) {
            break;
        }
        let rq_tag = mb_tag;
        let rq_n = mb_n;
        if !mb_frame(mb_rp) {
            mb_die(2);
        }
        tc_dec(rq_tag, mb_tag, mb_n, mb_rp);
        if tc_bad {
            mb_die(2);
        }
        let rp_tag = tc_tag;
        let rp_n = tc_n;
        if rq_tag == 2 {
            opstep = step;
            oopstep = ostep;
            step = wadd(step, 1);
            ostep = wadd(ostep, 1);
            ops = wadd(ops, 1);
            if flip != MB_NONE && opstep >= flip && rp_tag <= 1 {
                mb_put(0, 18); // "mutate: flip step "
                put_num(oopstep);
                put('\n');
                flip = MB_NONE;
                if rp_tag == 0 {
                    store64(mb_rp, MB_MUTATED);
                    store64(mb_rp + 8, 0);
                    store64(mb_rp + 16, 0);
                    store64(mb_rp + 24, 0);
                    rp_tag = 1;
                    rp_n = 1;
                } else {
                    rp_tag = 0;
                    rp_n = 0;
                }
            }
            mb_oframe(rq_tag, rq_n, mb_rq);
            mb_oreply(rq_tag, rp_tag, rp_n, mb_rp);
            last_op = 1;
        } else if rq_tag == 3 {
            if rq_n > 0 {
                list = rq_n / 3;
            }
            mb_oframe(rq_tag, rq_n, mb_rq);
            let mutate = last_op && cell != MB_NONE && opstep >= cell && rp_tag == 0 && rp_n == list && list > 0;
            if mutate && list > 0 && list <= MB_FW {
                let c = index % list;
                store64(mb_rp + c * 32, load64(mb_rp + c * 32) ^ 1);
                mb_oreply(rq_tag, rp_tag, rp_n, mb_rp);
                store64(mb_rp + c * 32, load64(mb_rp + c * 32) ^ 1);
                // The reference's state is the recorded one again.
                mb_oframe(17, 0, mb_rp);
                mb_oframe(0, 0, mb_rp);
                mb_oframe(3, 0, mb_rp);
                mb_oreply(3, rp_tag, rp_n, mb_rp);
                ostep = wadd(ostep, 1);
                mb_put(0, 8); // "mutate: "
                mb_put(18, 10); // "cell step "
                put_num(oopstep);
                mb_put(28, 7); // " index "
                put_num(c);
                put('\n');
                cell = MB_NONE;
            } else {
                mb_oreply(rq_tag, rp_tag, rp_n, mb_rp);
            }
            if last_op && ops == head {
                break;
            }
            last_op = 0;
        } else {
            if rq_tag == 5 || rq_tag == 17 {
                step = wadd(step, 1);
                ostep = wadd(ostep, 1);
            }
            if rq_tag != 4 && rq_tag != 16 && rq_tag != 18 {
                last_op = 0;
            }
            mb_oframe(rq_tag, rq_n, mb_rq);
            mb_oreply(rq_tag, rp_tag, rp_n, mb_rp);
        }
    }
    mb_oflush();
    sys_close(mb_ofd);
    sys_close(mb_fd);
    mb_put(0, 8); // "mutate: "
    put_num(ops);
    mb_put(35, 13); // " ops written\n"
    flush();
    return 0;
}
