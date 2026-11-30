// datadir_tool.tl: the tempolang datadir tool (scripts/harness/tl-datadir
// runs it; scripts/harness/build-datadir.sh builds it).
//
//   datadir_tool init <state>                 genesis.sh lines on stdin
//   datadir_tool import <state> <dump>        genesis.sh lines of the
//       datadir's genesis on stdin; TEMPOSB v1 dump (init-from-binary-dump)
//   datadir_tool regenesis <state> [addr ...] new genesis's lines on stdin;
//       the accounts to sync (sorted and deduplicated here)
//   datadir_tool db-state <state> <addr> [limit]   reth's JSON (default 100)
//   datadir_tool dump-lines <state>           every account/slot as A/S lines
//   datadir_tool get-account <state> <addr>   its A line (exit 1: absent)
//   datadir_tool slots <state> <addr> [limit] its S lines, keccak(slot) order
//   datadir_tool meta <state>                 the meta fields and the root
//   datadir_tool put-lines <state> [block]    stdin A/S/D lines -> one commit
//   datadir_tool set-meta <state>             alloc root + chain id from the
//       genesis.sh lines on stdin
//   datadir_tool alloc-root                   alloc-only root of stdin's lines
// Exit codes: 0 ok, 2 usage, 3 bad dump or genesis mismatch, 4 store
// failure, 5 malformed lines.

var dt_cmd: [u8; 64];
var dt_av: [u8; 4200];
var dt_p1: [u8; 4200];
var dt_p2: [u8; 4200];
var dt_p3: [u8; 4200];
var dt_addrs: [u8; 2000];   // DD_ADDRS packed 20-byte addresses (regenesis)
var dt_cmds: [u8; 200] = "init|import|regenesis|db-state|dump-lines|get-account|slots|meta|put-lines|set-meta|alloc-root|";
var dt_usage: [u8; 64] = "usage: datadir_tool <command> <state> [args] (see source)\n";

@trusted("argv builtin: argument i into the 4200-byte dt_av, at most 4095 bytes; its length") fn dt_argv(i: u64) -> u64 {
    return argv(i, dt_av, 0, 4095);
}

@halts("halt primitive: stops the process") fn dt_die() -> ! {
    syscall6(1, 2, bufaddr(dt_usage), 59, 0, 0, 0);
    exit(2);
    return 0;
}

// Argument i, 0-terminated, into the 4200-byte buf; its length (0: absent).
@span(buf, 4200) fn dt_arg(i: u64, buf: u64) -> u64 {
    if i >= argc() {
        return 0;
    }
    let n = dt_argv(i);
    if n > 4095 {
        dt_die();
    }
    rlp_copy(buf, bufaddr(dt_av), n);
    store8(buf + n, 0);
    return n;
}

@span(buf, 4200) fn dt_num(buf: u64) -> u64 {
    let v = 0;
    let i = 0;
    while i < 20 && load8(buf + i) != 0 fuel 21 {
        let c = load8(buf + i);
        if c < '0' || c > '9' {
            dt_die();
        }
        v = wadd(wmul(v, 10), c - '0');
        i = i + 1;
    }
    return v;
}

// index of the command in dt_cmds, or 99
@pre(n <= 60) fn dt_which(n: u64) -> u64 {
    let base = bufaddr(dt_cmds);
    let k = 0;
    let i = 0;
    while k < 200 && i < 200 && load8(base + i) != 0 fuel 200 {
        let j = 0;
        let q = i;
        while j < 64 && q < 200 && load8(base + q) != '|' fuel 64 {
            j = j + 1;
            q = q + 1;
        }
        if j == n && i + n <= 200 && eng_eq(mpt_sl(base, 200, i, n), bufaddr(dt_cmd), n) == 1 {
            return k;
        }
        i = q + 1;
        k = k + 1;
    }
    return 99;
}

fn main() -> u64 {
    if argc() < 2 {
        dt_die();
    }
    let n = dt_argv(1);
    if n == 0 || n > 60 {
        dt_die();
    }
    rlp_copy(bufaddr(dt_cmd), bufaddr(dt_av), n);
    let c = dt_which(n);
    if c == 10 {
        return dd_cmd_alloc_root();
    }
    if dt_arg(2, bufaddr(dt_p1)) == 0 {
        dt_die();
    }
    let st = bufaddr(dt_p1);
    if c == 0 {
        return dd_cmd_init(st);
    }
    if c == 1 {
        if dt_arg(3, bufaddr(dt_p2)) == 0 {
            dt_die();
        }
        let ram = 0;
        if dt_arg(4, bufaddr(dt_p3)) != 0 {
            ram = dt_num(bufaddr(dt_p3));
        }
        return dd_cmd_import(st, bufaddr(dt_p2), ram);
    }
    if c == 2 {
        let na = 0;
        let ac = argc();
        if ac > 3 {
            na = ac - 3;
        }
        if na > DD_ADDRS {
            dt_die();
        }
        let i = 0;
        while i < na fuel 101 {
            dt_arg(3 + i, bufaddr(dt_p2));
            dd_parse_addr_str(bufaddr(dt_p2), mpt_sl(bufaddr(dt_addrs), DD_ADDRS * 20, 20 * i, 20));
            i = i + 1;
        }
        return dd_cmd_regenesis(st, bufaddr(dt_addrs), na);
    }
    if c == 3 || c == 5 || c == 6 {
        if dt_arg(3, bufaddr(dt_p2)) == 0 {
            dt_die();
        }
        let lim = 100;
        if c == 6 {
            lim = 18446744073709551615;
        }
        if dt_arg(4, bufaddr(dt_p3)) > 0 {
            lim = dt_num(bufaddr(dt_p3));
        }
        if c == 3 {
            dd_cmd_db_state(st, bufaddr(dt_p2), lim);
            return 0;
        }
        if c == 5 {
            return dd_cmd_get_account(st, bufaddr(dt_p2));
        }
        return dd_cmd_slots(st, bufaddr(dt_p2), lim);
    }
    if c == 4 {
        return dd_cmd_dump_lines(st);
    }
    if c == 7 {
        return dd_cmd_meta(st);
    }
    if c == 8 {
        let b = 0;
        if dt_arg(3, bufaddr(dt_p2)) > 0 {
            b = dt_num(bufaddr(dt_p2));
        }
        return dd_cmd_put_lines(st, b);
    }
    if c == 9 {
        return dd_cmd_set_meta(st);
    }
    dt_die();
    return 2;
}
