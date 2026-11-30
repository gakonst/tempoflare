// Prints random tl-ledger programs (built from rt.tl tests/lib/progs.tl
// sys.tl drivers/progs.tl): progs_main SEED N writes the first N programs of
// tests/common/progs.rs's stream for Rng(SEED), each followed by a 0 byte.
// SEED and N are decimal or 0x hex, with optional _ separators.

fn pm_arg(i: u64) -> u64 {
    let n = sys_argv_raw(i);
    if n > 64 {
        exit(2);
        return 0;
    }
    let v = 0;
    let k = 0;
    let base = 10;
    if n > 2 && sys_arg[0] == '0' && (sys_arg[1] == 'x' || sys_arg[1] == 'X') {
        base = 16;
        k = 2;
    }
    while k < n fuel 64 {
        let c = sys_arg[k];
        let d = 99;
        if c >= '0' && c <= '9' {
            d = c - '0';
        } else if c >= 'a' && c <= 'f' {
            d = c - 'a' + 10;
        } else if c >= 'A' && c <= 'F' {
            d = c - 'A' + 10;
        }
        if c != '_' {
            if d >= base {
                exit(2);
                return 0;
            }
            v = wadd(wmul(v, base), d);
        }
        k = k + 1;
    }
    return v;
}

fn main() -> u64 {
    if argc() != 3 {
        exit(2);
        return 0;
    }
    pg_seed(pm_arg(1));
    let n = pm_arg(2);
    let k = 0;
    while k < n && k < 1000000000 fuel 1000000000 {
        pg_gen();
        put_src(0, len);
        put(0);
        k = k + 1;
    }
    flush();
    return 0;
}
