// A mutation canary driver (built from rt.tl sys.tl u256.tl lex.tl parse.tl
// num.tl prover.tl check.tl tests/mutant_check.tl): argv[1] is a tl-ledger
// program, argv[2] a patch file "FIND@@@@\nREPLACE@@@@\n" (FIND and REPLACE
// may span lines and end in a newline). FIND must occur exactly once in the
// program; the driver replaces it and checks the result like
// drivers/check.tl, printing check()'s diagnostics and stats, or the parse
// error ("error <kind> <line>", exit 1). Exit 2: bad usage, an unreadable
// file, a malformed patch or a FIND that does not occur exactly once.
//
// The patches in tests/bugc/ are behaviour canaries: mutants of our ledger
// programs that a checker must reject, or (blind spots, frozen as accepted)
// mutants it cannot see yet.

const MU_CAP = 65536;

var mu_patch: [u8; MU_CAP];
var mu_base: [u8; MAX_SRC];
var mu_sep: [u8; 8] = "@@@@\n";
var mu_l_usage: [u8; 48] = "usage: mutant_check <file.tl> <patch>\n";
var mu_l_patch: [u8; 40] = "mutant_check: malformed patch\n";
var mu_l_once: [u8; 56] = "mutant_check: FIND does not occur exactly once\n";
var mu_l_read: [u8; 40] = "mutant_check: cannot read a file\n";

// The NUL-terminated string in the n bytes at p.
@span(p, n) fn mu_puts(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 4096 && load8(p + i) != 0 fuel 4096 {
        put(load8(p + i));
        i = i + 1;
    }
    flush();
    return 0;
}

// Whether a[i..i + bn) (inside an bytes) equals b (bn bytes).
@span(a, an, b, bn) fn mu_eq(a: u64, an: u64, i: u64, b: u64, bn: u64) -> u64 {
    let k = 0;
    while k < bn && k < MAX_SRC fuel MAX_SRC {
        if i >= an {
            return 0;
        }
        let j = i + k;
        if j >= an {
            return 0;
        }
        if load8(a + j) != load8(b + k) {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// Where b (bn bytes) first occurs in a (an bytes) at or after from, or U64_ALL.
@span(a, an, b, bn) fn mu_find(a: u64, an: u64, from: u64, b: u64, bn: u64) -> u64 {
    if bn > an {
        return U64_ALL;
    }
    let i = from;
    let it = 0;
    while i <= an - bn && it < 1048577 fuel 1048577 {
        it = it + 1;
        if mu_eq(a, an, i, b, bn) == 1 {
            return i;
        }
        i = i + 1;
    }
    return U64_ALL;
}

// The separator at or after from that starts a line (offset 0 or after '\n').
@span(p, n) fn mu_sep_at(p: u64, n: u64, from: u64) -> u64 {
    let i = from;
    let it = 0;
    while i < n && it < MU_CAP fuel MU_CAP {
        it = it + 1;
        let k = mu_find(p, n, i, bufaddr(mu_sep), 5);
        if k == U64_ALL {
            return U64_ALL;
        }
        if k == 0 {
            return k;
        }
        let km = k - 1;
        if km < n {
            if load8(p + km) == '\n' {
                return k;
            }
        }
        i = k + 1;
    }
    return U64_ALL;
}

// Parse and check the lexed program, as drivers/check.tl does.
@total
fn mu_parse_check() -> u64 {
    program();
    return check();
}

fn main() -> u64 {
    if argc() < 3 {
        mu_puts(bufaddr(mu_l_usage), 48);
        return 2;
    }
    init_words();
    let pp = bufaddr(mu_patch);
    let pn = sys_read_file(sys_argv(2), pp, MU_CAP);
    if pn == U64_ALL || pn >= MU_CAP {
        mu_puts(bufaddr(mu_l_read), 40);
        return 2;
    }
    let s1 = mu_sep_at(pp, pn, 0);
    if s1 == U64_ALL || s1 >= pn {
        mu_puts(bufaddr(mu_l_patch), 40);
        return 2;
    }
    let r0 = s1 + 5;
    let s2 = mu_sep_at(pp, pn, r0);
    if s2 == U64_ALL || s1 == 0 || s2 < r0 || s2 > pn {
        mu_puts(bufaddr(mu_l_patch), 40);
        return 2;
    }
    let rn = s2 - r0;
    if sys_load_src(sys_argv(1)) != 0 {
        mu_puts(bufaddr(mu_l_read), 40);
        return 2;
    }
    let bn = len;
    let i = 0;
    while i < bn && i < MAX_SRC fuel MAX_SRC {
        mu_base[i] = src[i];
        i = i + 1;
    }
    let base = bufaddr(mu_base);
    let at = mu_find(base, bn, 0, pp, s1);
    if at == U64_ALL || s1 > bn || at > bn || mu_find(base, bn, at + 1, pp, s1) != U64_ALL {
        mu_puts(bufaddr(mu_l_once), 56);
        return 2;
    }
    if bn - s1 + rn >= MAX_SRC {
        mu_puts(bufaddr(mu_l_patch), 40);
        return 2;
    }
    let o = at;
    let j = r0;
    while j < s2 && o < MAX_SRC fuel MU_CAP {
        src[o] = mu_patch[j];
        o = o + 1;
        j = j + 1;
    }
    i = at + s1;
    while i < bn && i < MAX_SRC && o < MAX_SRC fuel MAX_SRC {
        src[o] = mu_base[i];
        o = o + 1;
        i = i + 1;
    }
    if o > MAX_SRC {
        fail(K_LIMIT, 0);
    }
    len = o;
    if lex() != 0 {
        fail(K_SYNTAX, lex_line);
    }
    mu_parse_check();
    flush();
    return 0;
}
