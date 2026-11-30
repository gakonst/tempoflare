// Each ct_ function below but ct_good, ct_id, ct_intrinsics_ok and
// ct_pubarg_ok breaks a ctlint rule (named after it; early_return and
// taint_param also trip return and index), as do entry_bad, entry_pubvar
// and two names of the ct-require line; tests/crypto/ctlint/run.sh requires
// exactly bad.expected.
const N = 4;
var tab: [u64; 16];

fn ct_branch(x: u64) -> u64 {
    let r = 0;
    if x == 1 {
        r = 2;
    }
    return r;
}

fn ct_branch_andand(x: u64) -> u64 {
    return x == 1 && x == 2;
}

fn ct_early_return(x: u64) -> u64 {
    return x;
    return 0;
}

fn ct_loop_secret_bound(x: u64) -> u64 {
    let i = 0;
    while i < x fuel 64 {
        i = i + 1;
    }
    return i;
}

fn ct_index_secret(x: u64) -> u64 {
    return tab[x & 15];
}

fn ct_index_laundered(x: u64) -> u64 {
    let j = 0;
    j = tab[0];
    return tab[j];
}

fn ct_div_secret(x: u64) -> u64 {
    return x / 3;
}

fn ct_addr_secret(x: u64) -> u64 {
    return load64(x);
}

fn ct_call_nonct(x: u64) -> u64 {
    return helper(x);
}

// ct-public: d
fn ct_taint_param(d: u64) -> u64 {
    d = tab[d];
    return d;
}

fn helper(x: u64) -> u64 {
    if x == 0 {
        return 1;
    }
    return 2;
}

// ct-public: d
fn ct_good(d: u64, x: u64) -> u64 {
    let acc = 0;
    let i = 0;
    while i < N fuel 4 {
        let m = wsub(0, (x >> i) & 1);
        acc = acc ^ (tab[d * 4 + (i + 1) % N] & m);
        i = i + 1;
    }
    let k = N / 2;
    return ct_id(acc ^ load64(d + k));
}

fn ct_id(x: u64) -> u64 {
    return x;
}

// The selfhost4 intrinsics are allowed calls: no violation here.
// ct-public: d
fn ct_intrinsics_ok(d: u64, x: u64, y: u64) -> u64 {
    let lo = wmul(x, y);
    let hi = mulhi(x, y);
    let s0 = adc(lo, hi, 0);
    let s1 = sbb(hi, lo, carry());
    let r = rotl(s0, 13) ^ rotr(s1, 7) ^ not(carry());
    return r + d;
}

// pubarg: a secret passed where the callee's parameter is ct-public.
fn ct_pubarg_secret(x: u64) -> u64 {
    return ct_good(x, 1);
}

fn ct_pubarg_ok(x: u64) -> u64 {
    return ct_good(N + 1, x);
}

// A ct-entry shell: public branches, early returns, && and || are fine.
// ct-entry
// ct-public: n
fn entry_ok(n: u64, key: u64) -> u64 {
    if n == 0 || n > N {
        return 0;
    }
    let i = 0;
    while i < n && i != 3 fuel 4 {
        i = i + 1;
    }
    // ct-declassify: the comparison's result is published
    let ok = ct_id(key);
    if ok != 1 {
        return 1;
    }
    return ct_good(n, key);
}

// ...but not a branch on a secret, a call outside the checked functions or
// a secret loop bound.
// ct-entry
fn entry_bad(key: u64) -> u64 {
    if ct_id(key) == 1 {
        return 1;
    }
    let j = key;
    while j < N fuel 4 {
        j = j + 1;
    }
    return helper(key);
}

// A public global (counter, flag, length): a secret stored in it is taint;
// a ct-trusted statement may call outside the checked functions.
// ct-public: a counter
var pubctr: u64;

// ct-entry
fn entry_pubvar(key: u64) -> u64 {
    pubctr = pubctr + 1;
    // ct-trusted: helper only sees the public counter
    helper(pubctr);
    pubctr = ct_id(key);
    return 0;
}

// An attribute line (@slots, @trusted, @total) between a ct-public line and
// its fn does not detach the annotation: n stays public, so the loop on it
// is no violation.
// ct-public: n
@slots(a)
fn ct_attr_pub(a: u64, n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel 64 {
        s = s + a;
        i = i + 1;
    }
    return s;
}

// ct-require: entry_ok ct_good helper missing_fn
