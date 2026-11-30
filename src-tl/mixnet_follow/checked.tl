// Policy byte kernels: every byte access is against the actual owned span.
const MF_CAP = FL_STR;
// Actual caller-owned environment arena; argv/env table bounds are local.
var mf_env: [u64; 8193];
var mf_ec: u64;
var mf_av: [u64; 128];
var mf_ac: u64;
var mf_envexe: [u8; 16] = "/usr/bin/env";
// Decode only bytes returned by /proc read; a partial last record fails closed.
@total @span(p, n) @pre(n <= MF_CAP)
fn mf_env_decode(p: u64, n: u64) -> u64 {
    let i = 0; let entries = 0;
    mf_ec = 0;
    while i < n && entries < MF_CAP fuel MF_CAP {
        entries = entries + 1;
        if mf_ec >= 8192 { return 70; }
        mf_env[mf_ec] = p + i; mf_ec = mf_ec + 1;
        let terminated = 0;
        while i < n fuel MF_CAP {
            let c = load8(p + i); i = i + 1;
            if c == 0 { terminated = 1; break; }
        }
        if terminated == 0 { return 74; }
    }
    if i < n { return 74; }
    mf_env[mf_ec] = 0;
    return 0;
}
// All production entries are in the actual 16-MiB mmap: initial /proc
// bytes or later mf_cat allocations. Validate each offset before any read;
// never claim MF_CAP bytes at an unknown short C-string pointer.
@total @span(pool, cap, key, n) @pre(cap <= FL_MEM && n < MF_CAP)
fn mf_env_index(pool: u64, cap: u64, key: u64, n: u64) -> u64 {
    if mf_ec > 8192 { return rt_fatal(70); }
    let i = 0;
    while i < mf_ec && i < 8192 fuel 8192 {
        let entry = mf_env[i];
        if entry < pool { return rt_fatal(70); }
        let offset = entry - pool;
        if offset >= cap { return rt_fatal(70); }
        let pn = 0;
        while pn < MF_CAP fuel MF_CAP {
            if pn >= cap - offset { return rt_fatal(70); }
            let k = offset + pn;
            if k >= cap { return rt_fatal(70); }
            if load8(pool + k) == 0 { break; }
            pn = pn + 1;
        }
        if pn >= MF_CAP { return rt_fatal(70); }
        // A returned span needs an immutable symbolic length, not the cursor.
        let length = pn;
        let p = flb_prefix(pool + offset, cap - offset, length);
        if flb_env_match(p, length, key, n) != 0 { return i; }
        i = i + 1;
    }
    return 8192;
}
// Replace in place or append once; envp is terminated even at full capacity.
@total fn mf_env_install(index: u64, entry: u64) -> u64 {
    if mf_ec > 8192 || index > mf_ec || index >= 8192 { return rt_fatal(70); }
    mf_env[index] = entry;
    if index == mf_ec { mf_ec = mf_ec + 1; }
    mf_env[mf_ec] = 0;
    return 0;
}
@total fn mf_args(command: u64) -> u64 {
    mf_ac = 1; mf_av[0] = bufaddr(mf_envexe); mf_av[1] = 0; return mf_arg(command);
}
@total fn mf_arg(p: u64) -> u64 {
    if mf_ac >= 127 { return rt_fatal(70); }
    mf_av[mf_ac] = p; mf_ac = mf_ac + 1; mf_av[mf_ac] = 0; return 0;
}
@total fn mf_sep(c: u64) -> u64 {
    return c == ',' || c == ' ' || c == 9 || c == 10;
}
@total @span(p, n) @pre(n < MF_CAP)
fn mf_token_start(p: u64, n: u64, i: u64) -> u64 {
    while i < n fuel MF_CAP {
        if mf_sep(load8(p + i)) == 0 { break; }
        i = i + 1;
    }
    return i;
}
@total @span(p, n) @pre(n < MF_CAP)
fn mf_token_end(p: u64, n: u64, i: u64) -> u64 {
    while i < n fuel MF_CAP {
        if mf_sep(load8(p + i)) != 0 { break; }
        i = i + 1;
    }
    return i;
}
// POSIX command substitution removes trailing LF, not other whitespace.
@total @span(p, n) @pre(n <= 65536)
fn mf_trim(p: u64, n: u64) -> u64 {
    let end = n;
    while end > 0 && end <= n && end <= 65536 fuel 65536 {
        let i = end - 1;
        if i >= n { return end; }
        if load8(p + i) != 10 { break; }
        end = end - 1;
    }
    return end;
}
// A nonempty snapshot needs the full first 24 bytes. Resume only in the
// positive signed-shell arithmetic domain; reject overflow, never wrap.
@total @span(p, n) @pre(n <= 24)
fn mf_snapshot_next(p: u64, n: u64) -> u64 {
    if n != 24 { return U64_ALL; }
    let v = 0; let i = 0;
    while i < 8 fuel 8 {
        let k = 23 - i;
        if k >= n { return U64_ALL; }
        v = (v << 8) | load8(p + k); i = i + 1;
    }
    if v >= 9223372036854775807 { return U64_ALL; }
    return v + 1;
}
// Chunk-safe grep -v '^G ' transducer. State: 0=BOL, 1=pending G,
// 2=copy, 3=drop. Output is <= n+1 (one G retained across a boundary).
var mf_filter_state: u64;
@total @span(p, n, dst, cap) @pre(n <= 65536 && cap >= 65537)
fn mf_genesis_chunk(p: u64, n: u64, dst: u64, cap: u64) -> u64 {
    let state = mf_filter_state; let i = 0; let used = 0;
    while i < n fuel 65536 {
        let c = load8(p + i); i = i + 1;
        if state == 1 {
            if c == ' ' { state = 3; }
            else {
                if used >= cap { return U64_ALL; }
                store8(dst + used, 'G'); used = used + 1; state = 2;
            }
        }
        if state == 0 {
            if c == 'G' { state = 1; continue; }
            state = 2;
        }
        if state == 2 {
            if used >= cap { return U64_ALL; }
            store8(dst + used, c); used = used + 1;
        }
        if c == 10 { state = 0; }
    }
    mf_filter_state = state; return used;
}
@total fn mf_after(status: u64, finite: u64) -> u64 {
    if status == 9 { return 1; }
    if status != 0 { return 2; }
    if finite != 0 { return 3; }
    return 4;
}

// Arena/string policy below takes the actual mmap span. C-string discovery
// for argv/literals stays in the legacy adapter; no short string is promoted
// to an MF_CAP-byte span. Every helper is used by that production adapter.
var mf_used: u64;
@total @span(pool, cap, return, n)
fn mf_owned_alloc(pool: u64, cap: u64, n: u64) -> u64 {
    let used = mf_used;
    if cap > FL_MEM || used > cap { exit(70); }
    if n > cap - used { exit(70); }
    let p = flb_alloc_at(pool, cap, used, n);
    mf_used = used + n;
    return p;
}
@total @span(pool, cap, src, n)
fn mf_owned_copy(pool: u64, cap: u64, src: u64, n: u64) -> u64 {
    if n >= MF_CAP { exit(70); }
    let size = n + 1;
    let p = mf_owned_alloc(pool, cap, size);
    if n >= size { exit(70); }
    flb_copy(p, size, src, n);
    return p;
}
@total @span(pool, cap, a, n, b, m)
fn mf_owned_cat(pool: u64, cap: u64, a: u64, n: u64, b: u64, m: u64) -> u64 {
    if n >= MF_CAP { exit(70); }
    if m >= MF_CAP - n { exit(70); }
    let size = n + m + 1;
    let p = mf_owned_alloc(pool, cap, size);
    if flb_cat(p, size, a, n, b, m) != 0 { exit(70); }
    return p;
}
@total @span(pool, cap)
fn mf_owned_dec(pool: u64, cap: u64, v: u64) -> u64 {
    let p = mf_owned_alloc(pool, cap, 32);
    if flb_fmt(p, 32, v, 10) != 0 { exit(70); }
    return p;
}
// Bounded NUL discovery is legitimate ONLY for pointers in this owned pool.
@total @span(pool, cap)
fn mf_owned_len(pool: u64, cap: u64, p: u64) -> u64 {
    if p == 0 { return 0; }
    if cap > FL_MEM || p < pool { exit(70); }
    let offset = p - pool;
    if offset >= cap { exit(70); }
    let n = 0;
    while n < MF_CAP fuel MF_CAP {
        if n >= cap - offset { exit(70); }
        let k = offset + n;
        if k >= cap { exit(70); }
        if load8(pool + k) == 0 { return n; }
        n = n + 1;
    }
    exit(70); return 0;
}
@total @span(pool, cap, key, n)
fn mf_owned_get(pool: u64, cap: u64, key: u64, n: u64) -> u64 {
    if cap > FL_MEM || n >= MF_CAP { exit(70); }
    let i = mf_env_index(pool, cap, key, n);
    if i == 8192 { return 0; }
    if i >= 8192 { exit(70); }
    let entry = mf_env[i];
    if entry < pool { exit(70); }
    let offset = entry - pool;
    if offset >= cap { exit(70); }
    if n >= cap - offset { exit(70); }
    let start = offset + n + 1;
    if start >= cap { exit(70); }
    return pool + start;
}
@total @span(pool, cap, key, n)
fn mf_owned_default(pool: u64, cap: u64, key: u64, n: u64, value: u64) -> u64 {
    let p = mf_owned_get(pool, cap, key, n);
    if mf_owned_len(pool, cap, p) == 0 { return value; }
    return p;
}
// Form KEY=VALUE once, rather than retaining the unnecessary KEY= temporary.
// Both source spans may be earlier disjoint allocations in the same pool.
@total @span(pool, cap, key, n, value, m)
fn mf_owned_set(pool: u64, cap: u64, key: u64, n: u64, value: u64, m: u64) -> u64 {
    if cap > FL_MEM { exit(70); }
    if n >= MF_CAP { exit(70); }
    if m >= MF_CAP - n { exit(70); }
    let end = n + m + 1;
    if end >= MF_CAP { exit(70); }
    let size = end + 1;
    let entry = mf_owned_alloc(pool, cap, size);
    let j = 0;
    while j < n fuel MF_CAP {
        if j >= size { exit(70); }
        store8(entry + j, load8(key + j)); j = j + 1;
    }
    if n >= size { exit(70); }
    store8(entry + n, '=');
    j = 0;
    while j < m fuel MF_CAP {
        let k = n + 1 + j;
        if k >= size { exit(70); }
        store8(entry + k, load8(value + j)); j = j + 1;
    }
    if end >= size { exit(70); }
    store8(entry + end, 0);
    let i = mf_env_index(pool, cap, key, n);
    if i == 8192 { i = mf_ec; }
    return mf_env_install(i, entry);
}
@total @span(pool, cap, key, n, value, m)
fn mf_owned_assign(pool: u64, cap: u64, key: u64, n: u64, value: u64, m: u64) -> u64 {
    if mf_owned_get(pool, cap, key, n) != 0 {
        mf_owned_set(pool, cap, key, n, value, m);
    }
    return value;
}
@halts("a test or tool: bad input or a failed check stops it");
