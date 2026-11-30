// tl-exec: GeneralStateTests runner over json.tl and the abi.tl contract.
// st_main() reads one test file from stdin; argv[1] names the fork (Cancun,
// Prague, Osaka). For each test and each post[fork] entry it loads pre,
// env and the transaction picked by indexes, runs tx_run() and compares
// the state account by account with the entry's post "state":
//   PASS <test> <d> <g> <v>
//   FAIL <test> <d> <g> <v> <first difference>
//   SKIP <test> <d> <g> <v> <reason>   (evm_unsupported set by the evm)
// then "TOTAL <pass> <fail> <skip>". With argv[2] = count it only parses
// the file (and every 0x string in it) and prints "COUNT <cases>".
// Call order per case: sx_reset, tx_reset, pre (acct_get, acct_set_nonce,
// balance via acct_balance, acct_set_code, sto_set), env_set for every ENV_x,
// tx_set / tx_set_data / access list / blob hashes, tx_set_fork, tx_run.

@deterministic;

var st_pool: [u8; 640] = "pre|post|env|transaction|balance|nonce|code|storage|state|indexes|data|gas|value|expectException|currentCoinbase|currentNumber|currentTimestamp|currentGasLimit|currentBaseFee|currentRandom|currentDifficulty|currentExcessBlobGas|sender|to|gasLimit|gasPrice|maxFeePerGas|maxPriorityFeePerGas|accessLists|address|storageKeys|blobVersionedHashes|maxFeePerBlobGas|authorizationList|Cancun|Prague|Osaka|count|hash|logs|chainId|v|yParity|r|s|";

const K_PRE = 0;
const K_POST = 1;
const K_ENV = 2;
const K_TX = 3;
const K_BALANCE = 4;
const K_NONCE = 5;
const K_CODE = 6;
const K_STORAGE = 7;
const K_STATE = 8;
const K_INDEXES = 9;
const K_DATA = 10;
const K_GAS = 11;
const K_VALUE = 12;
const K_EXPECT = 13;
const K_COINBASE = 14;
const K_NUMBER = 15;
const K_TIMESTAMP = 16;
const K_GASLIMIT_ENV = 17;
const K_BASEFEE = 18;
const K_RANDOM = 19;
const K_DIFFICULTY = 20;
const K_EXCESS_BLOB = 21;
const K_SENDER = 22;
const K_TO = 23;
const K_GASLIMIT = 24;
const K_GASPRICE = 25;
const K_MAXFEE = 26;
const K_MAXPRIO = 27;
const K_ACCESS = 28;
const K_ADDRESS = 29;
const K_KEYS = 30;
const K_BLOBHASHES = 31;
const K_MAXBLOBFEE = 32;
const K_AUTHS = 33;
const K_CANCUN = 34;
const K_PRAGUE = 35;
const K_OSAKA = 36;
const K_JCOUNT = 37;
const K_HASH = 38;
const K_LOGS = 39;
const K_CHAINID = 40;
const K_V = 41;
const K_YPARITY = 42;
const K_R = 43;
const K_S = 44;

const ST_CASES = 1048576;
const ST_ACCTS = 1048576;

var st_arg: [u8; 64];
var st_pass: u64;
var st_fail: u64;
var st_skip: u64;
var st_fork: u64;
var st_fork_key: u64;   // registered name id of the fork
var st_name: u64;       // test name string node
var st_d: u64;
var st_g: u64;
var st_v: u64;
var st_t0: u64;         // scratch words
var st_t1: [u8; 32];
var st_t2: [u8; 32];
@range(140737488355328) var st_hbuf: u64;      // 32-byte digest buffer
var st_ab: u64;         // st_argv's last 72-byte buffer
var st_fbuf: u64;       // argv[1] (the fork name): st_ab after st_argv(1)
var st_bt: u64;        // blocktest.tl: the test's network string, printed instead of d g v

fn st_names_init() -> u64 {
    let i = 0;
    let s = 0;
    while i < 640 fuel 700 {
        let c = st_pool[i];
        if c == 0 {
            break;
        }
        if c == '|' {
            if s > i { rt_fatal(99); return 0; }
            let n = i - s;
            if n > 64 { rt_fatal(99); return 0; }
            let m = n + 8;
            st_name_put(rt_alloc(m), m, n, s);
            s = i + 1;
        }
        i = i + 1;
    }
    return 0;
}

// Copy st_pool[s..s+n) into b (m >= n bytes) and register it as a name.
@span(b, m) fn st_name_put(b: u64, m: u64, n: u64, s: u64) -> u64 {
    if n > 64 || n > m { rt_fatal(99); return 0; }
    let k = 0;
    while k < n fuel 64 {
        let q = s + k;
        if q >= 640 { rt_fatal(99); return 0; }
        span_st8(b, n, k, st_pool[q]);
        k = k + 1;
    }
    j_name_add(b, n);
    return 0;
}

// argv[i] into an arena buffer; returns its length, buffer in st_t0.
fn st_argv(i: u64) -> u64 {
    let n = st_argv_raw(i);
    if n > 64 { rt_fatal(99); return 0; }
    let b = rt_alloc(72);
    let k = 0;
    while k < n fuel 64 {
        span_st8(b, 72, k, st_arg[k]);
        k = k + 1;
    }
    st_t0 = b;
    st_ab = b;
    return n;
}

fn put_hex_digit(v: u64) -> u64 {
    if v < 10 {
        put('0' + v);
    } else {
        put('a' + v - 10);
    }
    return 0;
}

// A WORD as 0x and its minimal hex digits.
fn put_word(w: u64) -> u64 {
    put('0');
    put('x');
    let started = 0;
    let j = 0;
    while j < 64 fuel 64 {
        let k = 63 - j;
        j = j + 1;
        let v = (w_ld(w, k / 16) >> ((k % 16) * 4)) & 15;
        if v != 0 || started || k == 0 {
            put_hex_digit(v);
            started = 1;
        }
    }
    return 0;
}

@total fn put_s(a: u64, b: u64, c: u64, d: u64) -> u64 {
    // up to 4 bytes, 0 ends early
    if a != 0 { put(a); }
    if b != 0 { put(b); }
    if c != 0 { put(c); }
    if d != 0 { put(d); }
    return 0;
}

var st_msgs: [u8; 512] = "missing account|dead account|nonce|balance|code length|code byte|storage|storage extra|extra account|tx rejected txerr=|expected exception, tx applied:|unsupported|authorizationList|state root|logs hash|";
const SM_MISSING = 0;
const SM_DEAD = 1;
const SM_NONCE = 2;
const SM_BALANCE = 3;
const SM_CODELEN = 4;
const SM_CODEBYTE = 5;
const SM_STORAGE = 6;
const SM_STORAGE_EXTRA = 7;
const SM_EXTRA = 8;
const SM_REJECTED = 9;
const SM_APPLIED = 10;
const SM_UNSUPPORTED = 11;
const SM_AUTHS = 12;
const SM_ROOT = 13;
const SM_LOGS = 14;

@total fn st_msg(k: u64) -> u64 {
    let i = 0;
    let n = 0;
    while i < 512 fuel 600 {
        let c = st_msgs[i];
        if c == 0 {
            break;
        }
        if c == '|' {
            n = wadd(n, 1);
        } else if n == k {
            put(c);
        }
        i = i + 1;
    }
    return 0;
}

// The test's short name: the key between "::" and "-fork_" when present.
fn st_put_name() -> u64 {
    let l = j_len(st_name);
    if l > J_STEPS { rt_fatal(99); return 0; }
    return st_put_name_at(j_sptr(st_name, 0, l), l);
}

@span(p, l) fn st_put_name_at(p: u64, l: u64) -> u64 {
    if l > J_STEPS { rt_fatal(99); return 0; }
    let s = 0;
    let i = 0;
    while i < l fuel J_STEPS {
        if i + 1 >= l {
            break;
        }
        if st_b(p, l, i) == ':' && st_b(p, l, i + 1) == ':' {
            s = i + 2;
            break;
        }
        i = i + 1;
    }
    let e = l;
    i = s;
    while i < l fuel J_STEPS {
        if i + 6 > l {
            break;
        }
        if st_b(p, l, i) == '-' && st_b(p, l, i + 1) == 'f' && st_b(p, l, i + 2) == 'o' && st_b(p, l, i + 3) == 'r' && st_b(p, l, i + 4) == 'k' && st_b(p, l, i + 5) == '_' {
            e = i;
            break;
        }
        i = i + 1;
    }
    i = s;
    while i < l fuel J_STEPS {
        if i >= e {
            break;
        }
        put(st_b(p, l, i));
        i = i + 1;
    }
    return 0;
}

fn st_head(kind: u64) -> u64 {
    if kind == 0 {
        put_s('P', 'A', 'S', 'S');
    } else if kind == 1 {
        put_s('F', 'A', 'I', 'L');
    } else {
        put_s('S', 'K', 'I', 'P');
    }
    put(' ');
    if st_bt != 0 {
        j_put_str(st_bt);
        put(' ');
        st_put_name();
        return 0;
    }
    st_put_name();
    put(' ');
    put_num(st_d);
    put(' ');
    put_num(st_g);
    put(' ');
    put_num(st_v);
    return 0;
}

@total fn st_end() -> u64 {
    put('\n');
    flush();
    return 0;
}

// FAIL line head with difference message m.
fn st_fail(m: u64) -> u64 {
    st_head(1);
    put(' ');
    st_msg(m);
    return 1;
}

// The scratch word st_t0.
@trusted("every assignment of st_t0 (here and in blocktest.tl) is a w_new() (32 bytes) or st_argv's rt_alloc(72); halts on 0") @span(return, 32) fn st_t0p() -> u64 {
    if st_t0 == 0 { rt_fatal(99); return 0; }
    return st_t0;
}

// FAIL line head with a difference message about account word a (0: none).
fn st_fail_at(a: u64, m: u64) -> u64 {
    st_head(1);
    put(' ');
    if a != 0 {
        put_word(a);
        put(' ');
    }
    st_msg(m);
    return 1;
}

@total fn st_got_want_num(got: u64, want: u64) -> u64 {
    put_s(' ', 'g', 'o', 't');
    put(' ');
    put_num(got);
    put_s(' ', 'w', 'a', 'n');
    put_s('t', ' ', 0, 0);
    put_num(want);
    st_end();
    return 1;
}

fn st_got_want_word(got: u64, want: u64) -> u64 {
    put_s(' ', 'g', 'o', 't');
    put(' ');
    put_word(got);
    put_s(' ', 'w', 'a', 'n');
    put_s('t', ' ', 0, 0);
    put_word(want);
    st_end();
    return 1;
}

fn st_word(n: u64) -> u64 {
    let w = w_new();
    j_hex_word(n, w);
    return w;
}

@unspecced("test driver: loads a state test prestate nonce through acct_set_nonce") @grant(rawstate) fn st_load_pre(pre: u64) -> u64 {
    let n = j_len(pre);
    if n > ST_ACCTS { rt_fatal(99); return 0; }
    let k = 0;
    while k < n fuel ST_ACCTS {
        let acct = j_val(pre, k);
        let i = acct_get(st_word(j_key(pre, k)));
        if i >= SX_MAXA { rt_fatal(99); return 0; }
        acct_set_nonce(i, j_hex_u64(j_get(acct, K_NONCE)));
        j_hex_word(j_get(acct, K_BALANCE), acct_balance(i));
        let code = j_get(acct, K_CODE);
        let cl = j_hex_len(code);
        if cl > 0 {
            acct_set_code(i, st_hexb(code, cl), cl);
        }
        let sto = j_get(acct, K_STORAGE);
        let m = j_len(sto);
        if m > J_STEPS { rt_fatal(99); return 0; }
        let s = 0;
        while s < m fuel J_STEPS {
            sto_set(i, st_word(j_key(sto, s)), st_word(j_val(sto, s)));
            s = s + 1;
        }
        k = k + 1;
    }
    return 0;
}

fn st_env(env: u64, k: u64, e: u64) -> u64 {
    let n = j_get(env, k);
    let w = w_new();
    if n != 0 {
        j_hex_word(n, w);
    }
    env_set(e, w);
    return 0;
}

fn st_txw(tx: u64, k: u64, t: u64) -> u64 {
    let n = j_get(tx, k);
    if n == 0 {
        return 0;
    }
    tx_set(t, st_word(n));
    return 1;
}

// Loads the transaction for indexes d, g, v; returns 0, or 1 when the
// harness cannot express it (printed as SKIP).
fn st_load_tx(tx: u64) -> u64 {
    tx_set(TX_SENDER, st_word(j_get(tx, K_SENDER)));
    let to = j_get(tx, K_TO);
    let w = w_new();
    if j_len(to) == 0 {
        w_set64(w, 1);
        tx_set(TX_IS_CREATE, w);
    } else {
        tx_set(TX_IS_CREATE, w);
        tx_set(TX_TO, st_word(to));
    }
    st_txw(tx, K_NONCE, TX_NONCE);
    tx_set(TX_VALUE, st_word(j_at(j_get(tx, K_VALUE), st_v)));
    tx_set(TX_GASLIMIT, st_word(j_at(j_get(tx, K_GASLIMIT), st_g)));
    let data = j_at(j_get(tx, K_DATA), st_d);
    let dl = j_hex_len(data);
    tx_set_data(st_hexb(data, dl), 0, dl);
    let ty = 0;
    st_txw(tx, K_GASPRICE, TX_GASPRICE);
    let al = j_at(j_get(tx, K_ACCESS), st_d);
    if j_kind(al) == JNode.Arr {
        ty = 1;
        let n = j_len(al);
        if n > J_STEPS { rt_fatal(99); return 0; }
        let i = 0;
        while i < n fuel J_STEPS {
            let e = j_at(al, i);
            let j = tx_add_access(st_word(j_get(e, K_ADDRESS)));
            let keys = j_get(e, K_KEYS);
            let m = j_len(keys);
            if m > J_STEPS { rt_fatal(99); return 0; }
            let q = 0;
            while q < m fuel J_STEPS {
                tx_add_access_key(j, st_word(j_at(keys, q)));
                q = q + 1;
            }
            i = i + 1;
        }
    }
    if st_txw(tx, K_MAXFEE, TX_MAX_FEE) {
        ty = 2;
    }
    st_txw(tx, K_MAXPRIO, TX_MAX_PRIORITY);
    let bh = j_get(tx, K_BLOBHASHES);
    if bh != 0 {
        ty = 3;
        let n = j_len(bh);
        if n > J_STEPS { rt_fatal(99); return 0; }
        let i = 0;
        while i < n fuel J_STEPS {
            tx_add_blob_hash(st_word(j_at(bh, i)));
            i = i + 1;
        }
    }
    st_txw(tx, K_MAXBLOBFEE, TX_MAX_BLOB_FEE);
    let au = j_get(tx, K_AUTHS);
    if au != 0 {
        // EIP-7702 set-code tx: one tx_add_auth per tuple (yParity, else v).
        ty = 4;
        let n = j_len(au);
        if n > J_STEPS { rt_fatal(99); return 0; }
        let i = 0;
        while i < n fuel J_STEPS {
            let e = j_at(au, i);
            let y = j_get(e, K_YPARITY);
            if y == 0 {
                y = j_get(e, K_V);
            }
            tx_add_auth(st_word(j_get(e, K_CHAINID)), st_word(j_get(e, K_ADDRESS)), st_word(j_get(e, K_NONCE)), st_word(y), st_word(j_get(e, K_R)), st_word(j_get(e, K_S)));
            i = i + 1;
        }
    }
    let tw = w_new();
    w_set64(tw, ty);
    tx_set(TX_TYPE, tw);
    return 0;
}

// 1 when expected state (object) holds address word a.
fn st_expected(state: u64, a: u64) -> u64 {
    let n = j_len(state);
    if n > ST_ACCTS { rt_fatal(99); return 0; }
    let k = 0;
    while k < n fuel ST_ACCTS {
        j_hex_word(j_key(state, k), st_t1);
        if w_eq(st_t1, a) {
            return 1;
        }
        k = k + 1;
    }
    return 0;
}

// Compares the state with the expected post state; prints the FAIL line
// and returns 1 on the first difference.
// A state test's comparison counts the live accounts of the whole cache.
@grant(cachescan) fn st_acct_count() -> u64 {
    return acct_count();
}

@grant(rawstate) fn st_compare(state: u64) -> u64 {
    let n = j_len(state);
    if n > ST_ACCTS { rt_fatal(99); return 0; }
    let k = 0;
    while k < n fuel ST_ACCTS {
        let acct = j_val(state, k);
        let a = st_word(j_key(state, k));
        let f = acct_find(a);
        if f == 0 {
            st_fail_at(a, SM_MISSING);
            st_end();
            return 1;
        }
        if f > SX_MAXA { rt_fatal(99); return 0; }
        let i = f - 1;
        if !acct_live(i) {
            st_fail_at(a, SM_DEAD);
            st_end();
            return 1;
        }
        let wn = j_hex_u64(j_get(acct, K_NONCE));
        if acct_nonce(i) != wn {
            st_fail_at(a, SM_NONCE);
            return st_got_want_num(acct_nonce(i), wn);
        }
        let wb = st_word(j_get(acct, K_BALANCE));
        if !w_eq(acct_balance(i), wb) {
            st_fail_at(a, SM_BALANCE);
            return st_got_want_word(acct_balance(i), wb);
        }
        let code = j_get(acct, K_CODE);
        let cl = j_hex_len(code);
        if acct_code_len(i) != cl {
            st_fail_at(a, SM_CODELEN);
            return st_got_want_num(acct_code_len(i), cl);
        }
        if cl > 0 {
            if cl > J_STEPS { rt_fatal(99); return 0; }
            let c = st_code_diff(st_codeb(i, cl), st_hexb(code, cl), cl);
            if c < cl {
                st_fail_at(a, SM_CODEBYTE);
                put(' ');
                put_num(c);
                st_end();
                return 1;
            }
        }
        let sto = j_get(acct, K_STORAGE);
        let m = j_len(sto);
        if m > J_STEPS { rt_fatal(99); return 0; }
        let s = 0;
        let nz = 0;
        while s < m fuel J_STEPS {
            let key = st_word(j_key(sto, s));
            let want = st_word(j_val(sto, s));
            sto_get(i, key, st_t0);
            if !w_eq(st_t0, want) {
                st_fail_at(a, SM_STORAGE);
                put(' ');
                put_word(key);
                return st_got_want_word(st_t0p(), want);
            }
            if !w_is_zero(want) {
                nz = wadd(nz, 1);
            }
            s = s + 1;
        }
        let cn = sto_count_nonzero(i);
        if cn != nz {
            // Find a non-zero slot the expectation lacks.
            if cn > J_STEPS { rt_fatal(99); return 0; }
            let q = 0;
            while q < cn fuel J_STEPS {
                if sto_slot(i, q, st_t1, st_t2) == 0 {
                    break;
                }
                let listed = 0;
                s = 0;
                while s < m fuel J_STEPS {
                    j_hex_word(j_key(sto, s), st_t0);
                    if w_eq(st_t0, st_t1) {
                        listed = 1;
                        break;
                    }
                    s = s + 1;
                }
                if !listed {
                    st_fail_at(a, SM_STORAGE_EXTRA);
                    put(' ');
                    put_word(st_t1);
                    put(' ');
                    put_word(st_t2);
                    st_end();
                    return 1;
                }
                q = q + 1;
            }
            st_fail_at(a, SM_STORAGE_EXTRA);
            return st_got_want_num(cn, nz);
        }
        k = k + 1;
    }
    // Every expected account was found live above, at a distinct index, so
    // n live accounts means none extra: skip the O(live * n) search (it
    // timed out on EEST Osaka eip7825 access lists of ~3900 addresses).
    let c = st_acct_count();
    if c > SX_MAXA { rt_fatal(99); return 0; }
    let live = 0;
    let i = 0;
    while i < c fuel ST_ACCTS {
        if acct_live(i) {
            live = wadd(live, 1);
        }
        i = i + 1;
    }
    if live == n {
        return 0;
    }
    live = 0;
    i = 0;
    while i < c fuel ST_ACCTS {
        if acct_live(i) {
            live = wadd(live, 1);
            if live > n || !st_expected(state, acct_addr(i)) {
                st_fail_at(acct_addr(i), SM_EXTRA);
                st_end();
                return 1;
            }
        }
        i = i + 1;
    }
    return 0;
}

// The entry's post "hash" (state root, root.tl) and "logs" (logs.tl)
// against this run; prints the FAIL line and returns 1 on a mismatch. The
// per-account comparison runs first, so a "state root" FAIL is a
// difference only the root saw (an account or slot the post state omits).
fn st_check_hashes(entry: u64) -> u64 {
    let h = j_get(entry, K_HASH);
    if h != 0 {
        er_root(st_hbuf);
        w_from_be(st_t1, st_hbuf, 0, 32);
        j_hex_word(h, st_t2);
        if !w_eq(st_t1, st_t2) {
            st_fail(SM_ROOT);
            return st_got_want_word(st_t1, st_t2);
        }
    }
    let l = j_get(entry, K_LOGS);
    if l != 0 {
        lg_hash(st_hbuf);
        w_from_be(st_t1, st_hbuf, 0, 32);
        j_hex_word(l, st_t2);
        if !w_eq(st_t1, st_t2) {
            st_fail(SM_LOGS);
            put_s(' ', 'n', '=', 0);
            put_num(lg_count());
            return st_got_want_word(st_t1, st_t2);
        }
    }
    return 0;
}

fn st_case(test: u64, entry: u64) -> u64 {
    let ix = j_get(entry, K_INDEXES);
    st_d = j_num(j_get(ix, K_DATA));
    st_g = j_num(j_get(ix, K_GAS));
    st_v = j_num(j_get(ix, K_VALUE));
    sx_reset();
    tx_reset();
    st_load_pre(j_get(test, K_PRE));
    let env = j_get(test, K_ENV);
    st_env(env, K_COINBASE, ENV_COINBASE);
    st_env(env, K_NUMBER, ENV_NUMBER);
    st_env(env, K_TIMESTAMP, ENV_TIMESTAMP);
    st_env(env, K_GASLIMIT_ENV, ENV_GASLIMIT);
    st_env(env, K_BASEFEE, ENV_BASEFEE);
    st_env(env, K_RANDOM, ENV_PREVRANDAO);
    st_env(env, K_DIFFICULTY, ENV_DIFFICULTY);
    st_env(env, K_EXCESS_BLOB, ENV_EXCESS_BLOB_GAS);
    let cid = w_new();
    w_set64(cid, 1);
    env_set(ENV_CHAINID, cid);
    evm_unsupported = 0;
    if st_load_tx(j_get(test, K_TX)) {
        st_head(2);
        put(' ');
        st_msg(SM_AUTHS);
        st_end();
        st_skip = wadd(st_skip, 1);
        return 0;
    }
    tx_set_fork(st_fork);
    lg_reset();
    let r = tx_run();
    if evm_unsupported != 0 {
        st_head(2);
        put(' ');
        st_msg(SM_UNSUPPORTED);
        put(' ');
        put_num(evm_unsupported);
        st_end();
        st_skip = wadd(st_skip, 1);
        return 0;
    }
    let expect = j_get(entry, K_EXPECT);
    if expect != 0 && r == TxErr.None {
        st_fail(SM_APPLIED);
        put(' ');
        j_put_str(expect);
        st_end();
        st_fail = wadd(st_fail, 1);
        return 0;
    }
    if expect == 0 && r != TxErr.None {
        st_fail(SM_REJECTED);
        put_num(r);
        st_end();
        st_fail = wadd(st_fail, 1);
        return 0;
    }
    if st_compare(j_get(entry, K_STATE)) {
        st_fail = wadd(st_fail, 1);
        return 0;
    }
    if st_check_hashes(entry) {
        st_fail = wadd(st_fail, 1);
        return 0;
    }
    st_head(0);
    st_end();
    st_pass = wadd(st_pass, 1);
    return 0;
}

// Count mode: checks every "0x" string decodes; returns the number checked.
// A preorder walk of the tree at n with an explicit stack of open containers
// (node, next child): json.tl caps a tree's depth at J_DEPTH, below ST_DEPTH,
// and its size at J_NODE_CAP nodes.
const ST_DEPTH = 1024;
var st_stk_n: [u64; 1024];
var st_stk_i: [u64; 1024];

fn st_check_hex(root: u64) -> u64 {
    let c = 0;
    let sp = 0;
    let n = root;
    let v = 0;
    while v <= J_NODE_CAP fuel 16777217 {
        let k = j_kind(n);
        if k == JNode.Obj || k == JNode.Arr {
            if sp >= ST_DEPTH { rt_fatal(99); return 0; }
            st_stk_n[sp] = n;
            st_stk_i[sp] = 0;
            sp = sp + 1;
        } else if k == JNode.Str {
            let l = j_len(n);
            if l >= 2 {
                if span_ld8(j_sptr(n, 0, l), l, 0) == '0' && span_ld8(j_sptr(n, 0, l), l, 1) == 'x' {
                    j_hex_digits(n);
                    c = wadd(c, 1);
                }
            }
        }
        // The next node: the next child of the innermost open container.
        let next = 0;
        let q = 0;
        while q <= ST_DEPTH fuel 1025 {
            if sp == 0 {
                break;
            }
            if sp > ST_DEPTH { rt_fatal(99); return 0; }
            let t = st_stk_n[sp - 1];
            let i = st_stk_i[sp - 1];
            if i < j_len(t) {
                st_stk_i[sp - 1] = wadd(i, 1);
                if j_kind(t) == JNode.Obj {
                    n = j_val(t, i);
                } else {
                    n = j_at(t, i);
                }
                next = 1;
                break;
            }
            sp = sp - 1;
            q = q + 1;
        }
        if next == 0 {
            return c;
        }
        v = v + 1;
    }
    rt_fatal(99);
    return 0;
}

@nondeterministic("the statetest command's entry: reads argc to choose the fork and the count mode; the cases it runs come from stdin and every function it calls is checked") fn st_main() -> u64 {
    exec_init();
    er_init();
    j_init();
    st_names_init();
    st_t0 = w_new();
    let hb = rt_alloc(64);
    if hb >= 140737488355328 { rt_fatal(99); return 0; }
    st_hbuf = hb;
    if argc() < 2 {
        put_s('u', 's', 'a', 'g');
        put_s('e', ':', ' ', 's');
        put_s('t', 'a', 't', 'e');
        put_s('t', 'e', 's', 't');
        put_s(' ', 'F', 'O', 'R');
        put_s('K', ' ', '[', 'c');
        put_s('o', 'u', 'n', 't');
        put_s(']', ' ', '<', ' ');
        put_s('f', 'i', 'l', 'e');
        put('\n');
        flush();
        return 2;
    }
    let fl = st_argv(1);
    st_fbuf = st_ab;
    st_fork_key = 0;
    if fl == j_klen[K_CANCUN] && st_bytes_eq(st_fb(fl), j_kbuf(K_CANCUN, fl), fl) {
        st_fork = FORK_CANCUN;
    } else if fl == j_klen[K_PRAGUE] && st_bytes_eq(st_fb(fl), j_kbuf(K_PRAGUE, fl), fl) {
        st_fork = FORK_PRAGUE;
    } else if fl == j_klen[K_OSAKA] && st_bytes_eq(st_fb(fl), j_kbuf(K_OSAKA, fl), fl) {
        st_fork = FORK_OSAKA;
    } else {
        put_s('b', 'a', 'd', ' ');
        put_s('f', 'o', 'r', 'k');
        put('\n');
        flush();
        return 2;
    }
    let count = 0;
    if argc() > 2 {
        let cl = st_argv(2);
        count = cl == j_klen[K_JCOUNT] && st_bytes_eq(st_argb(cl), j_kbuf(K_JCOUNT, cl), cl);
    }
    st_t0 = w_new();
    j_read_stdin();
    let root = j_parse();
    let nt = j_len(root);
    if nt > ST_CASES { rt_fatal(99); return 0; }
    let t = 0;
    let cases = 0;
    while t < nt fuel ST_CASES {
        let test = j_val(root, t);
        st_name = j_key(root, t);
        let post = j_get_buf(j_get(test, K_POST), st_fb(fl), fl);
        let m = j_len(post);
        if m > ST_CASES { rt_fatal(99); return 0; }
        if count {
            cases = wadd(cases, m);
            st_check_hex(test);
        } else {
            let e = 0;
            while e < m fuel ST_CASES {
                st_case(test, j_at(post, e));
                e = e + 1;
            }
        }
        t = t + 1;
    }
    if count {
        put_s('C', 'O', 'U', 'N');
        put_s('T', ' ', 0, 0);
        put_num(cases);
        put('\n');
        flush();
        return 0;
    }
    put_s('T', 'O', 'T', 'A');
    put_s('L', ' ', 0, 0);
    put_num(st_pass);
    put(' ');
    put_num(st_fail);
    put(' ');
    put_num(st_skip);
    put('\n');
    flush();
    return 0;
}

@halts("unreviewed") @span(a, n, b, n) fn st_bytes_eq(a: u64, b: u64, n: u64) -> u64 {
    if n > J_STEPS { rt_fatal(99); return 0; }
    let i = 0;
    while i < n fuel J_STEPS {
        if st_ld8(a, n, i) != st_ld8(b, n, i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// Byte i of the span p[0..n), halting outside it.
@span(p, n) fn st_b(p: u64, n: u64, i: u64) -> u64 {
    if i >= n { rt_fatal(99); return 0; }
    return span_ld8(p, n, i);
}

// Byte access to a harness buffer p[0..n) (words: p[0..8n)): @pre and a halting check keep it inside.
@halts("unreviewed") @span(p, n) @pre(i < n) fn st_ld8(p: u64, n: u64, i: u64) -> u64 {
    if i >= n { rt_fatal(99); return 0; }
    return load8(p + i);
}

@halts("unreviewed") @span(p, n) @pre(i < n && v <= 255) fn st_st8(p: u64, n: u64, i: u64, v: u64) -> u64 {
    if i >= n || v > 255 { rt_fatal(99); return 0; }
    store8(p + i, v);
    return 0;
}

// Word i of the n-byte span p.
@trusted("p maps n bytes (its @span); i < n / 8 is checked (halts otherwise), so p + 8 * i maps 8 bytes") @span(p, n) fn st_st64(p: u64, n: u64, i: u64, v: u64) -> u64 {
    if i >= n / 8 { rt_fatal(99); return 0; }
    store64(p + i * 8, v);
    return 0;
}

// The command line (tl0c/det.tl): argv's one reader.
world statetest_os {
    env: st_argv_raw;
}

@trusted("argv builtin: argv[i] into the 64-byte st_arg, at most 64 bytes") fn st_argv_raw(i: u64) -> u64 {
    return argv(i, st_arg, 0, 64);
}

@trusted("st_ab and st_fbuf are 0 or st_argv's 72-byte rt_alloc buffers (their only assignments); halts on 0 or l > 64") @span(return, l) fn st_argb(l: u64) -> u64 {
    if st_ab == 0 || l > 64 { rt_fatal(99); return 0; }
    return st_ab;
}

@trusted("st_fbuf is 0 or st_argv(1)'s 72-byte rt_alloc buffer (its only assignment); halts on 0 or l > 64") @span(return, l) fn st_fb(l: u64) -> u64 {
    if st_fbuf == 0 || l > 64 { rt_fatal(99); return 0; }
    return st_fbuf;
}

// The "0x.." node's decoded bytes (j_hex_bytes, an arena buffer of j_hex_len(n) bytes).
@trusted("j_hex_bytes decodes into an arena buffer of j_hex_len(n) bytes; halts unless l == j_hex_len(n)") @span(return, l) fn st_hexb(n: u64, l: u64) -> u64 {
    if l != j_hex_len(n) { rt_fatal(99); return 0; }
    return j_hex_bytes(n);
}

// Account i's code (acct_set_code stores only a buffer its @span proves to map acct_code_len bytes).
@trusted("acct_set_code's @span(buf, n) proves the stored buffer maps n == acct_code_len(i) bytes; halts unless i < SX_MAXA and l == acct_code_len(i)") @span(return, l) fn st_codeb(i: u64, l: u64) -> u64 {
    if i >= SX_MAXA || l != acct_code_len(i) { rt_fatal(99); return 0; }
    return acct_code(i);
}

// First index where a[0..n) and b[0..n) differ, or n.
@span(a, n, b, n) fn st_code_diff(a: u64, b: u64, n: u64) -> u64 {
    if n > J_STEPS { rt_fatal(99); return 0; }
    let c = 0;
    while c < n fuel J_STEPS {
        if span_ld8(a, n, c) != span_ld8(b, n, c) {
            return c;
        }
        c = c + 1;
    }
    return n;
}

// json.tl: a string node's bytes start at j_in + j_start(n), inside the input.
fn st_jstr(n: u64) -> u64 {
    return j_in + j_start(n);
}

unitless st_check_hex.root "a node index of the parsed JSON tree (its top object), not a state root";
