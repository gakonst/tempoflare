// net/conn.tl + net/sock.tl over real loopback TCP, tl dialer against tl
// listener (a forked child), for SAKE V0/V1 x CUPS V0/V1: handshake, 20
// echoed messages from 0 to 70000 bytes, and a dialer that expects the
// wrong listener key (rejected by both sides). The listening socket binds
// a free 127.0.0.1 port tried from one the pid picks, so runs never clash.

const TT_MAX = 1000000;
@capacity(TT_MAX, drop) var tt_pass: u64;
@capacity(TT_MAX, drop) var tt_fail: u64;
var tt_ns: [u8; 8] = "tl-tcp";

fn tt_check(ok: u64, id: u64) -> u64 {
    if ok != 0 {
        if tt_pass < TT_MAX {
            tt_pass = tt_pass + 1;
        }
        return 0;
    }
    if tt_fail < TT_MAX {
        tt_fail = tt_fail + 1;
    }
    put('F');
    put(' ');
    put_num(id);
    put(10);
    flush();
    return 0;
}

fn tt_key(dst: u64, seed: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        store8(dst + i, (seed * 41 + i * 3 + 1) & 255);
        i = i + 1;
    }
    return 0;
}

// The child: accept one connection, handshake, echo until a 0-byte message
// (echoed too); exit 0 on success, else 10 + the failing code.
fn tt_child(lfd: u64, sv: u64, cv: u64, sk: u64, want: u64) -> ! {
    let fd = sk_accept(lfd);
    let c = rt_alloc(NS_BYTES);
    let r = nc_listen(c, fd, sv, cv, sk, bufaddr(tt_ns), 6, want);
    if r != NsErr.None {
        exit(10 + r);
    }
    let buf = rt_alloc(100000);
    let it = 0;
    while it < 1000 fuel 1000 {
        it = it + 1;
        let n = nc_recv(c, fd, buf, 100000, 10000);
        if n == NS_FAIL || n == NC_TIMEOUT {
            exit(2);
        }
        if nc_send(c, fd, buf, n) != NsErr.None {
            exit(3);
        }
        if n == 0 {
            break;
        }
    }
    exit(0);
    return 0;
}

// Listen on 127.0.0.1 at a free port (getsockname is not a typed syscall):
// up to 512 ports of 10000..31999 from one the pid picks; the port in
// tt_lport, U64_ALL when none binds.
var tt_lport: u64;
fn tt_listen() -> u64 {
    let base = syscall6(39, 0, 0, 0, 0, 0, 0) % 22000;
    let k = 0;
    while k < 512 fuel 512 {
        let port = 10000 + (base + k * 43) % 22000;
        let fd = sk_listen(2130706433, port);
        if fd != U64_ALL {
            tt_lport = port;
            return fd;
        }
        k = k + 1;
    }
    return U64_ALL;
}

// One run: returns the dialer's code (0 ok) and leaves the child's in tt_child_rc.
var tt_child_rc: u64;
fn tt_run(sv: u64, cv: u64, ka: u64, kb: u64, expect_pk: u64) -> u64 {
    let lfd = tt_listen();
    let port = tt_lport;
    let pka = rt_alloc(32);
    ed25519_pubkey(ka, pka);
    flush();
    let pid = syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0);
    if pid == 0 {
        tt_child(lfd, sv, cv, kb, pka);
    }
    sys_close(lfd);
    let fd = sk_connect(2130706433, port);
    let c = rt_alloc(NS_BYTES);
    let r = nc_dial(c, fd, sv, cv, ka, bufaddr(tt_ns), 6, expect_pk);
    if r == NsErr.None {
        let msg = rt_alloc(70000);
        let got = rt_alloc(70000);
        let k = 0;
        while k < 20 && r == 0 fuel 20 {
            let n = (k * k * 177) % 69999 + 1;
            if k == 19 {
                n = 0;
            }
            let i = 0;
            while i < n fuel 70000 {
                store8(msg + i, (i + k * 13) & 255);
                i = i + 1;
            }
            if nc_send(c, fd, msg, n) != NsErr.None {
                r = NsErr(100);
            }
            let m = nc_recv(c, fd, got, 70000, 10000);
            if m != n || ns_eq(msg, got, n) == 0 {
                r = NsErr(101);
            }
            k = k + 1;
        }
    }
    sys_close(fd);
    tt_child_rc = sys_wait(pid);
    return r;
}

fn main() -> u64 {
    let ka = rt_alloc(32);
    let kb = rt_alloc(32);
    let pkb = rt_alloc(32);
    tt_key(ka, 1);
    tt_key(kb, 2);
    ed25519_pubkey(kb, pkb);
    let i = 0;
    while i < 4 fuel 4 {
        let sv = i & 1;
        let cv = i >> 1;
        tt_check(tt_run(sv, cv, ka, kb, pkb) == 0, 10 + i);
        tt_check(tt_child_rc == 0, 20 + i);
        i = i + 1;
    }
    // the dialer expects its own key as the listener's: the listener's Syn
    // check fails (V1 binds both identities into the signed summary)
    tt_check(tt_run(1, 1, ka, kb, ka + 0) != 0, 30);
    tt_check(tt_child_rc == 10 + NsErr.Sig, 31);
    put('n'); put('e'); put('t'); put('_'); put('t'); put('c'); put('p'); put(' ');
    put_num(tt_pass);
    put('/');
    put_num(tt_pass + tt_fail);
    put(10);
    flush();
    return tt_fail != 0;
}
