// Live observer of a Tempo validator's consensus channels: dials one
// commonware-p2p authenticated::lookup peer as Tempo configures it (SAKE V0,
// CUPS V0, handshake namespace union_unique("TEMPO", "_P2P") || "_STREAM"
// (lookup appends _STREAM to the configured namespace); the validator accepts
// only keys in its tracked peer set, so SK must belong to a tracked peer),
// answers nothing but pings, and prints what arrives on votes (0) and
// certificates (1) as capture lines
//   0 <vote hex> / 1 <certificate hex>
// (the epoch muxer's subchannel prefix stripped; "E <epoch>" when it
// changes): the capture format net_devnet check and replay read.
// Each message is also decoded with consensus/codec.tl; a summary goes to
// stderr.
//   net_observe IP PORT SK PEERPK [SECONDS [COUNT [NS|- [hello]]]]
//   net_observe listen PORT SK PEERPK [...]
// The first form dials the validator. A lookup listener drops a completed
// handshake when it cannot reserve the peer, for example while its own
// dial to our registered address is in flight or cooling down. The second
// form listens on our registered address and lets the validator dial us
// (the lookup dialer redials every dial_frequency), which avoids that race.
// Stops after SECONDS (default 30) or COUNT channel 0/1 messages (default
// unlimited), then sends "bye" on channel 0 (net-shim p2p waits for it).
// Exit 0 when at least one message arrived and every one decoded, else 1.

var no_ns: [u8; 32];
var no_hs: [u8; 32] = "net_observe: connected\n";
var no_fail: [u8; 32] = "net_observe: fail ";
var no_sum: [u8; 32] = "net_observe: msgs ";
var no_votes: [u8; 16] = " votes ";
var no_certs: [u8; 16] = " certs ";
var no_bad: [u8; 16] = " undecoded ";
var no_pings: [u8; 16] = " pings ";
var no_other: [u8; 16] = " other ";
var no_bye: [u8; 8] = "bye";
var no_hello: [u8; 8] = "hello";
var no_hexd: [u8; 16] = "0123456789abcdef";
var no_nsb: [u8; 4096];

fn no_die(code: u64) -> ! {
    na_eputs(bufaddr(no_fail), 32);
    na_enum(code);
    na_eput(10);
    na_eflush();
    exit(1);
    return 0;
}

@span(a, n) @pre(n <= 16777216) fn no_puthex(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4294967296 {
        let b = mem_ld8(a, n, i);
        put(no_hexd[(b >> 4) & 15]);
        put(no_hexd[b & 15]);
        i = i + 1;
    }
    return 0;
}

// secs in ms (halts where it would wrap).
fn no_ms(secs: u64) -> u64 {
    if secs > 18446744073709551 {
        mem_bad();
        return 0;
    }
    return secs * 1000;
}

fn main() -> u64 {
    let ip = na_ip(1);
    let port = na_num(2);
    let sk = mem_alloc8(32);
    let peer = mem_alloc8(32);
    na_hex_key(3, sk, 32);
    na_hex_s(4, peer, 32);
    let secs = 30;
    let count = 18446744073709551615;
    if argc() > 5 {
        secs = na_num(5);
    }
    if argc() > 6 {
        count = na_num(6);
    }
    // union_unique("TEMPO", "_P2P") || "_STREAM" = 05 "TEMPO" "_P2P" "_STREAM"
    let ns = bufaddr(no_ns);
    no_ns[0] = 5;
    no_ns[1] = 84;
    no_ns[2] = 69;
    no_ns[3] = 77;
    no_ns[4] = 80;
    no_ns[5] = 79;
    no_ns[6] = 95;
    no_ns[7] = 80;
    no_ns[8] = 50;
    no_ns[9] = 80;
    // lookup's stream namespace appends "_STREAM" (lookup/network.rs STREAM_SUFFIX)
    no_ns[10] = 95;
    no_ns[11] = 83;
    no_ns[12] = 84;
    no_ns[13] = 82;
    no_ns[14] = 69;
    no_ns[15] = 65;
    no_ns[16] = 77;
    let nsn = 17;
    if argc() > 7 {
        if na_arg(7) != 1 {
            ns = bufaddr(no_nsb);
            nsn = na_hex_s(7, bufaddr(no_nsb), 2048);
        }
    }
    let c = mem_alloc8(NS_BYTES);
    let fd = U64_ALL;
    let r = 0;
    if na_arg(1) == 6 && na_a[0] == 108 {
        // listen PORT: wait for the validator to dial us (lookup dials every
        // tracked peer at its registered address); accept only PEERPK
        let lfd = sk_listen(0, port);
        if lfd == U64_ALL {
            no_die(1);
        }
        let tries = 0;
        r = 1;
        while r != 0 && tries < 50 fuel 50 {
            if sk_wait(lfd, no_ms(secs)) != 1 {
                no_die(4);
            }
            fd = sk_accept(lfd);
            if fd != U64_ALL {
                r = nc_listen(c, fd, 0, 0, sk, ns, nsn, peer);
                if r != 0 {
                    sys_close(fd);
                }
            }
            tries = tries + 1;
        }
        if r != 0 {
            no_die(10 + r);
        }
    } else {
        let tries = 0;
        while fd == U64_ALL && tries < 100 fuel 100 {
            fd = sk_connect(ip, port);
            if fd == U64_ALL {
                sk_sleep_ms(100);
            }
            tries = tries + 1;
        }
        if fd == U64_ALL {
            no_die(1);
        }
        r = nc_dial(c, fd, 0, 0, sk, ns, nsn, peer);
        if r != 0 {
            no_die(10 + r);
        }
    }
    na_eputs(bufaddr(no_hs), 32);
    na_eflush();
    if argc() > 8 {
        // HELLO: announce ourselves on channel 0 (net-shim p2p starts
        // sending once it hears from us; a real validator would drop it)
        let hf = mem_alloc8(64);
        let hk = pp_data_s(hf, 64, 0, bufaddr(no_hello), 5);
        nc_send(c, fd, hf, hk);
    }
    let cap = 16777216;
    let buf = mem_alloc8(16777216);
    let out = mem_alloc8(64);
    let start = sk_now_ms();
    let last_ping = start;
    let msgs = 0;
    let votes = 0;
    let certs = 0;
    let bad = 0;
    let pings = 0;
    let other = 0;
    let epoch = 0;
    let it = 0;
    while it < 4294967296 && msgs < count && sk_now_ms() < mem_add(start, no_ms(secs)) fuel 4294967296 {
        it = it + 1;
        let now = sk_now_ms();
        if now >= mem_add(last_ping, 5000) {
            nc_send(c, fd, out, pp_ping(out));
            last_ping = now;
        }
        let n = nc_recv(c, fd, buf, cap, 1000);
        if n == NC_TIMEOUT {
            continue;
        }
        if n == NS_FAIL {
            no_die(2);
        }
        // nc_recv returns at most cap bytes
        if n > 16777216 {
            mem_bad();
            return 1;
        }
        if pp_decode(buf, n, cap) == 0 {
            no_die(3);
        }
        if pp_kind == 1 {
            pings = mem_inc(pings);
            continue;
        }
        if pp_ch > 1 {
            other = mem_inc(other);
            continue;
        }
        let ch = pp_ch;
        let pl = pp_len;
        let p = mem_sl(buf, n, pp_off, pl);
        if pp_mux(p, pl) == 0 {
            bad = mem_inc(bad);
            continue;
        }
        if pp_sub != epoch {
            epoch = pp_sub;
            put('E');
            put(' ');
            put_num(epoch);
            put(10);
        }
        let mn = pp_len;
        let m = mem_sl(p, pl, pp_off, mn);
        if mn > 16777216 {
            mem_bad();
            return 1;
        }
        let ok = 0;
        if ch == 0 {
            ok = cw_decode_vote(m, mn);
            votes = mem_add(votes, ok);
        } else {
            ok = cw_decode_cert(m, mn);
            certs = mem_add(certs, ok);
        }
        if ok == 0 {
            bad = mem_inc(bad);
        }
        put('0' + ch);
        put(' ');
        no_puthex(m, mn);
        put(10);
        flush();
        msgs = mem_inc(msgs);
    }
    // tell the peer we are done (net-shim p2p stops on it)
    let fr = mem_alloc8(64);
    let k = pp_data_s(fr, 64, 0, bufaddr(no_bye), 3);
    nc_send(c, fd, fr, k);
    na_eputs(bufaddr(no_sum), 32);
    na_enum(msgs);
    na_eputs(bufaddr(no_votes), 16);
    na_enum(votes);
    na_eputs(bufaddr(no_certs), 16);
    na_enum(certs);
    na_eputs(bufaddr(no_bad), 16);
    na_enum(bad);
    na_eputs(bufaddr(no_pings), 16);
    na_enum(pings);
    na_eputs(bufaddr(no_other), 16);
    na_enum(other);
    na_eput(10);
    na_eflush();
    flush();
    if msgs == 0 || bad != 0 {
        return 1;
    }
    return 0;
}
