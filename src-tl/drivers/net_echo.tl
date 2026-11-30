// commonware-stream interop driver: one Cups<Sake> connection with a real
// commonware peer (net-shim listen / dial, tests/net/interop.sh).
//   net_echo dial   IP PORT SAKE CUPS SK PEERPK NS
//       dial the peer, send ping0..ping4 (each echoed as "echo:" + msg),
//       then "bye" (answered "bye")
//   net_echo listen IP PORT SAKE CUPS SK PEERPK NS
//       accept one connection from PEERPK and echo every message as
//       "echo:" + msg until "bye", answered with "bye"
//   net_echo pk SK   print SK's ed25519 public key
// SK (32-byte ed25519 seed), PEERPK and NS in hex. Exit 0 on success; the
// failing step's code otherwise (handshake codes NS_E_* + 10).

var ne_m_dial: [u8; 8] = "dial";
var ne_ok: [u8; 32] = "net_echo: handshake ok\n";
var ne_done: [u8; 32] = "net_echo: done\n";
var ne_fail: [u8; 32] = "net_echo: fail ";
var ne_ping: [u8; 8] = "ping0";
var ne_echo: [u8; 8] = "echo:";
var ne_bye: [u8; 8] = "bye";

fn ne_die(code: u64) -> ! {
    na_eputs(bufaddr(ne_fail), 32);
    na_enum(code);
    na_eput(10);
    na_eflush();
    exit(code);
    return 0;
}

var ne_hexd: [u8; 16] = "0123456789abcdef";
var ne_s: [u8; 32];
var ne_p: [u8; 32];

// "echo:" + the n bytes of buf into msg (both 1 MiB): its length; halts on a message
// the reply cannot hold (nc_recv takes at most cap).
@span(msg, 1048576, buf, 1048576) fn ne_reply(msg: u64, buf: u64, n: u64) -> u64 {
    if n > 1048571 {
        mem_bad();
        return 0;
    }
    ns_copy(msg, bufaddr(ne_echo), 5);
    ns_copy(mem_sl(msg, 1048576, 5, n), buf, n);
    return n + 5;
}

fn main() -> u64 {
    let mode = na_arg(1);
    if mode == 2 && na_a[0] == 112 {
        // pk SK: the ed25519 public key
        na_hex_key(2, bufaddr(ne_s), 32);
        ed25519_pubkey(bufaddr(ne_s), bufaddr(ne_p));
        let i = 0;
        while i < 32 fuel 32 {
            put(ne_hexd[ne_p[i] >> 4]);
            put(ne_hexd[ne_p[i] & 15]);
            i = i + 1;
        }
        put(10);
        flush();
        return 0;
    }
    let dial = mode == 4 && na_a[0] == 100;
    let ip = na_ip(2);
    let port = na_num(3);
    let sv = na_num(4);
    let cv = na_num(5);
    let sk = mem_alloc8(32);
    let peer = mem_alloc8(32);
    let ns = mem_alloc8(4096);
    na_hex_key(6, sk, 32);
    na_hex_s(7, peer, 32);
    let nsn = na_hex_s(8, ns, 2048);
    let c = mem_alloc8(NS_BYTES);
    let buf = mem_alloc8(1048576);
    let msg = mem_alloc8(1048576);
    let fd = 0;
    if dial {
        let tries = 0;
        fd = U64_ALL;
        while fd == U64_ALL && tries < 100 fuel 100 {
            fd = sk_connect(ip, port);
            if fd == U64_ALL {
                sk_sleep_ms(100);
            }
            tries = tries + 1;
        }
        if fd == U64_ALL {
            ne_die(1);
        }
        let r = nc_dial(c, fd, sv, cv, sk, ns, nsn, peer);
        if r != NsErr.None {
            ne_die(10 + r);
        }
        na_eputs(bufaddr(ne_ok), 32);
        na_eflush();
        let i = 0;
        while i < 5 fuel 5 {
            ne_ping[4] = 48 + i;
            if nc_send(c, fd, bufaddr(ne_ping), 5) != NsErr.None {
                ne_die(2);
            }
            let n = nc_recv(c, fd, buf, 1 << 20, 10000);
            if n != 10 || ns_eq(buf, bufaddr(ne_echo), 5) == 0 || ns_eq(mem_sl(buf, 1048576, 5, 5), bufaddr(ne_ping), 5) == 0 {
                ne_die(3);
            }
            i = i + 1;
        }
        nc_send(c, fd, bufaddr(ne_bye), 3);
        let n = nc_recv(c, fd, buf, 1 << 20, 10000);
        if n != 3 || ns_eq(buf, bufaddr(ne_bye), 3) == 0 {
            ne_die(4);
        }
    } else {
        let lfd = sk_listen(ip, port);
        if lfd == U64_ALL {
            ne_die(1);
        }
        put('l');
        put('i');
        put('s');
        put('t');
        put('e');
        put('n');
        put('i');
        put('n');
        put('g');
        put(10);
        flush();
        fd = sk_accept(lfd);
        if fd == U64_ALL {
            ne_die(1);
        }
        let r = nc_listen(c, fd, sv, cv, sk, ns, nsn, peer);
        if r != NsErr.None {
            ne_die(10 + r);
        }
        na_eputs(bufaddr(ne_ok), 32);
        na_eflush();
        let k = 0;
        while k < 1000 fuel 1000 {
            let n = nc_recv(c, fd, buf, 1 << 20, 10000);
            if n == NS_FAIL || n == NC_TIMEOUT {
                ne_die(5);
            }
            if n == 3 && ns_eq(buf, bufaddr(ne_bye), 3) {
                nc_send(c, fd, bufaddr(ne_bye), 3);
                break;
            }
            let rn = ne_reply(msg, buf, n);
            if nc_send(c, fd, msg, rn) != NsErr.None {
                ne_die(6);
            }
            k = k + 1;
        }
    }
    na_eputs(bufaddr(ne_done), 32);
    na_eflush();
    return 0;
}
