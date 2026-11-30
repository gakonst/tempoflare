// A blocking commonware-stream connection over a TCP socket (net/stream.tl
// + net/sock.tl): the SAKE exchange as commonware_stream::sake::Sake does it
// (prelude, Syn, SynAck, Ack, each frame bounded by its fixed size) and CUPS
// records. Build after net/stream.tl and net/sock.tl. Names nc_.
//   nc_dial(c, fd, sv, cv, sk, ns, nsn, peer) -> NsErr.None | another NsErr
//   nc_listen(c, fd, sv, cv, sk, ns, nsn, want) -> as nc_dial;  want: the
//       expected dialer key (the bouncer), or 0 to accept any; the
//       dialer's key is then at c + NS_PEER
//   nc_send(c, fd, msg, n) -> NsErr.None | NsErr.Io
//   nc_recv(c, fd, out, cap, ms) -> length | NS_FAIL (error) | NC_TIMEOUT
// Timestamps: a peer's must lie in [now - NC_AGE, now + NC_BOUND) as
// commonware's Sake checks it (Tempo's defaults: handshake_stale_after and
// synchrony_bound; 10 s and 5 s here). The ephemeral secret comes from
// getrandom. Handshake reads time out after NC_HS_MS (nc_hs_ms when a
// caller sets it: net/peers.tl's np_dial, inside the validator's loop).

const NC_TIMEOUT = 18446744073709551614;
const NC_AGE = 10000;
const NC_BOUND = 5000;
const NC_HS_MS = 10000;
var nc_hs_ms: Millis;

@total fn nc_hs() -> u64 {
    if nc_hs_ms != 0 {
        return nc_hs_ms;
    }
    return NC_HS_MS;
}

var nc_esk: [u8; 32];
var nc_buf: [u8; 512];
var nc_msg: [u8; 512];

@span(c, NS_BYTES, sk, 32) fn nc_init(c: u64, sv: u64, cv: u64, sk: u64) -> u64 {
    let now = sk_now_ms();
    let lo = 0;
    if now > NC_AGE {
        lo = now - NC_AGE;
    }
    sk_random(bufaddr(nc_esk), 32);
    ns_init(c, sv, cv, sk, now, lo, mem_add(now, NC_BOUND), nc_esk);
    return 0;
}

@span(msg, n) fn nc_send_frame(fd: u64, msg: u64, n: u64) -> u64 {
    // ct-declassify: a handshake message (its confirmation included) goes on
    // the wire
    let k = ns_frame_s(nc_buf, 512, msg, n);
    return sk_write_all(fd, bufaddr(nc_buf), k);
}

// A handshake frame of exactly want bytes into nc_msg; 0 ok.
fn nc_recv_frame(fd: u64, want: u64) -> NsErr {
    ns_vreset();
    let i = 0;
    while i < 5 fuel 5 {
        if sk_read_exact(fd, mem_at(bufaddr(nc_buf), 512, i), 1, nc_hs()) != 0 {
            return NsErr.Io;
        }
        let r = ns_vfeed(nc_buf[i]);
        i = i + 1;
        if r == 2 {
            return NsErr.Frame;
        }
        if r == 1 {
            if ns_vval != want || want > 512 {
                return NsErr.Frame;
            }
            if sk_read_exact(fd, bufaddr(nc_msg), want, nc_hs()) != 0 {
                return NsErr.Io;
            }
            return NsErr.None;
        }
    }
    return NsErr.Frame;
}

// Handshake scratch (static: nothing per connection, so neither dialing
// again nor anyone connecting grows the arena).
var nc_peer: [u8; 32];
var nc_sa: [u8; 160];

@span(c, NS_BYTES, sk, 32, peer, 32) fn nc_dial(c: u64, fd: u64, sv: u64, cv: u64, sk: u64, ns: u64, nsn: u64, peer: u64) -> NsErr {
    nc_init(c, sv, cv, sk);
    if nc_send_frame(fd, c + NS_PK, 32) != 0 {
        return NsErr.Io;
    }
    ns_dial_start(c, ns, nsn, peer, nc_sa);
    if nc_send_frame(fd, nc_sa, NS_SYN) != 0 {
        return NsErr.Io;
    }
    let r = nc_recv_frame(fd, NS_SYNACK);
    if r != NsErr.None {
        return r;
    }
    r = ns_dial_end(c, nc_msg, bufaddr(nc_sa));
    if r != NsErr.None {
        return r;
    }
    if nc_send_frame(fd, nc_sa, NS_ACK) != 0 {
        return NsErr.Io;
    }
    return NsErr.None;
}

@span(c, NS_BYTES, sk, 32, want, 32) fn nc_listen(c: u64, fd: u64, sv: u64, cv: u64, sk: u64, ns: u64, nsn: u64, want: u64) -> NsErr {
    let r = nc_recv_frame(fd, 32);
    if r != NsErr.None {
        return r;
    }
    ns_copy(nc_peer, nc_msg, 32);
    if want != 0 {
        if ns_eq(nc_peer, want, 32) == 0 {
            return NsErr.Peer;
        }
    }
    r = nc_recv_frame(fd, NS_SYN);
    if r != NsErr.None {
        return r;
    }
    // the clock is read after the Syn arrives, as commonware does
    nc_init(c, sv, cv, sk);
    r = ns_listen_start(c, ns, nsn, nc_peer, nc_msg, nc_sa);
    if r != NsErr.None {
        return r;
    }
    if nc_send_frame(fd, nc_sa, NS_SYNACK) != 0 {
        return NsErr.Io;
    }
    r = nc_recv_frame(fd, NS_ACK);
    if r != NsErr.None {
        return r;
    }
    return ns_listen_end(c, nc_msg);
}

var nc_out: u64;
var nc_cap: u64;
var nc_hdr: [u8; 32];

// The record buffer holds at least n bytes. It grows by doubling: the arena
// is never freed, so growing to each new largest record (a peer can send
// sizes that creep up 64 KiB at a time) would cost the sum of all sizes,
// ~2 GiB on the way to 16 MiB, where doubling costs twice the largest.
fn nc_room(n: u64) -> u64 {
    if nc_cap >= n {
        return 0;
    }
    // cap = 65536 << (s - 16), doubled while below n
    let s = 16;
    while s < 63 && (1 << s) < n fuel 64 {
        s = s + 1;
    }
    if s > 63 {
        rt_fatal(70);
        return 0;
    }
    let cap = 1 << s;
    if cap < n {
        // cap * 2 trapped past 2^64
        rt_fatal(70);
        return 0;
    }
    nc_cap = cap;
    nc_out = rt_alloc(cap);
    return 0;
}

// The record buffer: at least NC_OMIN bytes (nc_room's smallest cap).
const NC_OMIN = 65536;
@trusted("nc_out is 0 or the rt_alloc(nc_cap) block nc_room made (its only assignment), nc_cap >= 65536; halts on 0") @span(return, NC_OMIN) fn nc_g_out() -> u64 {
    if nc_out == 0 {
        rt_fatal(70);
        return 0;
    }
    return nc_out;
}

@span(c, NS_BYTES) fn nc_send(c: u64, fd: u64, msg: u64, n: u64) -> NsErr {
    if n > CP_NMAX {
        // larger than a record's plaintext (crypto/chacha20poly1305.tl)
        return NsErr.Io;
    }
    nc_room(mem_add(n, 64));
    let k = ns_seal(c, msg, n, nc_g_out());
    if sk_write_all(fd, nc_out, k) != 0 {
        return NsErr.Io;
    }
    return NsErr.None;
}

// One record into out (cap bytes of plaintext at most); waits up to ms for
// its first byte.
@span(c, NS_BYTES) fn nc_recv(c: u64, fd: u64, out: u64, cap: u64, ms: Millis) -> u64 {
    let w = sk_wait(fd, ms);
    if w == 0 {
        return NC_TIMEOUT;
    }
    if w == 2 {
        return NS_FAIL;
    }
    let hdr = bufaddr(nc_hdr);
    if cap > 18446744073709551599 {
        // cap + 16 trapped
        rt_fatal(70);
        return NS_FAIL;
    }
    let n16 = 0;
    if ns_ld(c, NS_CV) == 0 {
        ns_vreset();
        let i = 0;
        let done = 0;
        while i < 5 && done == 0 fuel 5 {
            if sk_read_exact(fd, mem_at(hdr, 32, i), 1, NC_HS_MS) != 0 {
                return NS_FAIL;
            }
            let r = ns_vfeed(nc_hdr[i]);
            i = i + 1;
            if r == 2 {
                return NS_FAIL;
            }
            if r == 1 {
                done = 1;
            }
        }
        if done == 0 || ns_vval < 16 || ns_vval > cap + 16 {
            return NS_FAIL;
        }
        n16 = ns_vval;
    } else {
        if sk_read_exact(fd, hdr, 20, NC_HS_MS) != 0 {
            return NS_FAIL;
        }
        let n = ns_v1_open_hdr(c, hdr);
        if n == NS_FAIL || n > cap {
            return NS_FAIL;
        }
        n16 = n + 16;
    }
    if n16 > NS_RMAX {
        // larger than a record (crypto/chacha20poly1305.tl's CP_NMAX)
        return NS_FAIL;
    }
    nc_room(mem_add(n16, 64));
    if sk_read_exact(fd, nc_out, n16, NC_HS_MS) != 0 {
        return NS_FAIL;
    }
    return ns_open_body(c, nc_out, n16, out);
}

@deterministic;
