// devp2p peers for the validator: eth/68 over RLPx to reth-based tempo
// nodes, so a tempolang validator and tempo validators share one mempool.
// Non-blocking, polled from the validator's loop (node/val_glue.tl
// node_idle, between the commonware network's polls), with every socket
// read and written with MSG_DONTWAIT and the handshakes run as state
// machines over per-connection buffers, so a slow, silent or dead peer
// costs the loop no more than the bytes it moves.
//
// Build: ... rlp.tl crypto/(sha256 hmac_sha256 aes aes_ctr keccak keccak_f
// keccak_stream secp256k1 secp256k1_sign secp256k1_ecdh).tl net/sock.tl
// net/ecies.tl net/rlpx.tl net/snappy.tl net/forkid.tl net/devp2p.tl
// net/dpeers.tl, and three hooks the program defines:
//   node_dw_have(h32) -> 1 when the pool already holds the transaction
//   node_dw_get(h32) -> its raw length (dw_gp = its bytes), 0 unknown
//   node_dw_tx(raw, n) -> 1 when a peer's transaction entered the pool
//   node_dw_live(i) a connection turned live: the program announces its
//       pool to that peer alone (dw_ann_add for each transaction, then
//       dw_ann_to(i)), so a peer that reconnects learns what it missed
// Names dw_.
//
//   dw_config(line, n) -> 0 | 1     one "D" line of the node input, without
//       the tag: "key PATH" (the node key: 64 hex digits, as reth's
//       --p2p-secret-key and a localnet's enode.key; created, mode 0600,
//       when missing, so the enode stays the same across restarts), "port
//       N" (listen on 0.0.0.0:N), "peer enode://HEX@IP:PORT" (dial it and
//       keep it dialed), "forks gtime b0,t123,..." (the genesis timestamp
//       and every block and time activation, for the EIP-2124 fork id),
//       "net N" (the network id; default the chain id)
//   dw_start(genesis32, chain) -> 0 | 1   after the config: 1 when the key
//       or the listener failed
//   dw_set_head(hash32, number)     the Status head (the finalized tip)
//   dw_poll(now)                    accepts, dials, handshakes, reads and
//       answers what is ready, flushes the announcements; never waits
//   dw_announce(raw, n, h32)        a transaction the pool turned pending
//       (and did not get from a devp2p peer): announced to every live peer
//       in the next poll's NewPooledTransactionHashes
//
// What a live peer gets: Pong for Ping, Ping every 15 s, empty answers to
// header, body and receipt requests (the validator serves no chain over
// devp2p), PooledTransactions from the pool for GetPooledTransactions
// (2 MiB at most, unknown hashes left out), and our announcements. What it
// sends: Transactions and PooledTransactions go to node_dw_tx;
// NewPooledTransactionHashes are requested (GetPooledTransactions, 256 a
// request) unless the pool holds them or one was requested in the last
// 10 s. A peer whose Status has another genesis, network or an
// incompatible fork id, a second connection with a key already live, a
// handshake past 10 s, 90 s without a message or 30 s of an output buffer
// that does not drain is disconnected. Targets are redialed every 5 s while
// no connection (either way) carries their key; a dial refused, unreachable
// or not connected within 10 s counts in dw_n_dfail, not in dw_n_bad. The
// listener takes at most DW_RATE_N connections an address in
// DW_RATE_MS (more are closed at once: dw_n_rate). Memory is fixed per slot
// (DW_MAX connections: 4 MiB in, 8 MiB out, the RLPx contexts reused).
// scripts/mixnet/up.sh (TL_DEVP2P, default 1) gives each full-state tl
// validator its slot's key and port and every other slot's enode;
// scripts/mixnet/devp2p.sh checks the shared mempool.

const DW_MAX = 16;
const DW_TGT = 16;
const DW_IN = 4194432;
const DW_OUT = 8388608;
const DW_BLD = 2228224;
const DW_REPLY = 2097152;
const DW_ANN = 4096;
const DW_WANT = 4096;
const DW_REQ = 256;
const DW_RATE_N = 32;       // accepted connections an address ...
const DW_RATE_MS = 10000;   // ... in this window
const DW_RIP = 32;          // addresses the limit tracks (the oldest replaced)
const DW_HS_MS = 10000;
const DW_IDLE_MS = 90000;
const DW_PING_MS = 15000;
const DW_DIAL_MS = 5000;
const DW_STUCK_MS = 30000;
const DW_RECENT_MS = 10000;
const DW_RT = 65536;
const DW_EAGAIN = 18446744073709551605;
const DW_EINTR = 18446744073709551612;
const DW_EINPROGRESS = 18446744073709551501;
const DW_DW = 64;
const DW_DWNS = 16448;

enum DwState {
    Free,
    Conn,           // dialing: waiting for the connect
    Ackw,           // auth sent, waiting for ack
    Authw,          // accepted, waiting for auth
    Hello,          // Hello sent, waiting for theirs
    Status,         // Status sent, waiting for theirs
    Live,
}

// A connection's handshake as a session (docs/TYPESTATE.md, "Parking"):
// slot i's state waits in the park table dw_st between polls, and only
// the session's steps store it (122). A token is the slot + 1: a peek
// (dw_dial_of ... dw_live_of) gives one only while the slot is in that
// state, 0 otherwise. Each step takes the token of the state it leaves,
// so the RLPx auth -> ack -> Hello -> Status order cannot be skipped,
// repeated or reordered (112, 123, 124): Hello is queued only by the step
// that read ack or auth (the secrets derived), Status only by the step
// that took the peer's Hello, and a slot turns live only from Status. A
// frame is sealed only by dw_send, @effect(dwframe), granted to those
// steps, to dw_send_p2p (Ping, Pong, Disconnect: once frames are keyed)
// and to dw_send_eth, which takes a DwUp, a peek that is non-zero only
// while the slot is live: an eth or tempo/1 message sent another way does
// not compile (90), and one before the peer's Status sends nothing.
// Tokens end with the process (no "outlives;"); dw_close ends each state
// its own way (a DwLive counts itself out of dw_n_live).
session DwPeer {
    -> DwFree by dw_slot;
    -> DwDial by dw_dial_of;
    -> DwAckW by dw_ackw_of;
    -> DwAuthW by dw_authw_of;
    -> DwHelloW by dw_hellow_of;
    -> DwStatusW by dw_statusw_of;
    -> DwLive by dw_live_of;
    -> DwUp by dw_up_of;
    DwFree -> by dw_go_dial;
    DwFree -> by dw_go_accept;
    DwDial -> by dw_go_auth;
    DwAckW -> by dw_go_ack;
    DwAuthW -> by dw_go_authed;
    DwHelloW -> by dw_go_status;
    DwStatusW -> by dw_go_live;
    DwDial -> by dw_end_dial;
    DwAckW -> by dw_end_ackw;
    DwAuthW -> by dw_end_authw;
    DwHelloW -> by dw_end_hellow;
    DwStatusW -> by dw_end_statusw;
    DwLive -> by dw_end_live;
    DwUp: dw_send_eth;
    parks dw_st;
}

var dw_on: u64;
var dw_cfg: u64;
var dw_kpath: [u8; 512];
var dw_haskey: u64;
var dw_lport: u64;
var dw_lfd: u64;
// ct-secret
var dw_priv: [u8; 32];
var dw_pub: [u8; 64];
var dw_gen: [u8; 32];
var dw_gtime: Timestamp;
var dw_net: u64;
var dw_head: [u8; 32];
var dw_headn: u64;
var dw_fd: [u64; DW_MAX];
var dw_st: [DwState; DW_MAX];
var dw_c: [u64; DW_MAX];
var dw_ib: [u64; DW_MAX];
var dw_in: [u64; DW_MAX];
var dw_fsz: [u64; DW_MAX];
var dw_ob: [u64; DW_MAX];
var dw_oh: [u64; DW_MAX];
var dw_ot: [u64; DW_MAX];
var dw_t0: [u64; DW_MAX];
var dw_last: [u64; DW_MAX];
var dw_ping: [u64; DW_MAX];
var dw_moved: [u64; DW_MAX];
var dw_tg: [u64; DW_MAX];
var dw_out: [u64; DW_MAX];
var dw_hask: [u64; DW_MAX];
var dw_tp: [u64; DW_MAX];      // the peer offered tempo/1
// A tempolang peer (its Hello's client id starts "tempolang/"): when the
// node gossips to tempolang validators over commonware channel 6
// (dw_skip_tl, node/val_glue.tl's "G" lines), its pool's transactions are
// not announced to it here too. Announced on both, each transaction
// reached every tempolang validator twice, once per protocol, and devp2p
// usually won (its announcement goes out before channel 6's 5 ms batch),
// so the peer fetched the body and then dropped channel 6's copy.
var dw_tl: [u64; DW_MAX];
var dw_skip_tl: u64;
var dw_tlname: [u8; 16] = "tempolang/";
var dw_n_askip: u64;           // announcements not sent to tempolang peers
var dw_keys: [u8; 1024];
var dw_tkey: [u8; 1024];
var dw_tip: [u64; DW_TGT];
var dw_tport: [u64; DW_TGT];
var dw_tnext: [u64; DW_TGT];
@capacity(DW_TGT, full) var dw_nt: u64;
var dw_ah: u64;
var dw_aty: [u8; DW_ANN];
var dw_asz: [u64; DW_ANN];
@capacity(DW_ANN, drop) var dw_an: u64;
var dw_want: u64;
@capacity(DW_WANT, drop) var dw_wn: u64;
var dw_rtag: u64;
var dw_rtime: u64;
unitless dw_rtime "the address of the 8 * DW_RT-byte table of request send times (dw_rtimeb), not a time";
var dw_rid: u64;
var dw_rnd: [u8; 512];
var dw_pfd: [u8; 160];
var dw_pmap: [u64; 20];
var dw_kb: [u8; 4096];
// The node key file's text (dw_read_key, dw_write_key): secret, so its
// decode and encode are held to the constant-time rules (crypto/cttaint.tl).
// ct-secret
var dw_kt: [u8; 4096];
var dw_one: [u8; 8];
var dw_sol: [u8; 16];
var dw_gp: u64;
// The length the last node_dw_get / node_dw_block returned (dw_gp maps that many bytes).
var dw_gn: u64;
var dw_now: u64;
// counters
var dw_n_in: u64;          // connections accepted
var dw_n_out: u64;         // dials started
var dw_n_live: u64;        // live now
var dw_n_lived: u64;       // ever live
var dw_n_drop: u64;
var dw_n_dup: u64;         // second connections with a live key
var dw_n_bad: u64;         // handshake, MAC, Status or framing failures
var dw_n_aout: u64;        // hashes announced (to each peer once)
var dw_n_ain: u64;         // hashes announced to us
var dw_n_req: u64;         // hashes requested
var dw_n_txin: u64;        // transactions received
var dw_n_txnew: u64;       // of those, new to the pool
var dw_n_served: u64;      // transactions served
var dw_n_adrop: u64;       // announcements dropped (queue full)
var dw_disc_last: u64;     // the last Disconnect reason a peer sent
var dw_n_dfail: u64;       // dials that failed: refused, unreachable, connect timed out
var dw_n_rate: u64;        // accepted connections closed by the per-address limit
var dw_n_apool: u64;       // pool hashes announced to peers that turned live
var dw_rip: [u64; DW_RIP]; // the limit's addresses (IPv4 + 1, 0: unused)
var dw_rt0: [u64; DW_RIP]; // their window's start
var dw_rcnt: [u64; DW_RIP];
var dw_aaddr: [u8; 16];    // accept4's peer address
var dw_alen: [u8; 8];

// The build area: messages are put together here.
const DW_BLDN = 2424832;
var dw_bld: [u8; DW_BLDN];
// devp2p.tl's dp_tmp: DP_CAP + DP_CAP / 6 + 64 bytes.
const DW_TMPN = 4893418;
// The old copy loop's fuel (words).
const DW_CPMAX = 1099511627776;
// The old loops' fuel over messages, flushes and reads.
const DW_LOOP = 1048576;

// --- checked arithmetic -----------------------------------------------------

// Arithmetic on addresses, lengths, counters and times: each trapped on
// overflow before; each halts there now (rt_fatal(70)); add, inc and sub
// are lib/mem.tl's mem_add, mem_inc and mem_sub.
fn dw_mul(a: u64, b: u64) -> u64 {
    if mulhi(a, b) == 0 {
        return wmul(a, b);
    }
    rt_fatal(70);
    return 0;
}

// --- leaves: syscalls and calls into unchecked files (rlpx.tl's rt_alloc
// allocates the rest) -----------------------------------------------------

// The world seam of discovery's UDP and TCP sockets (tl0c/det.tl).
world dpeers_net { net: dw_sys_recv, dw_sys_send, dw_sys_opt, dw_sys_socket, dw_sys_bind, dw_sys_listen, dw_sys_connect, dw_sys_soerr, dw_sys_accept, dw_sys_poll; }

@trusted("recvfrom(2) of at most n bytes into buf, MSG_DONTWAIT") fn dw_sys_recv(fd: u64, buf: u64, n: u64) -> u64 {
    return syscall6(45, fd, buf, n, DW_DW, 0, 0);
}

@trusted("sendto(2) of n bytes from buf, MSG_DONTWAIT | MSG_NOSIGNAL") fn dw_sys_send(fd: u64, buf: u64, n: u64) -> u64 {
    return syscall6(44, fd, buf, n, DW_DWNS, 0, 0);
}

@total fn dw_sys_opt(fd: u64, level: u64, opt: u64) -> u64 {
    return syscall6(54, fd, level, opt, bufaddr(dw_one), 4, 0);
}

@total fn dw_sys_socket() -> u64 {
    return syscall6(41, 2, 2049, 0, 0, 0, 0);
}

@total fn dw_sys_bind(fd: u64, port: u64) -> u64 {
    return syscall6(49, fd, sk_sockaddr(0, port), 16, 0, 0, 0);
}

@total fn dw_sys_listen(fd: u64) -> u64 {
    return syscall6(50, fd, 64, 0, 0, 0, 0);
}

@total fn dw_sys_connect(fd: u64, ip: u64, port: u64) -> u64 {
    return syscall6(42, fd, sk_sockaddr(ip, port), 16, 0, 0, 0);
}

@trusted("getsockopt(2) SO_ERROR into dw_sol (its length in dw_sol + 8)") fn dw_sys_soerr(fd: u64) -> u64 {
    return syscall6(55, fd, 1, 4, bufaddr(dw_sol), bufaddr(dw_sol) + 8, 0);
}

@trusted("accept4(2) SOCK_NONBLOCK, the peer's address into dw_aaddr/dw_alen") fn dw_sys_accept() -> u64 {
    return syscall6(288, dw_lfd, bufaddr(dw_aaddr), bufaddr(dw_alen), 2048, 0, 0);
}

@trusted("poll(2) on the k pollfds of dw_pfd (k <= 20), no wait") fn dw_sys_poll(k: u64) -> u64 {
    return syscall6(7, bufaddr(dw_pfd), k, 0, 0, 0, 0);
}

@total fn dw_read_key() -> u64 {
    return sys_read_file(bufaddr(dw_kpath), bufaddr(dw_kt), 4000);
}

@total fn dw_write_key(fd: u64) -> u64 {
    return sys_write_all(fd, bufaddr(dw_kt), 64);
}

// The program's hooks into the node (the pool and its blocks): the host
// seam (tl0c/det.tl), as node/val_glue.tl's voter hooks are.
world dpeers_host { host: dw_have, dw_get, dw_tx, dw_live, dw_block_h, dw_block_n; }

// 1 when the pool holds hash h (node_dw_have).
@span(h, 32) fn dw_have(h: u64) -> u64 {
    return node_dw_have(h);
}

// The raw length of hash h's transaction (node_dw_get; dw_gp its bytes,
// dw_gn their count).
@span(h, 32) fn dw_get(h: u64) -> u64 {
    dw_gn = node_dw_get(h);
    return dw_gn;
}

// 1 when transaction raw (n bytes) entered the pool (node_dw_tx).
@span(raw, n) fn dw_tx(raw: u64, n: u64) -> u64 {
    return node_dw_tx(raw, n);
}

fn dw_live(i: u64) -> u64 {
    return node_dw_live(i);
}

// A held block's length by hash h (node_dw_block; dw_gp its bytes, dw_gn
// their count).
@span(h, 32) fn dw_block_h(h: u64) -> u64 {
    dw_gn = node_dw_block(h, 0);
    return dw_gn;
}

// The same by number.
@trusted("node_dw_block's hash 0 asks by number: it reads no hash bytes") fn dw_block_n(num: u64) -> u64 {
    dw_gn = node_dw_block(0, num);
    return dw_gn;
}

// --- bytes ------------------------------------------------------------------

// 1 when the n bytes at a and b are equal (n is 8, 32 or 64).
@span(a, n, b, n) fn dw_eq(a: u64, b: u64, n: u64) -> u64 {
    if n > 1048576 {
        // the old loop's fuel
        rt_fatal(70);
        return 0;
    }
    let i = 0;
    while i < n fuel 1048576 {
        if mem_ld8(a, n, i) != mem_ld8(b, n, i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// The last r (< 8) bytes of a dw_mv: (s, sn) to (d, dn); r <= dn and
// r <= sn, so the j < dn and j < sn tests never end the loop early.
@span(d, dn, s, sn) fn dw_mvt(d: u64, dn: u64, s: u64, sn: u64, r: u64) -> u64 {
    let j = 0;
    while j < r && j < dn && j < sn fuel 8 {
        mem_st8(d, dn, j, mem_ld8(s, sn, j) & 255);
        j = j + 1;
    }
    return 0;
}

// Word i of src into word i of dst, both n-byte spans.
@trusted("halts unless word i (bytes 8i..8i+8) lies inside the n-byte spans dst and src") @span(dst, n, src, n) fn dw_cpw(dst: u64, src: u64, n: u64, i: u64) -> u64 {
    if i >= n / 8 {
        rt_fatal(70);
        return 0;
    }
    store64(dst + i * 8, load64(src + i * 8));
    return 0;
}

// dst = src[0..n] (dst <= src or apart: a forward copy).
@span(dst, n, src, n) fn dw_mv(dst: u64, src: u64, n: u64) -> u64 {
    let w = n / 8;
    if w > DW_CPMAX || w > n {
        // the old loop's fuel ran out
        rt_fatal(70);
        return 0;
    }
    let i = 0;
    while i < w fuel 1099511627776 {
        dw_cpw(dst, src, n, i);
        i = i + 1;
    }
    let r = n & 7;
    let o = w * 8;
    if o > n {
        rt_fatal(70);
        return 0;
    }
    return dw_mvt(dst + o, n - o, src + o, n - o, r);
}

// n bytes from byte soff of (s, sn) to byte doff of (d, dn); halts unless
// they fit.
@span(d, dn, s, sn) fn dw_cp2(d: u64, dn: u64, doff: u64, s: u64, sn: u64, soff: u64, n: u64) -> u64 {
    if doff > dn || soff > sn {
        rt_fatal(70);
        return 0;
    }
    return rx_cps(d + doff, dn - doff, s + soff, sn - soff, n);
}

// dw_eq of n bytes of (a, an) and (b, bn); halts unless n fits both.
@span(a, an, b, bn) fn dw_eqs(a: u64, an: u64, b: u64, bn: Len, n: u64) -> u64 {
    if n > an || n > bn {
        rt_fatal(70);
        return 0;
    }
    return dw_eq(a, b, n);
}

// dw_eq of the n bytes at byte ao of (a, an) and at byte bo of (b, bn).
@span(a, an, b, bn) fn dw_eq2(a: u64, an: u64, ao: u64, b: u64, bn: u64, bo: u64, n: u64) -> u64 {
    if ao > an || bo > bn {
        rt_fatal(70);
        return 0;
    }
    return dw_eqs(a + ao, an - ao, b + bo, bn - bo, n);
}

// The bytes node_dw_block / node_dw_get left at dw_gp (gn of them).
@trusted("dw_gp maps dw_gn bytes (dw_get / dw_block recorded the hook's length); gn == dw_gn and a..a+n inside it are checked here; halts otherwise") @span(return, n) fn dw_gp_at(a: u64, n: u64, gn: u64) -> u64 {
    if dw_gp == 0 || gn != dw_gn || a < dw_gp || n > gn || a - dw_gp > gn - n {
        rt_fatal(70);
        return 0;
    }
    return a;
}

// n bytes at byte off of dw_bld.
@trusted("dw_bld maps DW_BLDN bytes (its declaration); off + n <= DW_BLDN is checked here; halts otherwise") @span(return, n) fn dw_bld_at(off: Off, n: u64) -> u64 {
    if off > DW_BLDN || n > DW_BLDN - off {
        rt_fatal(70);
        return 0;
    }
    return bufaddr(dw_bld) + off;
}

// n bytes (n <= 64) from 2n hex digits at s into dst: 1, or 0 on a
// non-digit. Branch-free in the digits (the node key's text goes through
// it): every digit is decoded (na_hexd) and the verdict ORed once.
@span(s, sl, dst, dl) @pre(n <= 64) fn dw_unhex(s: u64, sl: u64, n: u64, dst: u64, dl: u64) -> u64 {
    let bad = 0;
    let i = 0;
    while i < n fuel 64 {
        let j = 2 * i;
        let j1 = j + 1;
        if j >= sl || j1 >= sl || i >= dl {
            // the callers' spans hold the 2n digits and the n bytes
            rt_fatal(70);
            return 0;
        }
        let h = na_hexd(mem_ld8(s, sl, j));
        let l = na_hexd(mem_ld8(s, sl, j1));
        bad = bad | h | l;
        mem_st8(dst, dl, i, (h & 15) * 16 + (l & 15));
        i = i + 1;
    }
    return 1 ^ ((bad >> 9) & 1);
}

// dw_unhex of the 2n digits at byte so of (s, sl) into byte dof of (d, dl).
@span(s, sl, d, dl) @pre(n <= 64) fn dw_unhex_at(s: u64, sl: u64, so: u64, n: u64, d: u64, dl: u64, dof: u64) -> u64 {
    if so > sl || dof > dl {
        rt_fatal(70);
        return 0;
    }
    return dw_unhex(s + so, sl - so, n, d + dof, dl - dof);
}

// The n bytes at src as 2n lowercase hex digits at dst, branch-free (the
// node key goes through it: no table indexed by its bytes).
@span(src, n, dst, 128) @pre(n <= 64) fn dw_tohex(src: u64, n: u64, dst: u64) -> u64 {
    let i = 0;
    while i < n && i < 64 fuel 64 {
        let b = mem_ld8(src, n, i);
        mem_st8(dst, 128, 2 * i, na_hexc(b >> 4) & 255);
        mem_st8(dst, 128, 2 * i + 1, na_hexc(b & 15) & 255);
        i = i + 1;
    }
    return 2 * n;
}

// --- config -----------------------------------------------------------------

var dw_w_key: [u8; 8] = "key";
var dw_w_port: [u8; 8] = "port";
var dw_w_peer: [u8; 8] = "peer";
var dw_w_forks: [u8; 8] = "forks";
var dw_w_net: [u8; 8] = "net";
var dw_w_enode: [u8; 16] = "enode://";

// 1 when s[0..n] starts with the word at w (NUL-terminated in its 8 bytes)
// followed by a space or the end.
@span(s, n, w, 8) fn dw_word(s: u64, n: u64, w: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        let c = mem_ld8(w, 8, i);
        if c == 0 {
            break;
        }
        if i >= n || mem_ld8(s, n, i) != c {
            return 0;
        }
        i = i + 1;
    }
    if i < n && mem_ld8(s, n, i) != ' ' {
        return 0;
    }
    return 1;
}

// The config cursor dw_cp in s[0..e]: it moves only while below e.
var dw_cp: u64;

// dw_word at byte off of (s, n).
@span(s, n, w, 8) fn dw_word_at(s: u64, n: u64, off: Off, w: u64) -> u64 {
    if off > n {
        rt_fatal(70);
        return 0;
    }
    return dw_word(s + off, n - off, w);
}
fn dw_cur(s: u64, e: u64) -> u64 {
    let p = dw_cp;
    if p > e {
        rt_fatal(70);
        return s;
    }
    return mem_at(s, e, p);
}

// s[dw_cp + d] (below e).
@span(s, e) fn dw_ch(s: u64, e: u64, d: u64) -> u64 {
    let p = mem_add(dw_cp, d);
    if p >= e {
        rt_fatal(70);
        return 0;
    }
    return mem_ld8(s, e, p);
}

// 1 when s[dw_cp] (below e) is a decimal digit.
@span(s, e) fn dw_isdig(s: u64, e: u64) -> u64 {
    if dw_cp >= e {
        return 0;
    }
    let c = dw_ch(s, e, 0);
    return c >= '0' && c <= '9';
}

// A decimal at s[dw_cp..e]: the value, dw_cp moved past it.
@span(s, e) fn dw_dec(s: u64, e: u64) -> u64 {
    let v = 0;
    let k = 0;
    while k < 32 fuel 32 {
        if dw_isdig(s, e) == 0 {
            break;
        }
        let c = dw_ch(s, e, 0) & 255;
        if c < '0' {
            rt_fatal(70);
            return v;
        }
        v = mem_add(dw_mul(v, 10), c - '0');
        dw_cp = mem_inc(dw_cp);
        k = k + 1;
    }
    if k == 32 && dw_isdig(s, e) == 1 {
        // the old loop's fuel ran out
        rt_fatal(70);
    }
    return v;
}

@span(s, e) fn dw_isspace(s: u64, e: u64) -> u64 {
    if dw_cp >= e {
        return 0;
    }
    return dw_ch(s, e, 0) == ' ';
}

@span(s, e) fn dw_sp(s: u64, e: u64) -> u64 {
    let k = 0;
    while k < 4096 fuel 4096 {
        if dw_isspace(s, e) == 0 {
            break;
        }
        dw_cp = mem_inc(dw_cp);
        k = k + 1;
    }
    if k == 4096 && dw_isspace(s, e) == 1 {
        // the old loop's fuel ran out
        rt_fatal(70);
    }
    return 0;
}

// "enode://HEX@A.B.C.D:PORT[?...]" at s[dw_cp..e] -> a dial target.
@must
@span(s, e) fn dw_enode(s: u64, e: u64) -> u64 {
    if mem_sub(e, dw_cp) >= 8 && dw_eq2(s, e, dw_cp, dw_w_enode, 16, 0, 8) == 1 {
        dw_cp = mem_add(dw_cp, 8);
    }
    let nt = dw_nt;
    if nt >= DW_TGT || mem_sub(e, dw_cp) < 129 {
        return 1;
    }
    if dw_unhex_at(s, e, dw_cp, 64, dw_tkey, 1024, 64 * nt) == 0 || dw_ch(s, e, 128) != '@' {
        return 1;
    }
    dw_cp = mem_add(dw_cp, 129);
    let ip = 0;
    let k = 0;
    while k < 4 fuel 4 {
        ip = ((ip & 16777215) << 8) | (dw_dec(s, e) & 255);
        if k < 3 {
            if dw_cp >= e || dw_ch(s, e, 0) != '.' {
                return 1;
            }
            dw_cp = mem_inc(dw_cp);
        }
        k = k + 1;
    }
    if dw_cp >= e || dw_ch(s, e, 0) != ':' {
        return 1;
    }
    dw_cp = mem_inc(dw_cp);
    dw_tip[nt] = ip;
    dw_tport[nt] = dw_dec(s, e);
    dw_tnext[nt] = 0;
    dw_nt = nt + 1;
    return 0;
}

@span(s, n) fn dw_config(s: u64, n: u64) -> u64 {
    dw_cfg = 1;
    dw_cp = 0;
    dw_sp(s, n);
    if dw_cp > n {
        // dw_cur's check: the cursor stays inside
        rt_fatal(70);
        return 0;
    }
    if dw_word_at(s, n, dw_cp, dw_w_key) == 1 {
        dw_cp = mem_add(dw_cp, 3);
        dw_sp(s, n);
        let k = 0;
        while k < 500 fuel 512 {
            if dw_cp >= n || dw_ch(s, n, 0) == ' ' {
                break;
            }
            dw_kpath[k] = dw_ch(s, n, 0) & 255;
            k = k + 1;
            dw_cp = mem_inc(dw_cp);
        }
        dw_kpath[k] = 0;
        dw_haskey = 1;
        return 0;
    }
    if dw_word_at(s, n, dw_cp, dw_w_port) == 1 {
        dw_cp = mem_add(dw_cp, 4);
        dw_sp(s, n);
        dw_lport = dw_dec(s, n);
        return 0;
    }
    if dw_word_at(s, n, dw_cp, dw_w_peer) == 1 {
        dw_cp = mem_add(dw_cp, 4);
        dw_sp(s, n);
        return dw_enode(s, n);
    }
    if dw_word_at(s, n, dw_cp, dw_w_net) == 1 {
        dw_cp = mem_add(dw_cp, 3);
        dw_sp(s, n);
        dw_net = dw_dec(s, n);
        return 0;
    }
    if dw_word_at(s, n, dw_cp, dw_w_forks) == 1 {
        dw_cp = mem_add(dw_cp, 5);
        dw_sp(s, n);
        dw_gtime = dw_dec(s, n);
        dw_sp(s, n);
        fi_reset();
        let c = 0;
        while c < 256 fuel 256 {
            if dw_cp >= n {
                break;
            }
            let kind = dw_ch(s, n, 0);
            dw_cp = mem_inc(dw_cp);
            let v = dw_dec(s, n);
            if kind == 't' {
                fi_add_time(v);
            } else if kind == 'b' {
                fi_add_block(v);
            } else {
                return 1;
            }
            if dw_cp < n && dw_ch(s, n, 0) == ',' {
                dw_cp = mem_inc(dw_cp);
            } else {
                break;
            }
            c = c + 1;
        }
        if c == 256 && dw_cp < n {
            // the old loop's fuel ran out
            rt_fatal(70);
        }
        return 0;
    }
    return 1;
}

// The node key at dw_kpath: 0 read, 1 created, 2 unreadable or invalid.
fn dw_key() -> u64 {
    let n = dw_read_key();
    if n != U64_ALL {
        // ct-declassify: a 0x prefix is the key file's format, not the key
        let px = ((dw_kt[0] ^ '0') | (dw_kt[1] ^ 'x')) == 0;
        let p = 0;
        if n >= 2 && px == 1 {
            p = 2;
        }
        if p > 2 {
            rt_fatal(70);
            return 2;
        }
        if n < p + 64 {
            return 2;
        }
        // ct-declassify: whether the file holds 64 hex digits (the node stops on a bad key file)
        let hx = dw_unhex_at(dw_kt, 4096, p, 32, dw_priv, 32, 0);
        if hx == 0 {
            return 2;
        }
        if ei_pub(bufaddr(dw_priv), bufaddr(dw_pub)) == 0 {
            return 2;
        }
        return 0;
    }
    let ok = 0;
    let t = 0;
    while ok == 0 && t < 64 fuel 64 {
        sk_random(bufaddr(dw_priv), 32);
        ok = ei_pub(bufaddr(dw_priv), bufaddr(dw_pub));
        t = t + 1;
    }
    if ok == 0 {
        return 2;
    }
    dw_tohex(dw_priv, 32, dw_kt);
    let fd = sys_open(bufaddr(dw_kpath), O_WRONLY_CREAT_TRUNC, 384);
    if slt(fd, 0) == 1 {
        return 2;
    }
    let w = dw_write_key(fd);
    sys_close(fd);
    let i = 0;
    while i < 64 fuel 64 {
        dw_kt[i] = 0;
        i = i + 1;
    }
    if w != 0 {
        return 2;
    }
    return 1;
}

// --- sockets ----------------------------------------------------------------

fn dw_rd(fd: u64, buf: u64, n: u64) -> u64 {
    let r = dw_sys_recv(fd, buf, n);
    if r == DW_EAGAIN || r == DW_EINTR {
        return 0;
    }
    if sk_bad(r) || r == 0 {
        return U64_ALL;
    }
    return r;
}

fn dw_wr(fd: u64, buf: u64, n: u64) -> u64 {
    let r = dw_sys_send(fd, buf, n);
    if r == DW_EAGAIN || r == DW_EINTR {
        return 0;
    }
    if sk_bad(r) || r == 0 {
        return U64_ALL;
    }
    return r;
}

fn dw_nodelay(fd: u64) -> u64 {
    dw_one[0] = 1;
    // IPPROTO_TCP 6, TCP_NODELAY 1
    dw_sys_opt(fd, 6, 1);
    return 0;
}

fn dw_listen(port: u64) -> u64 {
    // SOCK_STREAM | SOCK_NONBLOCK
    let fd = dw_sys_socket();
    if sk_bad(fd) {
        return 1;
    }
    dw_one[0] = 1;
    dw_sys_opt(fd, 1, 2);
    if sk_bad(dw_sys_bind(fd, port)) || sk_bad(dw_sys_listen(fd)) {
        sys_close(fd);
        return 1;
    }
    dw_lfd = fd;
    return 0;
}

// --- slots ------------------------------------------------------------------

// Every slot's buffers, made once at startup (node/val_glue.tl nd_warm)
// rather than at a slot's first connection: one mapping each for the
// DW_MAX input and output buffers and the arena's connection blocks. None
// is written here (fresh memory is zero), so a slot's pages are touched
// only when it carries a connection, as before; a process forked after
// this inherits the untouched private mappings.
var dw_ready: u64;
@once fn dw_bufs() -> u64 {
    if dw_ready == 1 {
        return 0;
    }
    dw_ready = 1;
    let ib = rt_mmap(DW_MAX * DW_IN);
    let ob = rt_mmap(DW_MAX * DW_OUT);
    let cb = rt_alloc(DW_MAX * RX_SIZE);
    let i = 0;
    while i < DW_MAX fuel DW_MAX {
        dw_ib[i] = ib + DW_IN * i;
        dw_ob[i] = ob + DW_OUT * i;
        dw_c[i] = cb + RX_SIZE * i;
        i = i + 1;
    }
    return 0;
}

// A free slot (dw_bufs' buffers) with a fresh RLPx state (its cipher and
// MAC contexts lie in the connection block): its DwFree token, or 0.
fn dw_slot(now: u64) -> DwFree {
    dw_bufs();
    let i = 0;
    while i < DW_MAX fuel DW_MAX {
        if dw_st[i] == DwState.Free {
            let c = dw_conn(i);
            let k = 0;
            while k < RX_ENC fuel RX_ENC {
                mem_st8(c, RX_SIZE, k, 0);
                k = k + 1;
            }
            k = RX_INIT;
            while k < RX_AUTH fuel RX_AUTH {
                mem_st8(c, RX_SIZE, k, 0);
                k = k + 1;
            }
            rx_cp(c + RX_PRIV, dw_priv, 32);
            rx_cp(c + RX_PUB, dw_pub, 64);
            // the ephemeral key and nonce: random (a key below n)
            let ok = 0;
            let t = 0;
            while ok == 0 && t < 64 fuel 64 {
                sk_random(rx_at(c, RX_EPRIV), 32);
                ok = ei_pub(rx_at(c, RX_EPRIV), rx_at(c, RX_EPUB));
                t = t + 1;
            }
            sk_random(rx_at(c, RX_NONCE), 32);
            dw_in[i] = 0;
            dw_fsz[i] = U64_ALL;
            dw_oh[i] = 0;
            dw_ot[i] = 0;
            dw_t0[i] = now;
            dw_last[i] = now;
            dw_ping[i] = now;
            dw_moved[i] = now;
            dw_tg[i] = U64_ALL;
            dw_out[i] = 0;
            dw_hask[i] = 0;
            return i + 1;
        }
        i = i + 1;
    }
    return 0;
}

// Slot i's connection: dw_c[i] is 0 or the RX_SIZE-byte block dw_bufs
// carved (its only assignment).
@trusted("dw_c[i] is 0 or the RX_SIZE-byte slice i of the DW_MAX * RX_SIZE-byte rt_alloc block dw_bufs made (its only assignment); halts on 0 or i >= DW_MAX") @span(return, RX_SIZE) fn dw_conn(i: u64) -> u64 {
    if i >= DW_MAX {
        rt_fatal(70);
        return 0;
    }
    let c = dw_c[i];
    if c == 0 {
        rt_fatal(70);
        return 0;
    }
    return c;
}

// n bytes at byte off of slot i's input and output buffers (dw_bufs made
// them: dw_ib[i] DW_IN bytes, dw_ob[i] DW_OUT, their only assignments).
@trusted("dw_ib[i] is 0 or slice i (DW_IN bytes) of the DW_MAX * DW_IN-byte mapping dw_bufs made (its only assignment); i < DW_MAX and off + n <= DW_IN are checked here; halts otherwise") @span(return, n) fn dw_in_at(i: u64, off: u64, n: u64) -> u64 {
    if i >= DW_MAX {
        rt_fatal(70);
        return 0;
    }
    let b = dw_ib[i];
    if b == 0 || off > DW_IN || n > DW_IN - off {
        rt_fatal(70);
        return 0;
    }
    return b + off;
}

@trusted("dw_ob[i] is 0 or slice i (DW_OUT bytes) of the DW_MAX * DW_OUT-byte mapping dw_bufs made (its only assignment); i < DW_MAX and off + n <= DW_OUT are checked here; halts otherwise") @span(return, n) fn dw_out_at(i: u64, off: u64, n: u64) -> u64 {
    if i >= DW_MAX {
        rt_fatal(70);
        return 0;
    }
    let b = dw_ob[i];
    if b == 0 || off > DW_OUT || n > DW_OUT - off {
        rt_fatal(70);
        return 0;
    }
    return b + off;
}

// 48 ECIES bytes (a scalar below n, then the IV) and pad bytes of padding.
fn dw_ecies_rnd() -> u64 {
    let ok = 0;
    let t = 0;
    let b = bufaddr(dw_rnd);
    while ok == 0 && t < 64 fuel 64 {
        sk_random(b, 300);
        ok = ei_pub(b, mem_at(b, 512, 400));
        t = t + 1;
    }
    return b;
}

// Slot i's token while it is in state st, else 0.
fn dw_is(i: u64, st: DwState) -> u64 {
    if i < DW_MAX && dw_st[i] == st {
        return i + 1;
    }
    return 0;
}

fn dw_dial_of(i: u64) -> DwDial {
    return dw_is(i, DwState.Conn);
}

fn dw_ackw_of(i: u64) -> DwAckW {
    return dw_is(i, DwState.Ackw);
}

fn dw_authw_of(i: u64) -> DwAuthW {
    return dw_is(i, DwState.Authw);
}

fn dw_hellow_of(i: u64) -> DwHelloW {
    return dw_is(i, DwState.Hello);
}

fn dw_statusw_of(i: u64) -> DwStatusW {
    return dw_is(i, DwState.Status);
}

fn dw_live_of(i: u64) -> DwLive {
    return dw_is(i, DwState.Live);
}

// Live slot i's licence for eth and tempo/1 messages (0: not live).
fn dw_up_of(i: u64) -> DwUp {
    return dw_is(i, DwState.Live);
}

// The slot of token value t (the slot + 1), halting on 0 or past DW_MAX.
fn dw_ix(t: u64) -> u64 {
    if t == 0 || t > DW_MAX {
        rt_fatal(70);
        return 0;
    }
    return t - 1;
}

// Slot i's socket closed and counted (its state already freed).
@pre(i < DW_MAX) fn dw_shut(i: u64) -> u64 {
    sys_close(dw_fd[i]);
    dw_n_drop = mem_inc(dw_n_drop);
    return 0;
}

// Each state's close: the slot freed (a live one counted out).
fn dw_end_dial(t: DwDial) -> u64 {
    let i = dw_ix(t + 0);
    dw_st[i] = DwState.Free;
    return dw_shut(i);
}

fn dw_end_ackw(t: DwAckW) -> u64 {
    let i = dw_ix(t + 0);
    dw_st[i] = DwState.Free;
    return dw_shut(i);
}

fn dw_end_authw(t: DwAuthW) -> u64 {
    let i = dw_ix(t + 0);
    dw_st[i] = DwState.Free;
    return dw_shut(i);
}

fn dw_end_hellow(t: DwHelloW) -> u64 {
    let i = dw_ix(t + 0);
    dw_st[i] = DwState.Free;
    return dw_shut(i);
}

fn dw_end_statusw(t: DwStatusW) -> u64 {
    let i = dw_ix(t + 0);
    dw_st[i] = DwState.Free;
    return dw_shut(i);
}

fn dw_end_live(t: DwLive) -> u64 {
    let i = dw_ix(t + 0);
    dw_n_live = mem_sub(dw_n_live, 1);
    dw_st[i] = DwState.Free;
    return dw_shut(i);
}

// Close slot i in whatever state it is in (a free slot stays free).
@pre(i < DW_MAX) fn dw_close(i: u64) -> u64 {
    let l = dw_live_of(i);
    if l != 0 {
        return dw_end_live(l);
    }
    let s = dw_statusw_of(i);
    if s != 0 {
        return dw_end_statusw(s);
    }
    let h = dw_hellow_of(i);
    if h != 0 {
        return dw_end_hellow(h);
    }
    let a = dw_ackw_of(i);
    if a != 0 {
        return dw_end_ackw(a);
    }
    let w = dw_authw_of(i);
    if w != 0 {
        return dw_end_authw(w);
    }
    let d = dw_dial_of(i);
    if d != 0 {
        return dw_end_dial(d);
    }
    return 0;
}

// Write what the output buffer holds as the socket takes it; 1 when the
// peer failed (and was closed).
@pre(i < DW_MAX) fn dw_flush(i: u64) -> u64 {
    let ob = dw_ob[i];
    let c = 0;
    while c < DW_LOOP fuel 1048576 {
        let oh = dw_oh[i];
        let ot = dw_ot[i];
        if ot > DW_OUT {
            // the buffer holds at most DW_OUT bytes (dw_room)
            rt_fatal(70);
            return 1;
        }
        if oh >= ot {
            break;
        }
        let w = dw_wr(dw_fd[i], mem_at(ob, DW_OUT, oh), ot - oh);
        if w == U64_ALL {
            dw_close(i);
            return 1;
        }
        if w == 0 {
            break;
        }
        dw_oh[i] = mem_add(oh, w);
        dw_moved[i] = dw_now;
        c = c + 1;
    }
    if c == DW_LOOP && dw_oh[i] < dw_ot[i] {
        // the old loop's fuel ran out
        rt_fatal(70);
        return 1;
    }
    if dw_oh[i] == dw_ot[i] {
        dw_oh[i] = 0;
        dw_ot[i] = 0;
        dw_moved[i] = dw_now;
    }
    return 0;
}

// Slot i's output tail dw_ot[i] (at most DW_OUT, as dw_room keeps it).
@pre(i < DW_MAX) fn dw_tail(i: u64) -> u64 {
    let ot = dw_ot[i];
    if ot > DW_OUT {
        rt_fatal(70);
        return 0;
    }
    return ot;
}

// Room for n more bytes in slot i's output buffer (compacting it): 1, or 0
// when they do not fit.
@pre(i < DW_MAX) fn dw_room(i: u64, n: u64) -> u64 {
    let ot = dw_tail(i);
    if mem_add(ot, n) <= DW_OUT {
        return 1;
    }
    let oh = dw_oh[i];
    if oh > ot {
        rt_fatal(70);
        return 0;
    }
    let used = ot - oh;
    if mem_add(used, n) > DW_OUT {
        return 0;
    }
    dw_mv(dw_out_at(i, 0, used), dw_out_at(i, oh, used), used);
    dw_oh[i] = 0;
    dw_ot[i] = used;
    return 1;
}

@span(p, n) @pre(i < DW_MAX) fn dw_queue(i: u64, p: u64, n: u64) -> u64 {
    if dw_room(i, n) == 0 {
        return 0;
    }
    let ot = dw_tail(i);
    dw_mv(dw_out_at(i, ot, n), p, n);
    dw_ot[i] = mem_add(ot, n);
    return 1;
}

// One message (id, payload) to slot i, sealed into its output buffer: 1
// queued, 0 dropped (no room: the stream stays whole). Only the session's
// steps and senders hold the grant (session DwPeer).
@effect(dwframe) @span(data, n) @pre(i < DW_MAX) fn dw_send(i: u64, id: u64, data: u64, n: u64) -> u64 {
    dp_bufs();
    if n > DP_CAP {
        return 0;
    }
    let c = dw_conn(i);
    let t = dp_tmpb();
    let k = rlp_put_u64_s(dp_ib, 16, 0, id);
    rx_cps(t, DP_TMP, dp_ib, 16, k);
    if rx_ld(c, RX_SNAPPY) == 1 {
        k = mem_add(k, sn_encode_at(data, n, t, DP_TMP, k));
    } else {
        rx_cpd(t, DP_TMP, k, data, n);
        k = mem_add(k, n);
    }
    if k > DW_TMPN {
        // the frame lies in dp_tmp
        rt_fatal(70);
        return 0;
    }
    let need = mem_add(32, rx_body_len(k));
    if dw_room(i, need) == 0 {
        return 0;
    }
    let ot = dw_tail(i);
    let f = rx_seal(c, t, k, dw_out_at(i, ot, need), need);
    dw_ot[i] = mem_add(ot, f);
    return 1;
}

// A devp2p base message (Ping, Pong, Disconnect) to slot i once its
// frames are keyed (our Hello queued), else nothing: 1 queued.
@grant(dwframe) @span(data, n) @pre(i < DW_MAX) fn dw_send_p2p(i: u64, id: u64, data: u64, n: u64) -> u64 {
    if id > 3 || dw_st[i] < DwState.Hello {
        return 0;
    }
    return dw_send(i, id, data, n);
}

// An eth or tempo/1 message to the live slot u names (u is 0, and nothing
// is sent, unless the slot was live when dw_up_of looked).
@grant(dwframe) @span(data, n) fn dw_send_eth(u: DwUp, id: u64, data: u64, n: u64) -> u64 {
    if u == 0 {
        return 0;
    }
    return dw_send(dw_ix(u + 0), id, data, n);
}

// Disconnect (reason; 255: none) and close.
@pre(i < DW_MAX && reason <= 255) fn dw_drop(i: u64, reason: u64) -> u64 {
    if reason != 255 {
        dw_one[0] = 0xc1;
        dw_one[1] = reason;
        if dw_send_p2p(i, 1, dw_one, 2) == 1 {
            if dw_flush(i) == 1 {
                return 0;
            }
        }
    }
    dw_close(i);
    return 0;
}

var dw_ping0: [u8; 8];
// Our Hello, queued by the step that keyed the frames.
@effect(dwframe) @pre(i < DW_MAX) fn dw_hello(i: u64) -> u64 {
    dp_bufs();
    let n = dp_hello_tempo(dw_bld, dw_pub);
    if n > DW_BLDN {
        rt_fatal(70);
        return 0;
    }
    dw_send(i, 0, dw_bld, n);
    return 0;
}

// The peer's Hello taken: our Status queued, then the peer's awaited.
@grant(dwframe) fn dw_go_status(t: DwHelloW) -> u64 {
    let i = dw_ix(t + 0);
    let fh = fi_compute(dw_gen, dw_gtime, dw_headn, dw_now / 1000);
    let n = dp_status(dw_bld, dw_net, dw_head, dw_gen, fh, fi_next);
    if n > DW_BLDN {
        rt_fatal(70);
        return 0;
    }
    dw_send(i, 0x10, dw_bld, n);
    dw_st[i] = DwState.Status;
    return 0;
}

// The peer's Status taken: live, the queued announcements flushed to the
// other peers first, then the pool and the newest certificate to it.
fn dw_go_live(t: DwStatusW) -> u64 {
    let i = dw_ix(t + 0);
    dw_st[i] = DwState.Live;
    dw_n_live = mem_inc(dw_n_live);
    dw_n_lived = mem_inc(dw_n_lived);
    // the queued announcements go to every live peer first, so the
    // queue carries only the pool's for this one
    dw_flush_ann();
    dw_live(i);
    dw_fin_to(i);
    return 0;
}

// The peer's ack read (the session's secrets derived) and our Hello
// queued; 1 when the slot was closed (a bad ack).
@grant(dwframe) @span(p, pn) fn dw_go_ack(t: DwAckW, p: u64, pn: u64) -> u64 {
    let i = dw_ix(t + 0);
    if rx_read_ack(dw_conn(i), p, pn) != RxErr.None {
        dw_n_bad = mem_inc(dw_n_bad);
        dw_end_ackw(t);
        return 1;
    }
    dw_hello(i);
    dw_st[i] = DwState.Hello;
    dw_t0[i] = dw_now;
    return 0;
}

// --- dialing and accepting --------------------------------------------------

@pre(t < DW_TGT) fn dw_dial(t: u64) -> u64 {
    let fd = dw_sys_socket();
    if sk_bad(fd) {
        dw_n_dfail = mem_inc(dw_n_dfail);
        return 0;
    }
    let r = dw_sys_connect(fd, dw_tip[t], dw_tport[t]);
    if sk_bad(r) && r != DW_EINPROGRESS {
        sys_close(fd);
        dw_n_dfail = mem_inc(dw_n_dfail);
        return 0;
    }
    let f = dw_slot(dw_now);
    if f == 0 {
        // no free slot
        sys_close(fd);
        return 0;
    }
    return dw_go_dial(f, fd, t);
}

// A free slot dialing target t on socket fd.
@pre(t < DW_TGT) fn dw_go_dial(f: DwFree, fd: u64, t: u64) -> u64 {
    let i = dw_ix(f + 0);
    dw_fd[i] = fd;
    dw_st[i] = DwState.Conn;
    dw_tg[i] = t;
    dw_out[i] = 1;
    dw_hask[i] = 1;
    dw_cp2(dw_keys, 1024, 64 * i, dw_tkey, 1024, 64 * t, 64);
    dw_cp2(dw_conn(i), RX_SIZE, RX_RPUB, dw_tkey, 1024, 64 * t, 64);
    dw_n_out = mem_inc(dw_n_out);
    return 1;
}

// A dial's socket turned writable: the connect's result, then auth.
@pre(i < DW_MAX) fn dw_connected(i: u64) -> u64 {
    let d = dw_dial_of(i);
    if d == 0 {
        return 0;
    }
    mem_st64(dw_sol, 2, 0, 0);
    mem_st64(dw_sol, 2, 1, 4);
    dw_sys_soerr(dw_fd[i]);
    if mem_ld64(dw_sol, 2, 0) & 0xffffffff != 0 {
        dw_n_dfail = mem_inc(dw_n_dfail);
        return dw_end_dial(d);
    }
    dw_nodelay(dw_fd[i]);
    return dw_go_auth(d);
}

// Connected: our auth queued, then the peer's ack awaited.
fn dw_go_auth(t: DwDial) -> u64 {
    let i = dw_ix(t + 0);
    let c = dw_conn(i);
    dw_ecies_rnd();
    let n = rx_auth(c, dw_rnd, 200);
    if n > RX_PKT {
        // rx_wrap_s keeps a packet inside its slot
        rt_fatal(70);
        return 0;
    }
    if n == 0 || dw_queue(i, c + RX_AUTH, n) == 0 {
        dw_n_bad = mem_inc(dw_n_bad);
        return dw_end_dial(t);
    }
    dw_st[i] = DwState.Ackw;
    dw_t0[i] = dw_now;
    return dw_flush(i);
}

// 1 when the listener may take another connection from IPv4 address ip
// (DW_RATE_N in DW_RATE_MS).
fn dw_rate_ok(ip: u64) -> u64 {
    let ip1 = mem_inc(ip);
    let j = 0;
    let old = 0;
    while j < DW_RIP fuel DW_RIP {
        if old >= DW_RIP {
            rt_fatal(70);
            return 0;
        }
        if dw_rip[j] == ip1 {
            if dw_now >= mem_add(dw_rt0[j], DW_RATE_MS) {
                dw_rt0[j] = dw_now;
                dw_rcnt[j] = 0;
            }
            dw_rcnt[j] = mem_inc(dw_rcnt[j]);
            return dw_rcnt[j] <= DW_RATE_N;
        }
        if dw_rip[j] == 0 || (dw_rip[old] != 0 && dw_rt0[j] < dw_rt0[old]) {
            old = j;
        }
        j = j + 1;
    }
    if old >= DW_RIP {
        rt_fatal(70);
        return 0;
    }
    dw_rip[old] = ip1;
    dw_rt0[old] = dw_now;
    dw_rcnt[old] = 1;
    return 1;
}

// A free slot taking accepted socket fd: the peer's auth awaited.
fn dw_go_accept(f: DwFree, fd: u64) -> u64 {
    let i = dw_ix(f + 0);
    dw_nodelay(fd);
    dw_fd[i] = fd;
    dw_st[i] = DwState.Authw;
    dw_n_in = mem_inc(dw_n_in);
    return 0;
}

fn dw_accept() -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        // accept4(SOCK_NONBLOCK), with the peer's address
        mem_st64(dw_alen, 1, 0, 16);
        let fd = dw_sys_accept();
        if sk_bad(fd) {
            return 0;
        }
        let ip = dw_aaddr[4] | (dw_aaddr[5] << 8) | (dw_aaddr[6] << 16) | (dw_aaddr[7] << 24);
        if dw_rate_ok(ip) == 0 {
            dw_n_rate = mem_inc(dw_n_rate);
            sys_close(fd);
        } else {
            let f = dw_slot(dw_now);
            if f != 0 {
                dw_go_accept(f, fd);
            } else {
                // no free slot
                sys_close(fd);
            }
        }
        k = k + 1;
    }
    return 0;
}

// 1 when a connection (either way, any state) carries the key at byte ko
// of (kb, kbl).
@span(kb, kbl) fn dw_has_conn(kb: u64, kbl: u64, ko: u64) -> u64 {
    let i = 0;
    while i < DW_MAX fuel DW_MAX {
        if dw_st[i] != DwState.Free && dw_hask[i] == 1 && dw_eq2(dw_keys, 1024, 64 * i, kb, kbl, ko, 64) == 1 {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// --- messages ---------------------------------------------------------------

// The transactions of the list at p..e (Transactions, or
// PooledTransactions' inner list) to node_dw_tx: 0, 1 (not a list or a
// bad item: the rest is dropped) or 2 (more than DW_LOOP items: the rest
// is dropped, and the caller drops the peer).
fn dw_txs(p: u64, e: u64) -> u64 {
    if rlp_list(p, e) != 0 {
        return 1;
    }
    let q = rd_off;
    let le = rd_end;
    let c = 0;
    while c < DW_LOOP fuel 1048576 {
        if q >= le {
            break;
        }
        if rlp_hdr(q, le) != 0 {
            return 1;
        }
        let nx = rd_end;
        dw_n_txin = mem_inc(dw_n_txin);
        let got = 0;
        if rd_list == 0 {
            // a typed transaction: the string's payload
            let n = rd_len;
            got = dw_tx(dw_in_msg(rd_off, n), n);
        } else {
            // an untyped transaction: the whole list item
            let n = mem_sub(nx, q);
            got = dw_tx(dw_in_msg(q, n), n);
        }
        dw_n_txnew = mem_add(dw_n_txnew, got);
        q = nx;
        c = c + 1;
    }
    if q < le {
        return 2;
    }
    return 0;
}

// The message's rid (rd_val) and the start of its second element.
@total fn dw_rid_of(p: u64, e: u64) -> u64 {
    if rlp_list(p, e) != 0 {
        return U64_ALL;
    }
    let le = rd_end;
    if rlp_u64(rd_off, le) != 0 {
        return U64_ALL;
    }
    return rd_end;
}

// The tables dw_start made (their only assignments): the announcement
// hashes, the wanted hashes and the recent-request tags and times.
const DW_AHB = 131072;
const DW_WANTB = 131072;
const DW_RTB = 524288;
@span(return, DW_AHB) fn dw_ahb() -> u64 {
    if dw_ah == 0 {
        rt_fatal(70);
        return 0;
    }
    return dw_ah;
}

@span(return, DW_WANTB) fn dw_wantb() -> u64 {
    if dw_want == 0 {
        rt_fatal(70);
        return 0;
    }
    return dw_want;
}

@span(return, DW_RTB) fn dw_rtagb() -> u64 {
    if dw_rtag == 0 {
        rt_fatal(70);
        return 0;
    }
    return dw_rtag;
}

@span(return, DW_RTB) fn dw_rtimeb() -> u64 {
    if dw_rtime == 0 {
        rt_fatal(70);
        return 0;
    }
    return dw_rtime;
}

// The received message's end, dp_msg + dp_n.
fn dw_msg_end() -> u64 {
    return mem_add(dp_msg, dp_n);
}

// [rid, []] as message id to slot i.
@pre(i < DW_MAX) fn dw_empty_reply(i: u64, id: u64) -> u64 {
    let q = dw_rid_of(dp_msg, dw_msg_end());
    if q == U64_ALL {
        return 1;
    }
    let rid = rd_val;
    let k = rlp_put_u64_s(dw_bld, DW_BLDN, 16, rid);
    if k > 9 {
        // an RLP u64 is at most 9 bytes
        rt_fatal(70);
        return 1;
    }
    dw_bld[16 + k] = 0xc0;
    k = k + 1;
    let h = rlp_hlen(k);
    rlp_put_hdr_s(dw_bld, DW_BLDN, 16 - h, 0xc0, k);
    let sn = mem_add(k, h);
    dw_send_eth(dw_up_of(i), id, dw_bld_at(mem_sub(16, h), sn), sn);
    return 0;
}

// NewPooledTransactionHashes [types, [sizes], [hashes]]: the hashes the pool
// lacks and nobody was asked for lately, requested from slot i.
@pre(i < DW_MAX) fn dw_hashes_in(i: u64) -> u64 {
    let e = dw_msg_end();
    if rlp_list(dp_msg, e) != 0 {
        return 1;
    }
    let le = rd_end;
    let q = rd_off;
    if rlp_str(q, le) != 0 {
        return 1;
    }
    q = rd_end;
    if rlp_list(q, le) != 0 {
        return 1;
    }
    q = rd_end;
    if rlp_list(q, le) != 0 {
        return 1;
    }
    let hq = rd_off;
    let he = rd_end;
    dw_wn = 0;
    let c = 0;
    while c < DW_LOOP fuel 1048576 {
        if hq >= he {
            break;
        }
        if rlp_fixed(hq, he, 32) != 0 {
            return 1;
        }
        let h = rd_off;
        hq = rd_end;
        dw_n_ain = mem_inc(dw_n_ain);
        let hp = dw_in_msg(h, 32);
        if dw_wn < DW_WANT && dw_have(hp) == 0 && dw_fresh(hp) == 1 {
            let wn = dw_wn;
            if wn >= DW_WANT {
                rt_fatal(70);
                return 1;
            }
            dw_cp2(dw_wantb(), DW_WANTB, 32 * wn, hp, 32, 0, 32);
            dw_wn = wn + 1;
        }
        c = c + 1;
    }
    if c == DW_LOOP && hq < he {
        // the old loop's fuel ran out
        rt_fatal(70);
        return 1;
    }
    // GetPooledTransactions [rid, [hashes]], DW_REQ hashes each
    let s = 0;
    let r = 0;
    while r < DW_WANT fuel DW_WANT {
        let wn = dw_wn;
        if s >= wn {
            break;
        }
        if s > DW_WANT {
            rt_fatal(70);
            return 1;
        }
        let m = wn - s;
        if m > DW_REQ {
            m = DW_REQ;
        }
        if m > DW_REQ {
            rt_fatal(70);
            return 1;
        }
        dw_rid = mem_inc(dw_rid);
        let k = rlp_put_u64_s(dw_bld, DW_BLDN, 16, dw_rid);
        k = mem_add(k, rlp_put_hdr_s(dw_bld, DW_BLDN, mem_add(16, k), 0xc0, 33 * m));
        let j = 0;
        while j < m fuel DW_REQ {
            let x = s + j;
            if x >= DW_WANT {
                rt_fatal(70);
                return 1;
            }
            let ok = mem_add(16, k);
            if ok >= DW_BLDN {
                rt_fatal(70);
                return 1;
            }
            mem_st8(dw_bld, DW_BLDN, ok, 0xa0);
            dw_cp2(dw_bld, DW_BLDN, mem_add(ok, 1), dw_wantb(), DW_WANTB, 32 * x, 32);
            k = mem_add(k, 33);
            j = j + 1;
        }
        let h = rlp_hlen(k);
        rlp_put_hdr_s(dw_bld, DW_BLDN, 16 - h, 0xc0, k);
        let sn = mem_add(k, h);
        if dw_send_eth(dw_up_of(i), 0x19, dw_bld_at(mem_sub(16, h), sn), sn) == 1 {
            dw_n_req = mem_add(dw_n_req, m);
        }
        s = s + m;
        r = r + 1;
    }
    if r == DW_WANT && s < dw_wn {
        // the old loop's fuel ran out
        rt_fatal(70);
    }
    return 0;
}

// 1 (and noted) when hash h was not requested in the last DW_RECENT_MS.
@span(h, 32) fn dw_fresh(h: u64) -> u64 {
    let x = ((mem_ld8(h, 32, 0) & 255) << 8) | (mem_ld8(h, 32, 1) & 255);
    let tag = mem_ld64(h, 4, 1);
    let rt = dw_rtagb();
    let rm = dw_rtimeb();
    if mem_ld64(rt, DW_RT, x) == tag && dw_now < mem_add(mem_ld64(rm, DW_RT, x), DW_RECENT_MS) {
        return 0;
    }
    mem_st64(rt, DW_RT, x, tag);
    mem_st64(rm, DW_RT, x, dw_now);
    return 1;
}

// GetPooledTransactions [rid, [hashes]] -> PooledTransactions [rid, [tx]]
// from the pool, up to DW_REPLY bytes.
@pre(i < DW_MAX) fn dw_serve(i: u64) -> u64 {
    let e = dw_msg_end();
    let q = dw_rid_of(dp_msg, e);
    if q == U64_ALL {
        return 1;
    }
    let rid = rd_val;
    if rlp_list(q, e) != 0 {
        return 1;
    }
    let hq = rd_off;
    let he = rd_end;
    let k = 0;
    let c = 0;
    while c < DW_LOOP fuel 1048576 {
        if hq >= he {
            break;
        }
        if rlp_fixed(hq, he, 32) != 0 {
            return 1;
        }
        let h = rd_off;
        hq = rd_end;
        let n = dw_get(dw_in_msg(h, 32));
        if n > 0 && mem_add(mem_add(k, n), 9) <= DW_REPLY {
            let g = dw_gp_at(dw_gp, n, n);
            if mem_ld8(g, n, 0) >= 0xc0 {
                dw_cp2(dw_bld, DW_BLDN, mem_add(64, k), g, n, 0, n);
                k = mem_add(k, n);
            } else {
                k = mem_add(k, rlp_put_bytes_s(dw_bld, DW_BLDN, mem_add(64, k), g, n));
            }
            dw_n_served = mem_inc(dw_n_served);
        }
        c = c + 1;
    }
    if c == DW_LOOP && hq < he {
        // the old loop's fuel ran out
        rt_fatal(70);
        return 1;
    }
    return dw_reply_list(i, 0x1a, rid, k);
}

// --- blocks and finalizations (eth/68 headers and bodies, tempo/1) ---------

// GetBlockHeaders [rid, [origin, amount, skip, reverse]] from the blocks
// node_dw_block finds (the validator's finalized block store): origin a
// hash or a number; at most DW_HDRS headers or DW_REPLY bytes, stopping at
// the first height not held. A block's header is its raw RLP's first item.
const DW_HDRS = 1024;
var dw_n_hdrs: u64;        // headers served
var dw_n_bodies: u64;      // bodies served
var dw_n_fin: u64;         // finalization certificates sent (tempo/1)
@pre(i < DW_MAX) fn dw_headers(i: u64) -> u64 {
    let e = dw_msg_end();
    let q = dw_rid_of(dp_msg, e);
    if q == U64_ALL {
        return 1;
    }
    let rid = rd_val;
    if rlp_list(q, e) != 0 {
        return 1;
    }
    let le = rd_end;
    q = rd_off;
    if rlp_str(q, le) != 0 {
        return 1;
    }
    let ob = rd_off;
    let ol = rd_len;
    q = rd_end;
    if rlp_u64(q, le) != 0 {
        return 1;
    }
    let amount = rd_val;
    q = rd_end;
    if rlp_u64(q, le) != 0 {
        return 1;
    }
    // a skip of 2^64 - 1 reaches no second header (step saturates)
    let step = U64_ALL;
    if rd_val < U64_ALL {
        step = rd_val + 1;
    }
    q = rd_end;
    if rlp_u64(q, le) != 0 {
        return 1;
    }
    let rev = rd_val;
    if amount > DW_HDRS {
        amount = DW_HDRS;
    }
    if amount > DW_HDRS {
        rt_fatal(70);
        return 1;
    }
    let num = 0;
    let n = 0;
    if ol == 32 {
        n = dw_block_h(dw_in_msg(ob, 32));
    } else {
        if ol > 8 {
            // neither a hash nor a number: the request is dropped
            return 1;
        }
        let obp = dw_in_msg(ob, ol);
        let k = 0;
        while k < ol fuel 8 {
            num = ((num & 72057594037927935) << 8) | (mem_ld8(obp, ol, k) & 255);
            k = k + 1;
        }
        n = dw_block_n(num);
    }
    let used = 0;
    let got = 0;
    while got < amount && n != 0 fuel 1024 {
        // the header: the block's first item
        if rlp_list(dw_gp, mem_add(dw_gp, n)) != 0 {
            break;
        }
        let hs = rd_off;
        if rlp_list(hs, mem_add(dw_gp, n)) != 0 {
            break;
        }
        let hl = mem_sub(rd_end, hs);
        if mem_add(mem_add(used, hl), 16) > DW_REPLY {
            break;
        }
        if got == 0 && ol == 32 {
            // the number of the block the hash named: [general gas limit,
            // shared gas limit, millis, [the Ethereum header: number 9th]]
            let le2 = rd_end;
            let p = rd_off;
            let k2 = 0;
            while k2 < 3 fuel 3 {
                rlp_hdr(p, le2);
                p = rd_end;
                k2 = k2 + 1;
            }
            if rlp_list(p, le2) != 0 {
                break;
            }
            let ie = rd_end;
            p = rd_off;
            k2 = 0;
            while k2 < 8 fuel 8 {
                rlp_hdr(p, ie);
                p = rd_end;
                k2 = k2 + 1;
            }
            if rlp_u64(p, ie) != 0 {
                break;
            }
            num = rd_val;
        }
        dw_cp2(dw_bld, DW_BLDN, mem_add(64, used), dw_gp_at(hs, hl, n), hl, 0, hl);
        used = mem_add(used, hl);
        got = got + 1;
        if rev == 1 {
            if num < step {
                break;
            }
            num = num - step;
        } else {
            if step > U64_ALL - num {
                break;
            }
            num = num + step;
        }
        n = dw_block_n(num);
    }
    dw_n_hdrs = mem_add(dw_n_hdrs, got);
    return dw_reply_list(i, 0x14, rid, used);
}

// [rid, [the items at dw_bld[64..64 + k]]] as message id to slot i (the
// 64 bytes before them hold the list headers).
@pre(i < DW_MAX) fn dw_reply_list(i: u64, id: u64, rid: u64, k: u64) -> u64 {
    let h1 = rlp_hlen(k);
    let rl = rlp_put_u64_s(dw_rnd, 512, 0, rid);
    let pl = mem_add(mem_add(rl, h1), k);
    let h0 = rlp_hlen(pl);
    let st = mem_sub(mem_sub(mem_sub(64, h1), rl), h0);
    rlp_put_hdr_s(dw_bld, DW_BLDN, st, 0xc0, pl);
    dw_cp2(dw_bld, DW_BLDN, mem_add(st, h0), dw_rnd, 512, 0, rl);
    rlp_put_hdr_s(dw_bld, DW_BLDN, mem_add(mem_add(st, h0), rl), 0xc0, k);
    let sn = mem_add(h0, pl);
    dw_send_eth(dw_up_of(i), id, dw_bld_at(st, sn), sn);
    return 0;
}

// GetBlockBodies [rid, [hash...]]: each held block's items after its
// header ([transactions, ommers, withdrawals]) as a list; stops at the
// first block not held or at DW_REPLY bytes.
@pre(i < DW_MAX) fn dw_bodies(i: u64) -> u64 {
    let e = dw_msg_end();
    let q = dw_rid_of(dp_msg, e);
    if q == U64_ALL {
        return 1;
    }
    let rid = rd_val;
    if rlp_list(q, e) != 0 {
        return 1;
    }
    let hq = rd_off;
    let he = rd_end;
    let used = 0;
    let got = 0;
    while hq < he && got < DW_HDRS fuel 1024 {
        if rlp_fixed(hq, he, 32) != 0 {
            return 1;
        }
        let h = rd_off;
        hq = rd_end;
        let n = dw_block_h(dw_in_msg(h, 32));
        if n == 0 || rlp_list(dw_gp, mem_add(dw_gp, n)) != 0 {
            break;
        }
        let be = rd_end;
        if rlp_hdr(rd_off, be) != 0 {
            break;
        }
        let bs = rd_end;
        let bl = mem_sub(be, bs);
        let bh = rlp_hlen(bl);
        if mem_add(mem_add(mem_add(used, bh), bl), 16) > DW_REPLY {
            break;
        }
        rlp_put_hdr_s(dw_bld, DW_BLDN, mem_add(64, used), 0xc0, bl);
        dw_cp2(dw_bld, DW_BLDN, mem_add(mem_add(64, used), bh), dw_gp_at(bs, bl, n), bl, 0, bl);
        used = mem_add(mem_add(used, bh), bl);
        got = got + 1;
    }
    dw_n_bodies = mem_add(dw_n_bodies, got);
    return dw_reply_list(i, 0x16, rid, used);
}

// The newest finalization certificate (consensus_getFinalization's bytes)
// goes to every live peer that offered tempo/1 at once, and to each that
// turns live later, as tempo's nodes do.
var dw_fc: [u8; 1024];
var dw_fcn: u64;
@span(cert, n) fn dw_fin(cert: u64, n: u64) -> u64 {
    if dw_on == 0 || n == 0 || n > 1024 {
        return 0;
    }
    rx_cp(dw_fc, cert, n);
    dw_fcn = n;
    let i = 0;
    while i < DW_MAX fuel DW_MAX {
        if dw_st[i] == DwState.Live && dw_tp[i] == 1 {
            dw_send_eth(dw_up_of(i), DP_NEW_FIN, dw_fc, n);
            dw_n_fin = mem_inc(dw_n_fin);
        }
        i = i + 1;
    }
    return 0;
}

@pre(i < DW_MAX) fn dw_fin_to(i: u64) -> u64 {
    let fcn = dw_fcn;
    if fcn > 1024 {
        // dw_fin keeps it inside dw_fc
        rt_fatal(70);
        return 0;
    }
    if fcn != 0 && dw_tp[i] == 1 {
        dw_send_eth(dw_up_of(i), DP_NEW_FIN, dw_fc, fcn);
        dw_n_fin = mem_inc(dw_n_fin);
    }
    return 0;
}

// dp_read_hello and dp_read_status of the received message.
fn dw_read_hello() -> u64 {
    let mn = dp_n;
    let mp = dw_in_msg(dp_msg, mn);
    return dp_read_hello(mp, mn);
}

fn dw_read_status() -> u64 {
    let mn = dp_n;
    let mp = dw_in_msg(dp_msg, mn);
    return dp_read_status(mp, mn);
}

// One message (dp_id, dp_msg, dp_n) from slot i.
@pre(i < DW_MAX) fn dw_msg(i: u64) -> u64 {
    let id = dp_id;
    if id == 1 {
        dw_disc_last = dp_reason(dp_msg, dp_n);
        dw_close(i);
        return 1;
    }
    if id == 2 {
        dw_ping0[0] = 0xc0;
        dw_send_p2p(i, 3, dw_ping0, 1);
        return 0;
    }
    if id == 3 {
        return 0;
    }
    if dw_st[i] == DwState.Hello {
        if id != 0 || dw_read_hello() != 0 {
            dw_n_bad = mem_inc(dw_n_bad);
            dw_drop(i, 2);
            return 1;
        }
        // Hello's key must be the one the handshake authenticated
        if dp_has68 == 0 || dw_eq2(dw_in_msg(dp_rkey, 64), 64, 0, dw_conn(i), RX_SIZE, RX_RPUB, 64) == 0 {
            dw_n_bad = mem_inc(dw_n_bad);
            dw_drop(i, 3);
            return 1;
        }
        dw_tp[i] = dp_has_tempo;
        dw_tl[i] = 0;
        if dp_cidn >= 10 && dw_eq(dw_in_msg(dp_cid, 10), dw_tlname, 10) == 1 {
            dw_tl[i] = 1;
        }
        if dp_pver >= 5 {
            rx_st(dw_conn(i), RX_SNAPPY, 1);
        }
        let h = dw_hellow_of(i);
        if h != 0 {
            dw_go_status(h);
        }
        return 0;
    }
    if dw_st[i] == DwState.Status {
        if id != 0x10 {
            return 0;
        }
        if dw_read_status() != 0 || dp_snet != dw_net || dw_eq(dw_in_msg(dp_sgen, 32), dw_gen, 32) == 0 {
            dw_n_bad = mem_inc(dw_n_bad);
            dw_drop(i, 0x10);
            return 1;
        }
        if fi_validate(dw_gen, dw_gtime, dw_headn, dw_now / 1000, dp_fhash, dp_fnext) != ForkIdCheck.Ok {
            dw_n_bad = mem_inc(dw_n_bad);
            dw_drop(i, 0x10);
            return 1;
        }
        // a second connection to a key already live (both sides dialed)
        let j = 0;
        while j < DW_MAX fuel DW_MAX {
            if j != i && dw_st[j] == DwState.Live && dw_eq2(dw_keys, 1024, 64 * j, dw_keys, 1024, 64 * i, 64) == 1 {
                dw_n_dup = mem_inc(dw_n_dup);
                dw_drop(i, 5);
                return 1;
            }
            j = j + 1;
        }
        let s = dw_statusw_of(i);
        if s != 0 {
            dw_go_live(s);
        }
        return 0;
    }
    if dw_st[i] != DwState.Live {
        return 0;
    }
    if id == 0x12 {
        if dw_txs(dp_msg, dw_msg_end()) == 2 {
            dw_n_bad = mem_inc(dw_n_bad);
            dw_drop(i, 2);
            return 1;
        }
    } else if id == 0x18 {
        dw_hashes_in(i);
    } else if id == 0x19 {
        dw_serve(i);
    } else if id == 0x1a {
        let q = dw_rid_of(dp_msg, dw_msg_end());
        if q != U64_ALL && dw_txs(q, dw_msg_end()) == 2 {
            dw_n_bad = mem_inc(dw_n_bad);
            dw_drop(i, 2);
            return 1;
        }
    } else if id == 0x13 {
        dw_headers(i);
    } else if id == 0x15 {
        dw_bodies(i);
    } else if id == 0x1f {
        dw_empty_reply(i, 0x20);
    }
    return 0;
}

// Slot i's input fill dw_in[i] (at most DW_IN: reads take only the room).
@pre(i < DW_MAX) fn dw_fill(i: u64) -> u64 {
    let n = dw_in[i];
    if n > DW_IN {
        rt_fatal(70);
        return 0;
    }
    return n;
}

// The peer's auth read, our ack queued (the session's secrets derived)
// and our Hello; 1 when the slot was closed (a bad auth, no room).
@grant(dwframe) @span(p, pn) fn dw_go_authed(t: DwAuthW, p: u64, pn: u64) -> u64 {
    let i = dw_ix(t + 0);
    let c = dw_conn(i);
    if rx_read_auth(c, p, pn) != RxErr.None {
        dw_n_bad = mem_inc(dw_n_bad);
        dw_end_authw(t);
        return 1;
    }
    dw_cp2(dw_keys, 1024, 64 * i, c, RX_SIZE, RX_RPUB, 64);
    dw_hask[i] = 1;
    dw_ecies_rnd();
    let an = rx_ack(c, dw_rnd, 100);
    if an > RX_PKT {
        // rx_wrap_s keeps a packet inside its slot
        rt_fatal(70);
        return 1;
    }
    if an == 0 || dw_queue(i, c + RX_ACK, an) == 0 {
        dw_n_bad = mem_inc(dw_n_bad);
        dw_end_authw(t);
        return 1;
    }
    dw_hello(i);
    dw_st[i] = DwState.Hello;
    dw_t0[i] = dw_now;
    return 0;
}

// Read what slot i's socket holds and handle every complete handshake
// packet and frame.
@pre(i < DW_MAX) fn dw_input(i: u64) -> u64 {
    let ib = dw_ib[i];
    let k = 0;
    while k < 64 fuel 64 {
        let inn = dw_fill(i);
        if inn >= DW_IN {
            break;
        }
        let r = dw_rd(dw_fd[i], mem_at(ib, DW_IN, inn), DW_IN - inn);
        if r == U64_ALL {
            dw_close(i);
            return 1;
        }
        if r == 0 {
            break;
        }
        dw_in[i] = mem_add(inn, r);
        k = k + 1;
    }
    let c = dw_conn(i);
    let pos = 0;
    let it = 0;
    while it < DW_LOOP fuel 1048576 {
        if dw_st[i] == DwState.Free {
            break;
        }
        let have = mem_sub(dw_in[i], pos);
        let p = mem_add(ib, pos);
        let st = dw_st[i];
        if st == DwState.Ackw || st == DwState.Authw {
            if have < 2 {
                break;
            }
            let p2 = dw_in_at(i, pos, 2);
            let sz = ((mem_ld8(p2, 2, 0) & 255) << 8) | (mem_ld8(p2, 2, 1) & 255);
            let pn = sz + 2;
            if sz + 2 > RX_PKT {
                dw_n_bad = mem_inc(dw_n_bad);
                dw_close(i);
                return 1;
            }
            if have < sz + 2 {
                break;
            }
            let a = dw_ackw_of(i);
            if a != 0 {
                if dw_go_ack(a, dw_in_at(i, pos, pn), pn) == 1 {
                    return 1;
                }
            } else {
                let w = dw_authw_of(i);
                if w == 0 {
                    // st is one of the two
                    rt_fatal(70);
                    return 1;
                }
                if dw_go_authed(w, dw_in_at(i, pos, pn), pn) == 1 {
                    return 1;
                }
            }
            pos = mem_add(pos, sz + 2);
        } else {
            if dw_fsz[i] == U64_ALL {
                if have < 32 {
                    break;
                }
                let f = rx_open_hdr(c, dw_in_at(i, pos, 32));
                if f == U64_ALL || f > DP_CAP {
                    dw_n_bad = mem_inc(dw_n_bad);
                    dw_close(i);
                    return 1;
                }
                dw_fsz[i] = f;
            }
            let fs = dw_fsz[i];
            if fs > DP_CAP {
                // a frame's size is checked when its header opens
                rt_fatal(70);
                return 1;
            }
            let bl = rx_body_len(fs);
            let need = mem_add(32, bl);
            if have < need {
                break;
            }
            let bp = dw_in_at(i, mem_add(pos, 32), bl);
            if rx_open_body(c, bp, fs, bl) != 0 || dp_take(c, dw_in_at(i, mem_add(pos, 32), fs), fs) != DpErr.None {
                dw_n_bad = mem_inc(dw_n_bad);
                dw_close(i);
                return 1;
            }
            pos = mem_add(pos, need);
            dw_fsz[i] = U64_ALL;
            dw_last[i] = dw_now;
            if dw_msg(i) == 1 {
                return 1;
            }
        }
        it = it + 1;
    }
    if it == DW_LOOP && dw_st[i] != DwState.Free {
        // the old loop's fuel ran out
        rt_fatal(70);
        return 1;
    }
    if dw_st[i] == DwState.Free {
        return 1;
    }
    if pos > 0 {
        let inn = dw_fill(i);
        if pos > inn {
            rt_fatal(70);
            return 1;
        }
        let mv = inn - pos;
        dw_mv(dw_in_at(i, 0, mv), dw_in_at(i, pos, mv), mv);
        dw_in[i] = inn - pos;
    }
    return 0;
}

// --- the announcements ------------------------------------------------------

@span(raw, n, h32, 32) fn dw_announce(raw: u64, n: u64, h32: u64) -> u64 {
    if dw_on == 0 || dw_n_live == 0 || n == 0 {
        return 0;
    }
    if dw_an >= DW_ANN {
        dw_n_adrop = mem_inc(dw_n_adrop);
        return 0;
    }
    return dw_ann_q(raw, n, h32);
}

@span(raw, n, h32, 32) fn dw_ann_q(raw: u64, n: u64, h32: u64) -> u64 {
    let an = dw_an;
    if an >= DW_ANN {
        dw_n_adrop = mem_inc(dw_n_adrop);
        return 0;
    }
    if n == 0 {
        // the callers queue only n > 0
        rt_fatal(70);
        return 0;
    }
    dw_cp2(dw_ahb(), DW_AHB, 32 * an, h32, 32, 0, 32);
    let t = mem_ld8(raw, n, 0);
    if t >= 0x80 {
        dw_aty[an] = 0;
    } else {
        dw_aty[an] = t;
    }
    dw_asz[an] = n;
    dw_an = an + 1;
    return 1;
}

// node_dw_live's pool announcement: transaction raw (n bytes, hash h32)
// for the peer dw_ann_to names; a full queue goes to it at once.
var dw_apeer: u64;
@span(raw, n, h32, 32) fn dw_ann_add(i: u64, raw: u64, n: u64, h32: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    if i >= DW_MAX {
        // the old index trapped
        rt_fatal(70);
        return 0;
    }
    if dw_st[i] != DwState.Live {
        return 0;
    }
    dw_ann_q(raw, n, h32);
    if dw_an == DW_ANN {
        dw_ann_to(i);
    }
    return 1;
}

// The queue to peer i alone.
fn dw_ann_to(i: u64) -> u64 {
    let m = dw_an;
    dw_apeer = mem_inc(i);
    dw_flush_ann();
    dw_apeer = 0;
    dw_n_apool = mem_add(dw_n_apool, m);
    return 0;
}

// NewPooledTransactionHashes [types, [sizes], [hashes]] of the queue to
// every live peer (to peer dw_apeer - 1 alone when set).
fn dw_flush_ann() -> u64 {
    if dw_an == 0 {
        return 0;
    }
    let m = dw_an;
    dw_an = 0;
    if m > DW_ANN {
        rt_fatal(70);
        return 0;
    }
    let k = rlp_put_bytes_s(dw_bld, DW_BLDN, 16, dw_aty, m);
    // sizes into a scratch area after the hashes' room
    let so = 16 + 8 + DW_ANN + 9 * DW_ANN + 33 * DW_ANN + 64;
    let sk = 0;
    let j = 0;
    while j < m fuel DW_ANN {
        sk = mem_add(sk, rlp_put_u64_s(dw_bld, DW_BLDN, mem_add(so, sk), dw_asz[j]));
        j = j + 1;
    }
    k = mem_add(k, rlp_put_hdr_s(dw_bld, DW_BLDN, mem_add(16, k), 0xc0, sk));
    dw_cp2(dw_bld, DW_BLDN, mem_add(16, k), dw_bld, DW_BLDN, so, sk);
    k = mem_add(k, sk);
    k = mem_add(k, rlp_put_hdr_s(dw_bld, DW_BLDN, mem_add(16, k), 0xc0, 33 * m));
    j = 0;
    while j < m fuel DW_ANN {
        let ok = mem_add(16, k);
        if ok >= DW_BLDN {
            rt_fatal(70);
            return 0;
        }
        mem_st8(dw_bld, DW_BLDN, ok, 0xa0);
        dw_cp2(dw_bld, DW_BLDN, mem_add(ok, 1), dw_ahb(), DW_AHB, 32 * j, 32);
        k = mem_add(k, 33);
        j = j + 1;
    }
    let h = rlp_hlen(k);
    rlp_put_hdr_s(dw_bld, DW_BLDN, 16 - h, 0xc0, k);
    let i = 0;
    while i < DW_MAX fuel DW_MAX {
        if dw_st[i] == DwState.Live && dw_apeer == 0 && dw_skip_tl == 1 && dw_tl[i] == 1 {
            dw_n_askip = mem_add(dw_n_askip, m);
        } else if dw_st[i] == DwState.Live && (dw_apeer == 0 || dw_apeer == i + 1) {
            let sn = mem_add(k, h);
            if dw_send_eth(dw_up_of(i), 0x18, dw_bld_at(mem_sub(16, h), sn), sn) == 1 {
                dw_n_aout = mem_add(dw_n_aout, m);
            }
        }
        i = i + 1;
    }
    return 0;
}

// --- start and poll ---------------------------------------------------------

var dw_m_key: [u8; 48] = "devp2p: key unreadable or invalid ";
var dw_m_new: [u8; 32] = "devp2p: created node key ";
var dw_m_enode: [u8; 24] = "devp2p: enode://";
var dw_m_lfail: [u8; 40] = "devp2p: cannot listen on port ";

// The NUL-terminated string at s (a message or dw_kpath: under 4096 bytes).
@span(s, sn) fn dw_puts(s: u64, sn: u64) -> u64 {
    let i = 0;
    while i < 4096 && i < sn fuel 4096 {
        let c = mem_ld8(s, sn, i) & 255;
        if c == 0 {
            return 0;
        }
        put(c);
        i = i + 1;
    }
    // no NUL inside its array (each string here has one)
    rt_fatal(70);
    return 0;
}

@span(gen, 32) fn dw_start(gen: u64, chain: u64) -> u64 {
    if dw_cfg == 0 {
        return 0;
    }
    rx_cp(dw_gen, gen, 32);
    rx_cp(dw_head, gen, 32);
    if dw_net == 0 {
        dw_net = chain;
    }
    dw_lfd = U64_ALL;
    dw_ah = rt_alloc(32 * DW_ANN);
    dw_want = rt_alloc(32 * DW_WANT);
    dw_rtag = rt_alloc(8 * DW_RT);
    dw_rtime = rt_alloc(8 * DW_RT);
    dp_bufs();
    let kr = 2;
    if dw_haskey == 1 {
        kr = dw_key();
    } else {
        // no key file: a fresh key for this run
        let ok = 0;
        let t = 0;
        while ok == 0 && t < 64 fuel 64 {
            sk_random(bufaddr(dw_priv), 32);
            ok = ei_pub(bufaddr(dw_priv), bufaddr(dw_pub));
            t = t + 1;
        }
        if ok == 1 {
            kr = 0;
        }
    }
    if kr == 2 {
        dw_puts(dw_m_key, 48);
        dw_puts(dw_kpath, 512);
        put(10);
        flush();
        return 1;
    }
    if kr == 1 {
        dw_puts(dw_m_new, 32);
        dw_puts(dw_kpath, 512);
        put(10);
    }
    if dw_lport != 0 && dw_listen(dw_lport) != 0 {
        dw_puts(dw_m_lfail, 40);
        put_num(dw_lport);
        put(10);
        flush();
        return 1;
    }
    dw_puts(dw_m_enode, 24);
    dw_tohex(dw_pub, 64, dw_kb);
    let i = 0;
    while i < 128 fuel 128 {
        put(dw_kb[i]);
        i = i + 1;
    }
    put('@');
    put(':');
    put_num(dw_lport);
    put(' ');
    put('p');
    put('e');
    put('e');
    put('r');
    put('s');
    put(' ');
    put_num(dw_nt);
    put(10);
    flush();
    dw_on = 1;
    return 0;
}

@span(h, 32) fn dw_set_head(h: u64, num: u64) -> u64 {
    if dw_on == 1 {
        rx_cp(dw_head, h, 32);
        dw_headn = num;
    }
    return 0;
}

@pre(k < 20 && ev <= 255) fn dw_pfd_put(k: u64, fd: u64, ev: u64) -> u64 {
    let a = 8 * k;
    dw_pfd[a] = fd & 255;
    dw_pfd[a + 1] = (fd >> 8) & 255;
    dw_pfd[a + 2] = (fd >> 16) & 255;
    dw_pfd[a + 3] = (fd >> 24) & 255;
    dw_pfd[a + 4] = ev;
    dw_pfd[a + 5] = 0;
    dw_pfd[a + 6] = 0;
    dw_pfd[a + 7] = 0;
    return 0;
}

fn dw_poll(now: u64) -> u64 {
    if dw_on == 0 {
        return 0;
    }
    dw_now = now;
    // dial the targets no connection carries
    let t = 0;
    while t < dw_nt fuel DW_TGT {
        if now >= dw_tnext[t] && dw_eq2(dw_tkey, 1024, 64 * t, dw_pub, 64, 0, 64) == 0 && dw_has_conn(dw_tkey, 1024, 64 * t) == 0 {
            dw_tnext[t] = mem_add(now, DW_DIAL_MS);
            dw_dial(t);
        }
        t = t + 1;
    }
    let k = 0;
    if dw_lfd != U64_ALL {
        dw_pfd_put(0, dw_lfd, 1);
        dw_pmap[0] = U64_ALL;
        k = 1;
    }
    let i = 0;
    while i < DW_MAX fuel DW_MAX {
        if dw_st[i] != DwState.Free {
            let ev = 1;
            if dw_st[i] == DwState.Conn || dw_ot[i] > dw_oh[i] {
                ev = 5;
            }
            if k >= 20 || ev > 5 {
                // one listener and DW_MAX slots
                rt_fatal(70);
                return 0;
            }
            dw_pfd_put(k, dw_fd[i], ev);
            dw_pmap[k] = i;
            k = k + 1;
        }
        i = i + 1;
    }
    if k == 0 {
        return 0;
    }
    if k > 20 {
        rt_fatal(70);
        return 0;
    }
    let r = dw_sys_poll(k);
    if sk_bad(r) || r == 0 {
        r = 0;
    }
    let j = 0;
    while j < k && r > 0 fuel 20 {
        let rev = dw_pfd[8 * j + 6] | (dw_pfd[8 * j + 7] << 8);
        if rev != 0 {
            let s = dw_pmap[j];
            if s == U64_ALL {
                dw_accept();
            } else if s >= DW_MAX {
                // dw_pmap holds slots and U64_ALL
                rt_fatal(70);
                return 0;
            } else if dw_st[s] == DwState.Conn {
                if (rev & 28) != 0 {
                    dw_connected(s);
                }
            } else {
                if (rev & 25) != 0 {
                    dw_input(s);
                }
            }
        }
        j = j + 1;
    }
    dw_flush_ann();
    // timers, then what the buffers hold
    i = 0;
    while i < DW_MAX fuel DW_MAX {
        let st = dw_st[i];
        if st != DwState.Free {
            if st != DwState.Live && now > mem_add(dw_t0[i], DW_HS_MS) {
                if st == DwState.Conn {
                    dw_n_dfail = mem_inc(dw_n_dfail);
                } else {
                    dw_n_bad = mem_inc(dw_n_bad);
                }
                dw_drop(i, 0x0b);
            } else if st == DwState.Live && now > mem_add(dw_last[i], DW_IDLE_MS) {
                dw_drop(i, 0x0b);
            } else {
                if st == DwState.Live && now >= mem_add(dw_ping[i], DW_PING_MS) {
                    dw_ping0[0] = 0xc0;
                    dw_send_p2p(i, 2, dw_ping0, 1);
                    dw_ping[i] = now;
                }
                if dw_ot[i] > dw_oh[i] && dw_st[i] != DwState.Conn {
                    if dw_flush(i) == 0 && dw_ot[i] > dw_oh[i] && now > mem_add(dw_moved[i], DW_STUCK_MS) {
                        dw_drop(i, 255);
                    }
                }
            }
        }
        i = i + 1;
    }
    return 0;
}


unitless dw_eq2.bn "b's mapped byte Len, kept u64: tl0c inlines dw_eq2 and binds a literal or lone-local argument only to a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
unitless dw_in_at.off "an Off into the slot's input buffer, kept u64: tl0c inlines dw_in_at and binds a literal or lone-local argument only to a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
unitless dw_out_at.off "an Off into the slot's output buffer, kept u64: tl0c inlines dw_out_at and binds a literal or lone-local argument only to a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
@deterministic;
