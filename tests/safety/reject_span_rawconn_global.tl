// A raw global connection: p2p_fetch's forwarders handed the global pf_c
// straight to dp_send, whose @span(c, RX_SIZE) a bare global cannot prove;
// they now go through pf_cg(), a getter with @span(return, RX_SIZE).
// Expected: tl0c: error 65 line 16 (the call send(conn, 1))
const RX = 64;
var pool: [u8; 64];
var conn: u64;

@span(c, RX) fn send(c: u64, v: u64) -> u64 {
    store8(c, v & 255);
    return load8(c + RX - 1);
}

fn main() -> u64 {
    conn = bufaddr(pool);
    return send(conn, 1);
}
