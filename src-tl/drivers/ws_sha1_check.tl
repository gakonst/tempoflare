// tests/node/rpc_ws: SHA-1 and Sec-WebSocket-Accept vectors (FIPS 180-4
// examples, RFC 6455's sample key). Prints "sha1: ok N/N"; exit 1 on a miss.
var tsh_out: [u8; 32];
var tsh_msg: [u8; 128];
var tsh_hex: [u8; 48];
@range(64) var tsh_ok: u64;
@range(64) var tsh_n: u64;
var tsh_l1: [u8; 4] = "abc";
var tsh_e1: [u8; 48] = "a9993e364706816aba3e25717850c26c9cd0d89d";
var tsh_l2: [u8; 64] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
var tsh_e2: [u8; 48] = "84983e441c3bd26ebaae4aa1f95129e5e54670f1";
var tsh_e3: [u8; 48] = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
var tsh_e4: [u8; 48] = "34aa973cd4c4daa4f61eeb2bdbad27316534016f";
var tsh_key: [u8; 32] = "dGhlIHNhbXBsZSBub25jZQ==";
var tsh_acc: [u8; 32] = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

// Length of the NUL-terminated string in s[0..cap] (cap if none).
@span(s, cap) fn tsh_len(s: u64, cap: u64) -> u64 {
    let n = 0;
    while n < cap && mem_ld8(s, cap, n) != 0 fuel 4096 {
        n = n + 1;
    }
    return n;
}

// Counts one vector, and one pass when ok is 1.
fn tsh_count(ok: u64) -> u64 {
    if tsh_n < 64 {
        tsh_n = tsh_n + 1;
    }
    if ok == 1 && tsh_ok < 64 {
        tsh_ok = tsh_ok + 1;
    }
    return 0;
}

@span(p, n, e, 40) @pre(n <= 1048576) fn tsh_check(p: u64, n: u64, e: u64) -> u64 {
    sha1_to(p, n, bufaddr(tsh_out));
    let i = 0;
    while i < 20 fuel 20 {
        let b = tsh_out[i];
        tsh_hex[2 * i] = hex_nib(b >> 4);
        tsh_hex[2 * i + 1] = hex_nib(b & 15);
        i = i + 1;
    }
    if mem_eq(bufaddr(tsh_hex), e, 40) == 1 {
        tsh_count(1);
    } else {
        tsh_count(0);
        put('x'); put(' ');
        let j = 0;
        while j < 40 fuel 40 {
            put(tsh_hex[j]);
            j = j + 1;
        }
        put(10);
    }
    return 0;
}

fn main() -> u64 {
    tsh_check(bufaddr(tsh_l1), 3, bufaddr(tsh_e1));
    let n2 = tsh_len(bufaddr(tsh_l2), 64);
    if n2 > 64 {
        exit(1);
    }
    tsh_check(bufaddr(tsh_l2), n2, bufaddr(tsh_e2));
    tsh_check(bufaddr(tsh_l1), 0, bufaddr(tsh_e3));
    // a million 'a'
    let big = rt_alloc(1000000);
    let i = 0;
    while i < 1000000 fuel 1000000 {
        mem_st8(big, 1000000, i, 'a');
        i = i + 1;
    }
    tsh_check(big, 1000000, bufaddr(tsh_e4));
    // Sec-WebSocket-Accept of RFC 6455's sample key
    let n = rws_accept(bufaddr(tsh_key), 24, bufaddr(tsh_msg));
    if n == 28 && mem_eq(bufaddr(tsh_msg), bufaddr(tsh_acc), 28) == 1 {
        tsh_count(1);
    } else {
        tsh_count(0);
        put('x'); put(' '); put_num(n); put(' ');
        let j = 0;
        while j < n && j < 60 fuel 60 {
            put(tsh_msg[j]);
            j = j + 1;
        }
        put(10);
    }
    put('s'); put('h'); put('a'); put('1'); put(':'); put(' ');
    if tsh_ok == tsh_n {
        put('o'); put('k'); put(' ');
    }
    put_num(tsh_ok); put('/'); put_num(tsh_n); put(10);
    flush();
    if tsh_ok != tsh_n {
        exit(1);
    }
    return 0;
}
