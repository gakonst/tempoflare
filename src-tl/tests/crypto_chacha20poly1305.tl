// ChaCha20-Poly1305 (RFC 8439) on the committed vectors: the RFC's section
// 2 and appendix A vectors, Wycheproof chacha20_poly1305 (96-bit nonces)
// and 100 frozen random rounds of seals, tampered opens, ChaCha20 and
// Poly1305 checked by cryptography (tests/crypto/chacha20poly1305/frozen). drivers/chacha20poly1305.tl checks each line and
// exits 1 on a mismatch. Run by scripts/test.sh.

var tcp_f0: [u8; 64] = "tests/crypto/chacha20poly1305/rfc8439.txt";
var tcp_f1: [u8; 64] = "tests/crypto/chacha20poly1305/wycheproof.txt";
var tcp_f2: [u8; 64] = "tests/crypto/chacha20poly1305/frozen/random.txt.gz";
var tcp_lab: [u8; CI_STR] = "chacha20poly1305";

fn tcp_one(path: u64) -> u64 {
    let pid = ci_spawn(ci_open(path));
    if pid == 0 {
        exit(chacha20poly1305_drv_main());
    }
    ci_join(pid);
    return ci_self(bufaddr(tcp_lab), ci_lastnum(2), ci_lastnum(4));
}

fn main() -> u64 {
    tcp_one(bufaddr(tcp_f0));
    tcp_one(bufaddr(tcp_f1));
    tcp_one(bufaddr(tcp_f2));
    return ci_done(bufaddr(tcp_lab));
}
