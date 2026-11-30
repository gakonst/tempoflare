// Bench accounts for the offline builder bench (scripts/node-build/bench.sh).
// Built from rt.tl sys.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl
// crypto/sha256.tl crypto/secp256k1.tl crypto/secp256k1_sign.tl
// crypto/ecrecover.tl drivers/node_keys.tl.
// usage: node_keys <first> <count>
// Prints, for i = first .. first + count - 1,
//   K <key, 64 hex> <address, 40 hex> 0 0 0 0 0 0
// as drivers/node_load.tl's K lines (every nonce 0): the key is
// keccak256("tl-build-bench" padded to 24 bytes || i as 8 bytes big-endian)
// and the address the one sender recovery gives for a signature it makes.
// An argument that is not a decimal number below 2^64 halts (exit 70), a
// count over 100,000,000 exits 2.

var nk_tag: [u8; 16] = "tl-build-bench";
var nk_pre: [u8; 32];
var nk_key: [u8; 32];
var nk_sig: [u8; 72];

fn nk_arg(i: u64) -> u64 {
    let a = sys_argv(i);             // sys.tl: its length in sys_n
    let n = sys_n;
    if n > 31 {
        rt_fatal(70);
        return 0;
    }
    let v = 0;
    let k = 0;
    while k < n fuel 32 {
        let c = load8(a + k);
        if c < '0' || c > '9' || v > 1844674407370955160 {
            rt_fatal(70);
            return 0;
        }
        v = v * 10 + (c - '0');
        k = k + 1;
    }
    return v;
}

fn main() -> u64 {
    if argc() < 3 {
        exit(2);
    }
    let first = nk_arg(1);
    let count = nk_arg(2);
    if count > 100000000 {
        // more than the loop's fuel
        exit(2);
    }
    let i = 0;
    while i < 24 fuel 24 {
        nk_pre[i] = 0;
        if i < 14 {
            nk_pre[i] = nk_tag[i];
        }
        i = i + 1;
    }
    let n = 0;
    while n < count fuel 100000000 {
        let x = wadd(first, n);
        let b = 0;
        while b < 8 fuel 8 {
            nk_pre[24 + b] = (x >> (56 - 8 * b)) & 255;
            b = b + 1;
        }
        keccak256(bufaddr(nk_pre), 32, bufaddr(nk_key));
        if sign_hash(bufaddr(nk_key), bufaddr(nk_key), bufaddr(nk_sig)) != 0 {
            exit(3);
        }
        let j = 0;
        while j < 32 fuel 32 {
            ec_in[j] = nk_key[j];
            j = j + 1;
        }
        j = 0;
        while j < 64 fuel 64 {
            ec_in[32 + j] = nk_sig[j];
            j = j + 1;
        }
        if ecrecover_address(nk_sig[64]) != 1 {
            exit(4);
        }
        put('K'); put(' ');
        put_hex(bufaddr(nk_key), 32);
        put(' ');
        put_hex(bufaddr(ec_addr), 20);
        put(' '); put('0'); put(' '); put('0'); put(' '); put('0'); put(' ');
        put('0'); put(' '); put('0'); put(' '); put('0'); put('\n');
        n = n + 1;
    }
    flush();
    return 0;
}
