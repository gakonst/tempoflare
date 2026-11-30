// The signer of tests/node/adm_fast_diff's transaction generator (gen.py):
// secp256k1 signatures over payloads the generator builds, so it needs no
// keccak or curve code of its own. Built from rt.tl node/hex.tl
// node/vectors.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl
// crypto/secp256k1.tl crypto/secp256k1_sign.tl drivers/adm_sign.tl.
// stdin, one request per line:
//   W <key, 64 hex> <payload, hex>
//       signs keccak256(payload)
//   V <key, 64 hex> <payload, hex> <sender, 40 hex>
//       signs keccak256(0x04 || keccak256(payload) || sender) (a V2
//       keychain signature's digest, as drivers/node_load.tl ld_keytx)
// and prints per request "<recovery id> <r, 64 hex> <s, 64 hex>", or "E"
// for a key sign_hash refuses (not in [1, n - 1]) or a malformed line.

const AS_MAXP = 262144;
var as_p: [u8; 262144];       // AS_MAXP: the payload
var as_k: [u8; 32];
var as_h: [u8; 32];
var as_v: [u8; 53];           // 0x04 || hash || sender
var as_s: [u8; 72];

// The digest of the request into as_h: 0 ok, 1 malformed.
fn as_digest(v2: u64) -> u64 {
    if get_hex(bufaddr(as_k), 32) != 32 {
        return 1;
    }
    let n = get_hex(bufaddr(as_p), AS_MAXP);
    if n > AS_MAXP {
        return 1;
    }
    keccak256(bufaddr(as_p), n, bufaddr(as_h));
    if v2 == 1 {
        as_v[0] = 4;
        let i = 0;
        while i < 32 fuel 32 {
            as_v[1 + i] = as_h[i];
            i = i + 1;
        }
        if get_hex(bufaddr(as_v) + 33, 20) != 20 {
            return 1;
        }
        keccak256(bufaddr(as_v), 53, bufaddr(as_h));
    }
    return 0;
}

fn main() -> u64 {
    read_in();
    let it = 0;
    while it < 1000000 fuel 1000000 {
        let tag = get_tag();
        if tag == 0 {
            break;
        }
        if tag == 'W' || tag == 'V' {
            let v2 = 0;
            if tag == 'V' {
                v2 = 1;
            }
            if as_digest(v2) != 0 || sign_hash(bufaddr(as_h), bufaddr(as_k), bufaddr(as_s)) != 0 {
                put('E');
            } else {
                put_num(as_s[64]);
                put(' ');
                put_hex(bufaddr(as_s), 32);
                put(' ');
                put_hex(bufaddr(as_s) + 32, 32);
            }
            put('\n');
        }
        skip_line();
        it = it + 1;
    }
    flush();
    return 0;
}
