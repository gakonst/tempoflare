"""Writes tests/node/rpc_front/mix.txt.gz, the raw transactions mix.py sends
through a front worker and through the validator's own admission: one line
per call, "<label> <0x raw>" (a line "BATCH <n>" sends the next n as one JSON
array). Needs cast (keccak, secp256k1 signing) and openssl (P256 signing).
Signed for the rpc_pool fixture's genesis (chain 1337, head timestamp 0) by
the dev mnemonic's accounts 0 and 1; regenerating changes no expectation,
since mix.py compares the two paths with each other.
usage: python3 tests/node/rpc_front/gen_mix.py   (repository root)
"""
import gzip
import hashlib
import os
import subprocess
import tempfile

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
N256 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
K0 = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
K1 = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
U0 = bytes.fromhex("f39fd6e51aad88f6f4ce6ab8827279cfffb92266")
TOKEN = bytes.fromhex("20c0000000000000000000000000000000000000")
FEE = bytes.fromhex("20c0000000000000000000000000000000000001")
TO = bytes.fromhex("70997970c51812dc3a010c7d01b50e0d17dc79c8")


def be(x):
    return x.to_bytes((x.bit_length() + 7) // 8, "big") if x else b""


def enc(v):
    if isinstance(v, int):
        v = be(v)
    if isinstance(v, list):
        p = b"".join(enc(x) for x in v)
        return (bytes([0xC0 + len(p)]) if len(p) < 56 else bytes([0xF7 + len(be(len(p)))]) + be(len(p))) + p
    if len(v) == 1 and v[0] < 0x80:
        return v
    return (bytes([0x80 + len(v)]) if len(v) < 56 else bytes([0xB7 + len(be(len(v)))]) + be(len(v))) + v


def keccak(b):
    out = subprocess.run(["cast", "keccak", "0x" + b.hex()], capture_output=True, text=True, check=True)
    return bytes.fromhex(out.stdout.strip()[2:])


def sign(key, h):
    out = subprocess.run(["cast", "wallet", "sign", "--no-hash", "--private-key", key, "0x" + h.hex()],
                         capture_output=True, text=True, check=True)
    return bytes.fromhex(out.stdout.strip()[2:])        # r || s || v (27/28)


def transfer(amount):
    return bytes.fromhex("a9059cbb") + b"\0" * 12 + TO + amount.to_bytes(32, "big")


def aa_fields(amount, nonce_key, nonce, valid_before):
    # chain, priority fee, max fee, gas, calls, access list, nonce key, nonce,
    # valid before, valid after, fee token (then fee payer, authorizations)
    return [1337, 1000000000, 40000000000, 300000, [[TOKEN, b"", transfer(amount)]], [],
            nonce_key, nonce, valid_before, b"", FEE]


def aa_hash(f):
    return keccak(b"\x76" + enc(f + [b"", []]))


def aa_raw(f, sig):
    return b"\x76" + enc(f + [b"", [], sig])


def exp(amount):
    # an expiring nonce (txgen's tip20 workload): head timestamp 0 + 20
    return aa_fields(amount, (1 << 256) - 1, 0, 20)


def p256(h, pre):
    with tempfile.TemporaryDirectory() as d:
        k = os.path.join(d, "k.pem")
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", k], check=True)
        pub = subprocess.run(["openssl", "ec", "-in", k, "-pubout", "-outform", "DER"],
                             capture_output=True, check=True).stdout[-64:]
        m = os.path.join(d, "m")
        with open(m, "wb") as w:
            w.write(hashlib.sha256(h).digest() if pre else h)
        der = subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", k, "-in", m],
                             capture_output=True, check=True).stdout
    rl = der[3]
    r = int.from_bytes(der[4:4 + rl], "big")
    sl = der[5 + rl]
    s = int.from_bytes(der[6 + rl:6 + rl + sl], "big")
    if s > N256 // 2:
        s = N256 - s
    return b"\x01" + r.to_bytes(32, "big") + s.to_bytes(32, "big") + pub + bytes([pre])


def l1559(key, nonce, amount):
    f = [1337, nonce, 1000000000, 40000000000, 300000, TOKEN, b"", transfer(amount), []]
    sig = sign(key, keccak(b"\x02" + enc(f)))
    return b"\x02" + enc(f + [sig[64] - 27, int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big")])


rows = []


def add(label, raw):
    rows.append(f"{label} 0x{raw.hex()}")


amt = iter(range(100, 100000))
# valid direct secp256k1 0x76: expiring nonces from accounts 0 and 1, 2D nonces
for k in (K0, K1, K0, K1):
    f = exp(next(amt))
    add("aa_direct", aa_raw(f, sign(k, aa_hash(f))))
for nk in (7, 8):
    f = aa_fields(next(amt), nk, 0, b"")
    add("aa_direct_2d", aa_raw(f, sign(K0, aa_hash(f))))
f = exp(next(amt))
dup = aa_raw(f, sign(K0, aa_hash(f)))
add("aa_direct", dup)
add("aa_dup", dup)
# bad direct signatures
f = exp(next(amt))
s0 = sign(K0, aa_hash(f))
r, s, v = s0[:32], int.from_bytes(s0[32:64], "big"), s0[64]
add("aa_high_s", aa_raw(f, r + (N - s).to_bytes(32, "big") + bytes([55 - v])))
add("aa_zero_r", aa_raw(f, b"\0" * 32 + s0[32:]))
add("aa_zero_s", aa_raw(f, r + b"\0" * 32 + s0[64:]))
add("aa_zero_rs", aa_raw(f, b"\0" * 64 + s0[64:]))
add("aa_r_is_n", aa_raw(f, N.to_bytes(32, "big") + s0[32:]))
add("aa_s_is_n", aa_raw(f, r + N.to_bytes(32, "big") + s0[64:]))
add("aa_v_29", aa_raw(f, s0[:64] + b"\x1d"))
add("aa_v_parity", aa_raw(f, s0[:64] + bytes([v - 27])))
add("aa_r_off_curve", aa_raw(f, (5).to_bytes(32, "big") + s0[32:]))
add("aa_other_sender", aa_raw(f, s0[:63] + bytes([s0[63] ^ 1]) + s0[64:]))
add("aa_sig_short", aa_raw(f, s0[:64]))
# keychain (an access key the account never authorized): V1, V2, a bad one
f = exp(next(amt))
add("aa_keychain_v1", aa_raw(f, b"\x03" + U0 + sign(K1, aa_hash(f))))
f = exp(next(amt))
add("aa_keychain_v2", aa_raw(f, b"\x04" + U0 + sign(K1, keccak(b"\x04" + aa_hash(f) + U0))))
f = exp(next(amt))
kc = b"\x04" + U0 + sign(K1, keccak(b"\x04" + aa_hash(f) + U0))
add("aa_keychain_bad", aa_raw(f, kc[:30] + bytes([kc[30] ^ 1]) + kc[31:]))
# P256 (valid signatures of unfunded keys, a bad one) and a malformed WebAuthn
for pre in (0, 1):
    f = exp(next(amt))
    add("aa_p256", aa_raw(f, p256(aa_hash(f), pre)))
f = exp(next(amt))
ps = p256(aa_hash(f), 0)
add("aa_p256_bad", aa_raw(f, ps[:5] + bytes([ps[5] ^ 1]) + ps[6:]))
f = exp(next(amt))
add("aa_webauthn_bad", aa_raw(f, b"\x02" + b"\x11" * 37 + b"{}" + b"\x22" * 128))
# EIP-1559 (account 0, nonces 0..3; a duplicate, a bad signature)
for n in range(4):
    raw = l1559(K0, n, next(amt))
    add("eip1559", raw)
add("eip1559_dup", raw)
bad = bytearray(l1559(K0, 4, next(amt)))
bad[-1] ^= 1
add("eip1559_bad", bytes(bad))
# one JSON array of 24 (the batch's 8-lane recovery): direct 0x76 from both
# accounts, a keychain one, a high-s one and an EIP-1559 one
rows.append("BATCH 24")
for i in range(21):
    f = exp(next(amt))
    add("aa_direct", aa_raw(f, sign((K0, K1)[i % 2], aa_hash(f))))
f = exp(next(amt))
add("aa_keychain_v2", aa_raw(f, b"\x04" + U0 + sign(K1, keccak(b"\x04" + aa_hash(f) + U0))))
f = exp(next(amt))
s0 = sign(K0, aa_hash(f))
add("aa_high_s", aa_raw(f, s0[:32] + (N - int.from_bytes(s0[32:64], "big")).to_bytes(32, "big") + bytes([55 - s0[64]])))
add("eip1559", l1559(K0, 4, next(amt)))
with gzip.open("tests/node/rpc_front/mix.txt.gz", "wt", compresslevel=9) as out:
    out.write("\n".join(rows) + "\n")
print(len(rows), "rows")
