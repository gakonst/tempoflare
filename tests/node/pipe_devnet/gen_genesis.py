#!/usr/bin/env python3
"""The one-validator genesis of tests/node/pipe_devnet (genesis.json.gz,
signing.key, signing.share), made once and committed; run.sh only reads them.

  python3 gen_genesis.py TLNET_GENESIS_JSON[.gz] OUTDIR [ACCOUNTS]

Needs py_ecc (BLS12-381 G2), pycryptodome (keccak) and cryptography, e.g.
  uv venv v && VIRTUAL_ENV=v uv pip install py_ecc pycryptodome cryptography
  v/bin/python tests/node/pipe_devnet/gen_genesis.py tests/node/tlnet/genesis.json.gz tests/node/pipe_devnet

From tests/node/tlnet/genesis.json.gz (tempo v1.18.3 generate-localnet --seed 1,
chain 1337, seven slots on 127.0.0.1:8000 + 100 i, every one registered in the
ValidatorConfigV2 alloc) it keeps the alloc and config and replaces:
  - extraData: epoch 0's OnchainDkgOutcome (consensus/epoch.tl's layout) with
    ONE player, slot 2's ed25519 key (tests/node/tlnet/slots.txt): summary
    sha256("tempolang pipe_devnet"), Sharing mode 0 total 1, a degree-0
    polynomial (one compressed G2 coefficient, s * G2), dealers = players =
    next_players = {slot 2}, revealed {}, is_next_full_dkg 0. The tl
    validator on slot 2's key with share (index 0, s) is then a lone
    validator: Simplex n = 1, threshold 1. The other six V2 entries stay
    (registered, no players).
  - config.epochLength: 302400 (no epoch boundary in a test run).
  - alloc: ACCOUNTS (default 1000) bench accounts of drivers/node_keys.tl
    (key keccak256("tl-build-bench" zero-padded to 24 bytes || i as u64 BE),
    i = 0 .. ACCOUNTS-1) at nonce 1 with 2^100 units of pathUSD (0x20c0..00)
    and AlphaUSD (0x20c0..01): balances[addr] = keccak(addr32 || 9), as
    drivers/node_build.tl nb_fund funds them.
The BLS secret s is sha256("tempolang pipe_devnet bls") mod r: test keys only.
This genesis is tempolang's own: no Rust tempo node was made from it (the
mixnet runs use generate-localnet genesis files; see README.md).
"""
import gzip, hashlib, json, os, sys

from Crypto.Hash import keccak
from py_ecc.optimized_bls12_381 import G2, multiply, curve_order
from py_ecc.bls.point_compression import compress_G2
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives import serialization

SLOT2_ED = "54743dc5e24d2a413b159584c1226df6eccfc4caa8cd7b63c7cb56ff66cd60b5"
P0 = "0x20c0000000000000000000000000000000000000"
P1 = "0x20c0000000000000000000000000000000000001"


def k256(b):
    h = keccak.new(digest_bits=256)
    h.update(b)
    return h.digest()


def ed_pub(sk_hex):
    k = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sk_hex))
    return k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def bench_addr(i):
    sk = k256(b"tl-build-bench".ljust(24, b"\0") + i.to_bytes(8, "big"))
    k = ec.derive_private_key(int.from_bytes(sk, "big"), ec.SECP256K1())
    pub = k.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return k256(pub[1:])[12:]


def main():
    src, out = sys.argv[1], sys.argv[2]
    n_acc = int(sys.argv[3]) if len(sys.argv) > 3 else 1000
    op = gzip.open if src.endswith(".gz") else open
    with op(src, "rt") as f:
        g = json.load(f)
    s = int.from_bytes(hashlib.sha256(b"tempolang pipe_devnet bls").digest(), "big") % curve_order
    z1, z2 = compress_G2(multiply(G2, s))
    coef = z1.to_bytes(48, "big") + z2.to_bytes(48, "big")
    one = b"\x01" + ed_pub(SLOT2_ED)
    o = (b"\x00" + hashlib.sha256(b"tempolang pipe_devnet").digest() + b"\x00" + (1).to_bytes(4, "big")
         + b"\x01" + coef + one + one + b"\x00" + one + b"\x00")
    g["extraData"] = "0x" + o.hex()
    g["config"]["epochLength"] = 302400
    big = "0x" + (1 << 100).to_bytes(32, "big").hex()
    for i in range(n_acc):
        a = bench_addr(i)
        g["alloc"]["0x" + a.hex()] = {"nonce": "0x1", "balance": "0x0"}
        slot = "0x" + k256(a.rjust(32, b"\0") + (9).to_bytes(32, "big")).hex()
        for t in (P0, P1):
            g["alloc"][t]["storage"][slot] = big
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "genesis.json.gz"), "wb") as raw:
        with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0, filename="") as f:
            f.write((json.dumps(g, indent=1, sort_keys=True) + "\n").encode())
    with open(os.path.join(out, "signing.key"), "w") as f:
        f.write("0x" + SLOT2_ED + "\n")
    with open(os.path.join(out, "signing.share"), "w") as f:
        f.write("0x00" + s.to_bytes(32, "big").hex() + "\n")
    print("pipe_devnet genesis: player %s, identity %s.., %d funded accounts" % (one[1:].hex(), coef.hex()[:16], n_acc))


if __name__ == "__main__":
    main()
