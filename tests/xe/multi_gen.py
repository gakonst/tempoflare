#!/usr/bin/env python3
"""The 4-validator network of tests/xe/multi.sh (tests/xe/multi4.txt), made
once and committed; multi.sh only reads it.

  python3 tests/xe/multi_gen.py > tests/xe/multi4.txt

Needs py_ecc (BLS12-381 G2) and cryptography, e.g.
  uv venv v && VIRTUAL_ENV=v uv pip install py_ecc cryptography

tests/node/pipe_devnet/genesis.json.gz (gen_genesis.py: tests/node/tlnet's
localnet, epoch length 302400, 1000 funded drivers/node_keys.tl accounts)
with its extraData, epoch 0's OnchainDkgOutcome (consensus/epoch.tl's
layout), replaced by one with FOUR players, slots 2..5 of
tests/node/tlnet/slots.txt (their ed25519 keys; each is registered in the
genesis's ValidatorConfigV2 alloc at 127.0.0.1:8000 + 100 slot): summary
sha256("tempolang xe multi"), Sharing mode 0 total 4, a degree-2
polynomial (threshold 3 = commonware's quorum of 4: three compressed G2
coefficients a_j * G2), dealers = players = next_players = the four keys
in commonware's order (sorted), revealed {}, is_next_full_dkg 0. Player i
(its position in that order) holds the share (i, p(i + 1)) (consensus/
dkg.tl: evaluations at index + 1), written as the validator reads a share
file: "0x", the index as one byte, the scalar (32 bytes, big-endian).
a_j = sha256("tempolang xe multi bls" || j) mod r: test keys only.
Output lines:
  X <extraData hex, 0x...>
  S <slot> <ed25519 secret key hex> <share>     (one per player)
"""
import hashlib

from py_ecc.optimized_bls12_381 import G2, multiply, curve_order
from py_ecc.bls.point_compression import compress_G2
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

SLOTS = {
    2: "54743dc5e24d2a413b159584c1226df6eccfc4caa8cd7b63c7cb56ff66cd60b5",
    3: "081f5b7d6c24c39b0f8482503f90ca4303aecc3ef99b8df24e81f59fc8b37396",
    4: "a6b3b31c1c3f3585ea88e527a819b062c680488a0d74b233dcc456696589ef0f",
    5: "f13547cf586184efa39affcd0295c86e0940bd2425d6bc316e54105d35de6024",
}
T = 3


def ed_pub(sk_hex):
    k = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sk_hex))
    return k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def main():
    a = [int.from_bytes(hashlib.sha256(b"tempolang xe multi bls" + bytes([j])).digest(), "big") % curve_order for j in range(T)]
    coef = b""
    for aj in a:
        z1, z2 = compress_G2(multiply(G2, aj))
        coef += z1.to_bytes(48, "big") + z2.to_bytes(48, "big")
    players = sorted(SLOTS, key=lambda s: ed_pub(SLOTS[s]))
    keys = b"".join(ed_pub(SLOTS[s]) for s in players)
    st = bytes([len(players)]) + keys
    o = (b"\x00" + hashlib.sha256(b"tempolang xe multi").digest() + b"\x00" + len(players).to_bytes(4, "big")
         + bytes([T]) + coef + st + st + b"\x00" + st + b"\x00")
    print("X 0x" + o.hex())
    for i, s in enumerate(players):
        x = i + 1
        v = sum(aj * pow(x, j, curve_order) for j, aj in enumerate(a)) % curve_order
        print("S %d %s 0x%02x%s" % (s, SLOTS[s], i, v.to_bytes(32, "big").hex()))


if __name__ == "__main__":
    main()
