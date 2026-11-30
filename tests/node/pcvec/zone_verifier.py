#!/usr/bin/env python3
# Writes the zone verifier's dispatch vectors (tests/node/pcvec/zone_verifier.txt)
# to stdout: python3 tests/node/pcvec/zone_verifier.py > tests/node/pcvec/zone_verifier.txt
# Each case calls 0x5a56.. through a proxy at the caller's address, so the
# ref pins the return or revert data and the gas the verifier used.
import sys

SEL = bytes.fromhex("ebb2ddc9")
MAX_DOC = 24576
ZV = "5a56000000000000000000000000000000000000"
OTHER = "0000000000000000000000000000000000001000"


def portal(zid):
    return "5ad0" + "00" * 10 + "%016x" % zid


def w(v):
    return v.to_bytes(32, "big")


def pad(b):
    return b + b"\0" * ((32 - len(b) % 32) % 32)


def verify(zid=1, words=None, config=b"\x01", proof=b"", sel=SEL):
    head = [w(0)] * 17
    head[0] = w(zid)
    ct = w(len(config)) + pad(config)
    head[15] = w(17 * 32)
    head[16] = w(17 * 32 + len(ct))
    for i, v in (words or {}).items():
        head[i] = w(v)
    return sel + b"".join(head) + ct + w(len(proof)) + pad(proof)


def doc(cab=1):
    # The well-formed COSE_Sign1 attestation zones.txt uses (module_id "mé"),
    # with cab certificates in its cabundle; its signature does not verify.
    payload = (bytes.fromhex("a6696d6f64756c655f6964636dc3a9"
                             "6664696765737466534841333834"
                             "6974696d657374616d7001"
                             "6470637273a1005830") + b"\x11" * 48 +
               bytes.fromhex("6b63657274696669636174654101"
                             "68636162756e646c65") + bytes([0x80 + cab]) +
               bytes.fromhex("4101") * cab)
    return (bytes.fromhex("8444a1013822a058") + bytes([len(payload)]) +
            payload + bytes.fromhex("5860") + b"\0" * 96)


def input_cost(n):
    return ((n + 31) // 32) * 30


PRE = """fork {fork}
acct 0x20c0000000000000000000000000000000000000 0x0 0x0 0xef
acct 0xfeec000000000000000000000000000000000000 0x0 0x0 0xef
acct 0x403c000000000000000000000000000000000000 0x0 0x0 0xef
slot 0x20c0000000000000000000000000000000000000 0x2 0x506174685553440000000000000000000000000000000000000000000000000e
slot 0x20c0000000000000000000000000000000000000 0x3 0x506174685553440000000000000000000000000000000000000000000000000e
slot 0x20c0000000000000000000000000000000000000 0x4 0x5553440000000000000000000000000000000000000000000000000000000006
slot 0x20c0000000000000000000000000000000000000 0x7 0x10000000000000000000000000000000000000000
slot 0x20c0000000000000000000000000000000000000 0x8 0x3e7fffffffffffffc18
slot 0x20c0000000000000000000000000000000000000 0xd 0xffffffffffffffffffffffffffffffff
acct 0x00000000000000000000000000000000000000a0 0x0 0x0 -
slot 0x20c0000000000000000000000000000000000000 0x68c48441bdb7b64317a541daa2e106727a0e09ed148b8aa3bc66e2f083bc0553 0xde0b6b3a7640000
acct 0x{at} 0x1 0x0 0x{code}
env coinbase 0x00000000000000000000000000000000000000c0
env number 0x1
env timestamp 0x3e8
env gaslimit 0x1c9c380
env basefee 0x2540be400
env prevrandao 0x20000
tx type 0x0
tx from 0x00000000000000000000000000000000000000a0
tx to 0x{at}
tx nonce 0x0
tx value 0x0
tx data 0x{data}
tx gas 0x989680
tx gasprice 0x2540be400
run
"""


def proxy(gas):
    # calldatacopy; CALL(gas, verifier, 0, 0, size, 0, 0); store success,
    # returndatasize, keccak(returndata) and its first word
    g = "5a" if gas is None else "62%06x" % gas
    return ("36600060003760006000366000600073" + ZV + g +
            "f16000553d6001553d600060003e3d60002060025560005160035500")


out = []


def case(name, data, frm=1, gas=None, fork="T13"):
    at = portal(frm) if isinstance(frm, int) else frm
    out.append("case %s zoneverifier %s\n" % (fork, name))
    out.append(PRE.format(fork=fork, at=at, code=proxy(gas), data=data.hex()))


NOP, NIT, JUNK = b"\x02", b"\x01", b"\x00"

# The caller must be the zone's portal.
case("wrong portal no-proof", verify(config=NOP), frm=OTHER)
case("other zone's portal no-proof", verify(zid=2, config=NOP))
case("portal zone 0 no-proof", verify(zid=0, config=NOP), frm=0)
case("portal max zone no-proof", verify(zid=0xffffffff, config=NOP), frm=0xffffffff)
case("portal past u32 no-proof", verify(config=NOP), frm=(1 << 32) + 1)
case("wrong portal nitro attestation", verify(config=NIT, proof=doc(1)), frm=OTHER)

# Configurations: [1] with a proof runs Nitro, [2] passes with no proof.
case("no-proof empty proof", verify(config=NOP))
case("no-proof one-byte proof", verify(config=NOP, proof=JUNK))
case("no-proof attestation proof", verify(config=NOP, proof=doc(1)))
case("nitro empty proof", verify(config=NIT))
case("nitro one-byte proof", verify(config=NIT, proof=JUNK))
case("nitro attestation", verify(config=NIT, proof=doc(1)))
case("nitro attestation no cabundle", verify(config=NIT, proof=doc(0)))
case("nitro attestation two cabundle", verify(config=NIT, proof=doc(2)))
case("empty config empty proof", verify(config=b""))
case("empty config one-byte proof", verify(config=b"", proof=JUNK))
case("config 00 empty proof", verify(config=b"\x00"))
case("config 03 empty proof", verify(config=b"\x03"))
case("config 03 one-byte proof", verify(config=b"\x03", proof=JUNK))
case("config 0200 empty proof", verify(config=b"\x02\x00"))
case("config 0100 one-byte proof", verify(config=b"\x01\x00", proof=JUNK))
case("config 0002 empty proof", verify(config=b"\x00\x02"))
case("config 33 bytes empty proof", verify(config=b"\x02" * 33))

# Static words: zoneId is a uint32, words 1 2 4 10-13 are uint64.
case("zoneId dirty bit 32", verify(zid=(1 << 32) + 1, config=NOP))
case("zoneId dirty top byte", verify(zid=(0xff << 248) + 1, config=NOP))
for i in (1, 2, 4, 10, 11, 12, 13):
    case("uint64 word %d max" % i, verify(config=NOP, words={i: (1 << 64) - 1}))
    case("uint64 word %d dirty bit 64" % i, verify(config=NOP, words={i: 1 << 64}))
for i in (3, 5, 6, 7, 8, 9, 14):
    case("word %d all ones" % i, verify(config=NOP, words={i: (1 << 256) - 1}))

# Calldata shape.
full = verify(config=NOP)
case("empty calldata", b"")
case("three-byte selector", SEL[:3])
case("selector only", SEL)
case("head missing last word", full[:4 + 16 * 32])
case("head only", full[:4 + 17 * 32])
case("config offset past end", verify(config=NOP, words={15: 0x10000}))
case("proof offset past end", verify(config=NOP, words={16: 0x10000}))
case("config offset dirty", verify(config=NOP, words={15: (1 << 64) + 17 * 32}))
case("proof length past end", full[:4 + 17 * 32 + 64] + w(0x40))
case("config aliases proof", verify(config=NOP, words={15: 17 * 32 + 64}))
case("trailing bytes", full + b"\x07" * 40)
case("unknown selector", bytes.fromhex("deadbeef") + full[4:])
case("height-free selector", bytes.fromhex("e57a6366") + full[4:])

# The calldata cap, 4 + 17*32 + 64 + 32 + MAX_DOC bytes, returns false
# before decoding.
CAP = 4 + 17 * 32 + 64 + 32 + MAX_DOC
mx = verify(config=NIT, proof=b"\0" * MAX_DOC)
assert len(mx) == CAP
over = verify(config=NIT, proof=b"\0" * (MAX_DOC + 1))
case("max-size proof nitro", mx)
case("max-size proof no-proof", verify(config=NOP, proof=b"\0" * MAX_DOC))
case("over-cap nitro", over)
case("over-cap no-proof", verify(config=NOP, proof=b"\0" * (MAX_DOC + 1)))
case("over-cap wrong portal", over, frm=OTHER)
bad = bytearray(mx)
bad[4 + 16 * 32:4 + 17 * 32] = b"\xff" * 32
case("at-cap malformed", bytes(bad))
case("over-cap malformed", bytes(bad) + b"\0")
dz = bytearray(mx + b"\0")
dz[4 + 27] = 1
case("over-cap dirty zoneId", bytes(dz))
case("over-cap unknown selector", bytes.fromhex("deadbeef") + bytes(bad[4:]) + b"\0")
ecp = verify(config=b"", proof=b"\0" * (MAX_DOC + 1))
assert len(ecp) == CAP
case("at-cap empty config over-size proof", ecp)

# Gas: the proxy gives the verifier exactly the gas named.
def gas_cases(label, d, extra, frm=1):
    ic = input_cost(len(d))
    for name, g in extra:
        case("gas %s at %s" % (label, name), d, gas=ic + g, frm=frm)

gas_cases("no-proof", verify(config=NOP), [("input - 1", -1), ("input", 0)])
gas_cases("nitro empty proof", verify(config=NIT), [("input", 0)])
gas_cases("nitro junk", verify(config=NIT, proof=JUNK),
          [("input - 1", -1), ("input", 0), ("base - 1", 39999), ("base", 40000)])
gas_cases("over-cap", over, [("input - 1", -1), ("input", 0)])
gas_cases("max-size proof", mx, [("base - 1", 39999), ("base", 40000)])
for k in (1, 2):
    s = 40000 + 150000 * (k + 1)
    gas_cases("attestation cab %d" % k, verify(config=NIT, proof=doc(k)),
              [("input", 0), ("base - 1", 39999), ("base", 40000),
               ("signatures - 1", s - 1), ("signatures", s)])
gas_cases("wrong portal attestation", verify(config=NIT, proof=doc(1)), [("input", 0)], frm=2)

# Before T13 the address is not a precompile.
case("before T13 no-proof", verify(config=NOP), fork="T12")

sys.stdout.write("".join(out))
