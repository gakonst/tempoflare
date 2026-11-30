#!/usr/bin/env python3
"""Transactions and alloc lines for tests/node/adm_fast_diff/run.sh.

usage: gen.py <signer> <keys> <seed> <ts> <nrand> <outdir>

<signer> is drivers/adm_sign.tl built (secp256k1 over keccak256, so this
script needs no crypto of its own), <keys> drivers/node_keys.tl's K lines.
Writes into <outdir>:
  state   F, M, A and K lines (drivers/engine_admit.tl's alloc lines)
  x       X lines: the transactions, in order
  q       Q lines: seen[replay hash] values for some of them
  names   one line per transaction: its index and what it is
Every transaction starts from txgen's tip20 shape (0x76, one call
transfer(to, amount) on AlphaUSD, an expiring nonce with a drawn nonce,
priority fee = max fee = 1e11, gas 300,000, valid_before now + 25, fee
token pathUSD, a direct secp256k1 signature) and takes mutations: a fixed
list (each alone, from several sender kinds) and a seeded random stream
(several at once). See MUTATIONS for what they cover.
"""
import random
import subprocess
import sys

N_SECP = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
PATH = bytes.fromhex("20c0000000000000000000000000000000000000")
ALPHA = bytes.fromhex("20c0000000000000000000000000000000000001")
UNKNOWN20 = bytes.fromhex("20c00000000000000000000000000000000000ff")
NOTOKEN = bytes.fromhex("1234567890123456789012345678901234567890")
NONCE_PC = bytes.fromhex("4e4f4e4345000000000000000000000000000000")
CHAIN = 1337
MF = 100000000000
BIG = 1 << 100


# ---- RLP ----------------------------------------------------------------------
def be(v):
    return b"" if v == 0 else v.to_bytes((v.bit_length() + 7) // 8, "big")


def rlp(x):
    if isinstance(x, Raw):
        return x.b
    if isinstance(x, int):
        x = be(x)
    if isinstance(x, (bytes, bytearray)):
        if len(x) == 1 and x[0] < 0x80:
            return bytes(x)
        return hdr(0x80, len(x)) + bytes(x)
    body = b"".join(rlp(i) for i in x)
    return hdr(0xC0, len(body)) + body


def hdr(base, n):
    if n < 56:
        return bytes([base + n])
    b = be(n)
    return bytes([base + 55 + len(b)]) + b


class Raw:
    """Bytes put in the encoding as they are (malformed items)."""

    def __init__(self, b):
        self.b = b


# ---- the signer ------------------------------------------------------------------
class Signer:
    def __init__(self, path):
        self.path = path
        self.reqs = []

    def ask(self, line):
        self.reqs.append(line)
        return len(self.reqs) - 1

    def run(self):
        inp = "".join(r + "\n" for r in self.reqs)
        out = subprocess.run([self.path], input=inp.encode(), capture_output=True, check=True).stdout.decode().split("\n")
        res = []
        for i in range(len(self.reqs)):
            f = out[i].split()
            if f[0] == "E":
                res.append(None)
            else:
                res.append((int(f[0]), int(f[1], 16), int(f[2], 16)))
        self.reqs = []
        return res


def sig65(sg, v=None):
    rec, r, s = sg
    return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([27 + (rec & 1) if v is None else v])


# ---- transactions ----------------------------------------------------------------
def transfer(to, amount):
    return bytes.fromhex("a9059cbb") + b"\0" * 12 + to + amount.to_bytes(32, "big")


def tokens(data):
    return sum(1 if c == 0 else 4 for c in data)


def need_gas(data, expiring=True):
    t = tokens(data)
    return max(21000 + 4 * t + (13000 if expiring else 0), 21000 + 10 * t)


class Tx:
    def __init__(self, k, to, amount, nonce):
        self.k = k                      # sender index
        self.chain = CHAIN
        self.prio = MF
        self.maxfee = MF
        self.gas = 300000
        self.calls = [[ALPHA, 0, transfer(to, amount)]]
        self.al = []
        self.nk = b"\xff" * 32
        self.nonce = nonce
        self.vb = None                  # set from ts
        self.va = 0
        self.ftok = PATH
        self.payer = None               # (payer index, how)
        self.auths = []
        self.ka = None                  # (kind,)
        self.sig = "ok"                 # how the sender signs
        self.tail = None                # malformed list tail
        self.name = []
        self.qable = True


def fields(t):
    return [t.chain, t.prio, t.maxfee, t.gas, t.calls, t.al, t.nk, t.nonce, t.vb, t.va]


def build(txs, keys, ts, signer):
    """Signs and encodes every transaction (two signer rounds)."""
    # round 1: key authorizations
    kas = {}
    for i, t in enumerate(txs):
        if t.ka is None:
            continue
        kind = t.ka
        key_k = keys[t.k]
        ak = keys[ACCESS + t.k % 10]
        chain = 1338 if kind == "ka_chain" else CHAIN
        ktype = 3 if kind == "ka_type3" else 0
        kid = key_k[1] if kind == "ka_self" else ak[1]
        expiry = 1 if kind == "ka_expired" else 4102444800
        inner = [chain, ktype, kid, expiry, [[ALPHA, BIG], [PATH, BIG]]]
        signk = keys[(t.k + 1) % 40][0] if kind == "ka_badsig" else key_k[0]
        kas[i] = (inner, signer.ask("W %s %s" % (signk.hex(), rlp(inner).hex())))
    r1 = signer.run()
    kaitem = {}
    for i, (inner, j) in kas.items():
        kaitem[i] = [inner, sig65(r1[j])]
    # round 2: the senders' and fee payers' signatures
    pend = []
    for i, t in enumerate(txs):
        f = fields(t)
        tail = [kaitem[i]] if i in kaitem else []
        sk = keys[t.k]
        if t.payer is not None:
            pk, how = t.payer
            body = f + [b"", b"\x00", t.auths] + tail
            us = signer.ask("W %s %s" % (sk[0].hex(), (b"\x76" + rlp(body)).hex()))
            pbody = f + [t.ftok, sk[1], t.auths]
            if how == "badpayload":
                pbody = f + [t.ftok, keys[pk][1], t.auths]
            ps = signer.ask("W %s %s" % (keys[pk][0].hex(), (b"\x78" + rlp(pbody)).hex()))
            pend.append((i, f, tail, us, ps))
            continue
        body = f + [t.ftok, b"", t.auths] + tail
        payload = b"\x76" + rlp(body)
        if t.sig in ("kc_v2", "kc_v2_self"):
            ak = keys[ACCESS + t.k % 10] if t.sig == "kc_v2" else sk
            us = signer.ask("V %s %s %s" % (ak[0].hex(), payload.hex(), sk[1].hex()))
        elif t.sig == "other":
            us = signer.ask("W %s %s" % (keys[(t.k + 1) % 40][0].hex(), payload.hex()))
        else:
            us = signer.ask("W %s %s" % (sk[0].hex(), payload.hex()))
        pend.append((i, f, tail, us, None))
    r2 = signer.run()
    out = []
    for i, f, tail, us, ps in pend:
        t = txs[i]
        sg = r2[us]
        if t.payer is not None:
            prec, pr, pss = r2[ps]
            item = [prec & 1, pr, pss]
            body = f + [t.ftok, item, t.auths] + tail + [sig65(sg)]
        else:
            body = f + [t.ftok, b"", t.auths] + tail + [sigbytes(t, sg, keys)]
        if t.tail == "extra":
            body = body + [b"\x01"]
        elif t.tail == "short":
            body = body[:-1]
        elif t.tail == "noncanon":
            body[3] = Raw(b"\x83\x00" + be(t.gas)[-2:])
        elif t.tail == "listtok":
            body[10] = [t.ftok]
        out.append(b"\x76" + rlp(body))
    return out


def sigbytes(t, sg, keys):
    rec, r, s = sg
    h = t.sig
    if h in ("ok", "other"):
        return sig65(sg)
    if h == "high_s":
        return r.to_bytes(32, "big") + (N_SECP - s).to_bytes(32, "big") + bytes([27 + ((rec & 1) ^ 1)])
    if h == "v_raw":
        return sig65(sg, rec & 1)
    if h == "v29":
        return sig65(sg, 29)
    if h == "len64":
        return sig65(sg)[:64]
    if h == "len66":
        return sig65(sg) + b"\x00"
    if h == "r0":
        return b"\0" * 32 + s.to_bytes(32, "big") + bytes([27 + (rec & 1)])
    if h == "junk":
        return bytes((7 * j + 3) & 255 for j in range(65))
    if h in ("kc_v2", "kc_v2_self"):
        return b"\x04" + keys[t.k][1] + sig65(sg)
    if h == "kc_v1":
        return b"\x03" + keys[t.k][1] + sig65(sg)
    if h == "p256":
        return b"\x01" + bytes(129)
    raise ValueError(h)


# ---- senders ----------------------------------------------------------------------
# Indices into the key list. 0..39 funded (F: nonce 1, 2^100 pathUSD and
# AlphaUSD); 40..43 funded and registered (a nonzero config commitment, no
# code); 44 registered with the configurable-account code [0xef]; 45 code
# 0x6001600055 and 2^100 pathUSD; 46 no account; 47..58 the balance edges
# (pathUSD balance = max_fee - 1, max_fee, max_fee + 1, 0 of their one
# transaction, three senders each); 59..62 random balances; 63 a fee payer
# with no pathUSD; 64 a registered fee payer; 70..79 access keys (never
# authorized on chain).
RICH = 40
REG = [40, 41, 42, 43]
REGCODE = 44
CODE = 45
NOACCT = 46
EDGE = list(range(47, 59))
RANDBAL = [59, 60, 61, 62]
PAYER0 = 63
PAYERREG = 64
ACCESS = 70

MUTATIONS = [
    # chain id
    "chain1338", "chain0", "chainmax",
    # fees
    "mf0", "mf1", "mf_bf_minus", "mf_bf", "mf_u64max", "mf_2p64", "mf_2p128",
    "prio0", "prio_mf_minus", "prio_mf_plus", "prio_2p64",
    # gas
    "gas0", "gas21000", "gas_need_minus", "gas_need", "gas_need_plus", "gas_cap", "gas_cap_plus", "gas_2p63", "gas_u64max",
    # calls
    "calls0", "calls2", "calls2_gas", "calls2_value", "create", "to19", "to21", "value1", "value_max", "value33",
    "data0", "data4", "approve", "data_zero1000", "data_max_minus", "data_max", "data_max_plus", "data_big", "data_oversized",
    "data_floor_minus", "data_floor", "to_path", "to_notoken", "to_nonce_pc", "to_self",
    "accesslist",
    # nonces
    "nk31", "nk33", "nk_fe", "nk_fe_gas", "nk_proto_ok", "nk_proto_low", "nk_proto_gap", "nk_2d", "nonce0", "nonce_max", "nonce9",
    # time
    "vb0", "vb_past", "vb_now", "vb_now1", "vb299", "vb300", "vb301", "vb_max",
    "va_past", "va_now", "va_next", "va_far",
    # fee token
    "ft_alpha", "ft_unknown", "ft_notoken", "ft_none", "ft19", "ft21", "ft_zero",
    # fee payers
    "payer", "payer_zero", "payer_reg", "payer_badpayload", "payer_self",
    # authorizations and key authorizations
    "auth1", "ka", "ka_chain", "ka_badsig", "ka_expired", "ka_type3", "ka_self", "ka_gas",
    # signatures
    "sig_high_s", "sig_v_raw", "sig_v29", "sig_len64", "sig_len66", "sig_r0", "sig_junk", "sig_other",
    "sig_kc_v2", "sig_kc_v2_self", "sig_kc_v1", "sig_p256",
    # malformed lists
    "tail_extra", "tail_short", "tail_noncanon", "tail_listtok",
]


def setc(t, j, v):
    """Field j of the first call (none: no change)."""
    if t.calls:
        t.calls[0][j] = v


def mutate(t, m, ts, rng):
    t.name.append(m)
    shape = True                        # still an expiring-nonce 0x76 that recovers
    if m == "chain1338": t.chain = 1338
    elif m == "chain0": t.chain = 0
    elif m == "chainmax": t.chain = (1 << 64) - 1
    elif m == "mf0": t.maxfee = 0; t.prio = 0
    elif m == "mf1": t.maxfee = 1; t.prio = 1
    elif m == "mf_bf_minus": t.maxfee = 19999999999; t.prio = min(t.prio, t.maxfee)
    elif m == "mf_bf": t.maxfee = 20000000000; t.prio = min(t.prio, t.maxfee)
    elif m == "mf_u64max": t.maxfee = (1 << 64) - 1
    elif m == "mf_2p64": t.maxfee = 1 << 64
    elif m == "mf_2p128": t.maxfee = 1 << 128
    elif m == "prio0": t.prio = 0
    elif m == "prio_mf_minus": t.prio = max(t.maxfee - 1, 0)
    elif m == "prio_mf_plus": t.prio = t.maxfee + 1
    elif m == "prio_2p64": t.prio = 1 << 64
    elif m == "gas0": t.gas = 0
    elif m == "gas21000": t.gas = 21000
    elif m in ("gas_need_minus", "gas_need", "gas_need_plus"):
        t.gas = need_gas(t.calls[0][2] if t.calls else b"") + {"gas_need_minus": -1, "gas_need": 0, "gas_need_plus": 1}[m]
    elif m == "gas_cap": t.gas = 30000000
    elif m == "gas_cap_plus": t.gas = 30000001
    elif m == "gas_2p63": t.gas = 1 << 63
    elif m == "gas_u64max": t.gas = (1 << 64) - 1
    elif m == "calls0": t.calls = []
    elif m == "calls2": t.calls = t.calls + [[ALPHA, 0, transfer(NOTOKEN, 7)]]
    elif m == "calls2_gas":             # the gas of the first call alone
        t.gas = need_gas(t.calls[0][2] if t.calls else b"")
        t.calls = t.calls + [[NOTOKEN, 0, transfer(NOTOKEN, 7)]]
    elif m == "calls2_value": t.calls = t.calls + [[ALPHA, 1, transfer(NOTOKEN, 7)]]
    elif m == "create": t.calls = [[b"", 0, bytes.fromhex("6001600055")]]
    elif m == "to19": setc(t, 0, ALPHA[:19])
    elif m == "to21": setc(t, 0, ALPHA + b"\x00")
    elif m == "value1": setc(t, 1, 1)
    elif m == "value_max": setc(t, 1, (1 << 256) - 1)
    elif m == "value33": setc(t, 1, Raw(b"\xa1" + b"\x01" * 33))
    elif m in ("data0", "data4", "approve", "data_zero1000", "data_max_minus", "data_max", "data_max_plus", "data_big", "data_oversized"):
        if not t.calls:
            t.calls = [[ALPHA, 0, b""]]
        n = {"data0": 0, "data4": 4, "data_zero1000": 1000, "data_max_minus": 65535, "data_max": 65536, "data_max_plus": 65537,
             "data_big": 100000, "data_oversized": 131072, "approve": 0}[m]
        if m == "approve":
            d = bytes.fromhex("095ea7b3") + bytes(12) + NOTOKEN + (5).to_bytes(32, "big")
        elif m == "data_zero1000":
            d = bytes(1000)
        else:
            d = bytes((rng.randrange(256) if rng.randrange(4) else 0) for _ in range(n))
        t.calls[0][2] = d
        t.gas = need_gas(d) + rng.choice([0, 0, 1, 5000, -1])
        t.qable = t.qable and len(d) < 900
    elif m in ("data_floor_minus", "data_floor"):
        if not t.calls:
            t.calls = [[ALPHA, 0, b""]]
        d = bytes(1 + j % 255 for j in range(3000))   # the signing payload within af_admit's AF_PB
        t.calls[0][2] = d
        t.gas = 21000 + 10 * tokens(d) - (1 if m == "data_floor_minus" else 0)
        t.qable = False
    elif m == "to_path": setc(t, 0, PATH)
    elif m == "to_notoken": setc(t, 0, NOTOKEN)
    elif m == "to_nonce_pc": setc(t, 0, NONCE_PC)
    elif m == "to_self": setc(t, 0, b"SELF")
    elif m == "accesslist": t.al = [[ALPHA, [bytes(32), (9).to_bytes(32, "big")]]]
    elif m == "nk31": t.nk = b"\xff" * 31
    elif m == "nk33": t.nk = b"\xff" * 33
    elif m == "nk_fe": t.nk = b"\xff" * 31 + b"\xfe"
    elif m == "nk_fe_gas":
        t.nk = b"\xff" * 31 + b"\xfe"
        t.gas = need_gas(t.calls[0][2] if t.calls else b"")
        t.nonce = 0                     # a new 2D key: its creation gas, not the expiring nonce's
    elif m == "nk_proto_ok": t.nk = 0; t.nonce = 1; t.vb = 0
    elif m == "nk_proto_low": t.nk = 0; t.nonce = 0; t.vb = 0
    elif m == "nk_proto_gap": t.nk = 0; t.nonce = 5; t.vb = 0
    elif m == "nk_2d": t.nk = 1 + rng.randrange(1 << 20); t.nonce = 0; t.vb = 0
    elif m == "nonce0": t.nonce = 0
    elif m == "nonce_max": t.nonce = (1 << 64) - 1
    elif m == "nonce9": t.nonce = 1 << 64
    elif m == "vb0": t.vb = 0
    elif m == "vb_past": t.vb = ts - 1
    elif m == "vb_now": t.vb = ts
    elif m == "vb_now1": t.vb = ts + 1
    elif m == "vb299": t.vb = ts + 299
    elif m == "vb300": t.vb = ts + 300
    elif m == "vb301": t.vb = ts + 301
    elif m == "vb_max": t.vb = (1 << 64) - 1
    elif m == "va_past": t.va = ts - 1
    elif m == "va_now": t.va = ts
    elif m == "va_next": t.va = ts + 1
    elif m == "va_far": t.va = 1 << 63
    elif m == "ft_alpha": t.ftok = ALPHA
    elif m == "ft_unknown": t.ftok = UNKNOWN20
    elif m == "ft_notoken": t.ftok = NOTOKEN
    elif m == "ft_none": t.ftok = b""
    elif m == "ft19": t.ftok = PATH[:19]
    elif m == "ft21": t.ftok = PATH + b"\x00"
    elif m == "ft_zero": t.ftok = bytes(20)
    elif m == "payer": t.payer = (rng.randrange(RICH), "ok")
    elif m == "payer_zero": t.payer = (PAYER0, "ok")
    elif m == "payer_reg": t.payer = (PAYERREG, "ok")
    elif m == "payer_badpayload": t.payer = (rng.randrange(RICH), "badpayload")
    elif m == "payer_self": t.payer = (t.k, "ok")
    elif m == "auth1": t.auths = [[CHAIN, NOTOKEN, 0, 0, 1, 1]]
    elif m in ("ka", "ka_chain", "ka_badsig", "ka_expired", "ka_type3", "ka_self"):
        t.ka = m
        t.gas = t.gas + 2000000
    elif m == "ka_gas": t.ka = "ka"
    elif m.startswith("sig_"): t.sig = m[4:]
    elif m.startswith("tail_"): t.tail = m[5:]
    else:
        raise ValueError(m)
    if m.startswith(("sig_", "tail_", "nk", "nonce9", "chainmax", "mf_2p", "prio_2p64", "gas_2p63", "gas_u64max", "value33", "to19", "to21",
                     "ft19", "ft21", "calls0", "create", "vb_max", "va_far", "payer", "ka", "auth1")):
        t.qable = False
    return t


def main():
    signer_path, keyf, seed, ts, nrand, outdir = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), sys.argv[6]
    rng = random.Random(seed)
    keys = []
    for line in open(keyf):
        f = line.split()
        if f and f[0] == "K":
            keys.append((bytes.fromhex(f[1]), bytes.fromhex(f[2])))
    assert len(keys) >= 80
    signer = Signer(signer_path)
    txs = []

    def new(k, muts=()):
        to = keys[(k + 1 + rng.randrange(RICH - 1)) % RICH][1]
        t = Tx(k, to, 1 + len(txs), rng.randrange(1 << 64))
        t.vb = ts + 25
        for m in muts:
            mutate(t, m, ts, rng)
        for c in t.calls:
            if c[0] == b"SELF":
                c[0] = keys[k][1]
        txs.append(t)
        return t

    kinds = [0, 7, 19, REG[0], REG[1], REGCODE, CODE, NOACCT, RANDBAL[0]]
    # the base shape from every sender kind, twice
    for k in list(range(0, 40, 3)) + REG + [REGCODE, CODE, NOACCT] + RANDBAL:
        new(k).name.append("base")
        new(k).name.append("base")
    # every mutation alone, from several sender kinds
    for m in MUTATIONS:
        for k in kinds:
            new(k, [m])
    # balance edges: max_fee - 1, max_fee, max_fee + 1, 0 for one transaction each
    edge = []
    for j, k in enumerate(EDGE):
        t = new(k, [rng.choice(["gas_need", "gas_need_plus", "prio0", "mf_bf"])] if j % 3 else [])
        mf = -(-t.gas * t.maxfee // 10**12)
        edge.append((k, [mf - 1, mf, mf + 1, 0][j % 4]))
        t.name.append("edge%d" % (j % 4))
    # the random stream: one to four mutations at once, any sender
    pool = list(range(RICH)) * 3 + REG * 3 + [REGCODE, CODE, NOACCT] + EDGE + RANDBAL
    for _ in range(nrand):
        k = rng.choice(pool)
        nm = 0 if rng.randrange(10) < 4 else 1 + min(3, int(rng.expovariate(1.2)))
        new(k, rng.sample(MUTATIONS, nm)).name.append("rand")
    raws = build(txs, keys, ts, signer)
    # alloc lines
    w64 = lambda v: "%064x" % v
    pad = lambda a: "%064x" % int.from_bytes(a, "big")
    st = []
    for k in list(range(RICH)) + REG + [PAYERREG]:
        st.append("F %s" % keys[k][1].hex())
    for k in REG + [REGCODE, PAYERREG]:
        st.append("K %s %s" % (keys[k][1].hex(), "%064x" % (0x1111 * (k + 1))))
    st.append("A 0x%s %s 0 0xef" % (keys[REGCODE][1].hex(), w64(0)))
    st.append("M 0x%s %s 9 %s" % (PATH.hex(), pad(keys[REGCODE][1]), w64(BIG)))
    st.append("A 0x%s %s 0 0x6001600055" % (keys[CODE][1].hex(), w64(0)))
    st.append("M 0x%s %s 9 %s" % (PATH.hex(), pad(keys[CODE][1]), w64(BIG)))
    for k, v in edge:
        st.append("M 0x%s %s 9 %s" % (PATH.hex(), pad(keys[k][1]), w64(max(v, 0))))
    for k in RANDBAL:
        st.append("M 0x%s %s 9 %s" % (PATH.hex(), pad(keys[k][1]), w64(rng.choice([0, 29999, 30000, 30001, BIG]))))
    st.append("M 0x%s %s 9 %s" % (ALPHA.hex(), pad(keys[PAYER0][1]), w64(BIG)))
    with open(outdir + "/state", "w") as f:
        f.write("\n".join(st) + "\n")
    with open(outdir + "/x", "w") as f:
        for t, raw in zip(txs, raws):
            f.write("X %d 8 0x%s\n" % (t.k, raw.hex()))
    with open(outdir + "/names", "w") as f:
        for i, t in enumerate(txs):
            f.write("%d %d %s\n" % (i, t.k, "+".join(t.name) or "base"))
    # seen[replay hash]: live, stale, now, not a u64, on base-shaped ones
    q = []
    cand = [i for i, t in enumerate(txs) if t.qable and t.payer is None and t.ka is None]
    for i in rng.sample(cand, min(len(cand), 120)):
        v = rng.choice([ts + 100, ts, ts - 1, ts + 1, 1 << 64])
        q.append("Q %d %s" % (i, w64(v)))
    with open(outdir + "/q", "w") as f:
        f.write("\n".join(q) + "\n")


if __name__ == "__main__":
    main()
