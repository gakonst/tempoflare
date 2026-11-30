#!/usr/bin/env python3
# Transactions for tests/node/enc_bnd: one EIP-2718 hex line each. Fixed
# adversarial shapes first (the largest a recovery job holds, 896 bytes,
# and a few past it), then random ones.
# usage: gen.py <seed> <random count>
import random, sys

def be(v):
    out = b''
    while v:
        out = bytes([v & 255]) + out
        v >>= 8
    return out

def rs(b):                          # an RLP string
    if len(b) == 1 and b[0] < 0x80:
        return b
    if len(b) <= 55:
        return bytes([0x80 + len(b)]) + b
    n = be(len(b))
    return bytes([0xb7 + len(n)]) + n + b

def rl(items):                      # an RLP list of encoded items
    p = b''.join(items)
    if len(p) <= 55:
        return bytes([0xc0 + len(p)]) + p
    n = be(len(p))
    return bytes([0xf7 + len(n)]) + n + p

def ri(v):
    return rs(be(v))

R = random.Random(int(sys.argv[1]) if len(sys.argv) > 1 else 1)
NRAND = int(sys.argv[2]) if len(sys.argv) > 2 else 3000

def rb(n):
    return bytes(R.getrandbits(8) for _ in range(n))

def addr_tip20():
    return bytes([0x20, 0xc0]) + bytes(10) + rb(8)
FM = bytes([0xfe, 0xec]) + bytes(18)
DEX = bytes([0xde, 0xc0]) + bytes(18)
CHAN = bytes([0x4d, 0x50, 0x50]) + bytes(17)
TOK = [addr_tip20() for _ in range(3)] + [bytes([0x20, 0xc0]) + bytes(18)]

def sig65():
    return rb(64) + bytes([R.choice([27, 28, 0, 1])])

def sig_tempo():
    k = R.random()
    if k < 0.85:
        return sig65()
    return bytes([1]) + rb(128) + bytes([R.choice([0, 1])])   # P256

def word(b):
    return bytes(32 - len(b)) + b

def chan_dyn(namt, ok=True):
    sel = {1: bytes.fromhex('97fb5104'), 2: bytes.fromhex('73b57f74')}[namt]
    head = [word(rb(20)), word(rb(20)), word(rb(20)), word(rb(20)), rb(32), word(rb(20)), rb(32)]
    head += [word(rb(12)) for _ in range(namt)]
    off = 32 * (8 + namt)
    head.append(word(be(off)))
    sig = sig65()
    if not ok and R.random() < 0.5:
        sig = rb(R.choice([10, 64, 66]))
    tail = word(be(len(sig))) + sig + bytes((32 - len(sig) % 32) % 32)
    data = sel + b''.join(head) + tail
    if not ok:
        k = R.choice(['short', 'addr', 'off'])
        if k == 'short':
            data = data[:R.randrange(4, len(data))]
        elif k == 'addr':
            i = 4 + 32 * R.choice([0, 1, 2, 3, 5])
            data = data[:i] + b'\x01' + data[i + 1:]
        else:
            i = 4 + 32 * (7 + namt) + 24
            data = data[:i] + be(off + 64).rjust(8, b'\0') + data[i + 8:]
    return data

def calldata(to_kind):
    k = R.random()
    if to_kind == 'tip20':
        sel, size = R.choice([('a9059cbb', 64), ('95777d59', 96), ('940a4e45', 64), ('095ea7b3', 64), ('40c10f19', 64),
                              ('23b872dd', 96), ('929c2539', 128), ('42966c68', 32), ('deadbeef', 64)])
        tr = R.choice([0, 0, 0, 1, 31, 32, 33])
        return bytes.fromhex(sel) + rb(size + tr)
    if to_kind == 'fm':
        return bytes.fromhex(R.choice(['e7897444', 'e7897444', '12345678'])) + rb(R.choice([32, 36, 0, 64]))
    if to_kind == 'dex':
        return bytes.fromhex(R.choice(['f8856c0f', 'f0122b75', '00000000'])) + rb(R.choice([128, 127, 160]))
    if to_kind == 'chan':
        c = R.random()
        if c < 0.3:
            return chan_dyn(R.choice([1, 2]), R.random() < 0.6)
        sel, size = R.choice([('edc53b00', 192), ('dc48471e', 256), ('675402e5', 224), ('41e2c664', 224)])
        return bytes.fromhex(sel) + rb(size + R.choice([0, 0, 5, 32, 40]))
    if k < 0.3:
        return b''
    return rb(R.choice([1, 3, 4, 36, 68, 100]))

def to_addr(kind):
    return {'tip20': R.choice(TOK), 'fm': FM, 'dex': DEX, 'chan': CHAN, 'rand': rb(20), 'none': b''}[kind]

def call(kind=None):
    kind = kind or R.choice(['tip20', 'tip20', 'tip20', 'fm', 'dex', 'chan', 'rand', 'none'])
    to = to_addr(kind)
    return rl([rs(to), ri(R.choice([0, 0, 1, 1000, 2 ** 200])), rs(calldata(kind))])

def access_list(n=None, keys=None):
    n = R.choice([0, 0, 0, 1, 2]) if n is None else n
    out = []
    for _ in range(n):
        k = R.choice([0, 1, 3]) if keys is None else keys
        out.append(rl([rs(rb(20)), rl([rs(rb(32)) for _ in range(k)])]))
    return rl(out)

def topts(fields):
    # trailing(canonical) options: None as 0x80 unless trailing (omitted)
    while fields and fields[-1] is None:
        fields = fields[:-1]
    return [b'\x80' if f is None else f for f in fields]

def key_auth(limits=None, scopes=None, rules=None, extra=True):
    if limits is None:
        limits = R.choice([None, 0, 1, 3])
    if scopes is None:
        scopes = R.choice([None, None, 0, 1, 2])
    lim = None
    if limits is not None:
        items = []
        for _ in range(limits):
            per = R.choice([None, 1, 86400])
            items.append(rl(topts([rs(R.choice(TOK)), ri(R.choice([1, 10 ** 18, 2 ** 255])), None if per is None else ri(per)])))
        lim = rl(items)
    cs = None
    if scopes is not None:
        items = []
        for _ in range(scopes):
            nr = R.choice([0, 1, 3]) if rules is None else rules
            rr = [rl([rs(rb(4)), rl([rs(rb(20)) for _ in range(R.choice([0, 0, 1, 2]) if rules is None else 0)])]) for _ in range(nr)]
            items.append(rl([rs(rb(20)), rl(rr)]))
        cs = rl(items)
    expiry = witness = admin = acct = None
    if extra:
        expiry = R.choice([None, ri(R.choice([1, 2 ** 40]))])
        witness = R.choice([None, None, rs(rb(32))])
        admin = R.choice([None, None, ri(1)])
        acct = R.choice([None, None, rs(rb(20))])
    fields = [ri(R.choice([0, 4217, 42431])), ri(R.choice([0, 1, 2, 3])), rs(rb(20))]
    fields += topts([expiry, lim, cs, witness, admin, acct])
    return rl([rl(fields), rs(sig65())])

def tempo(calls=None, al=None, nkey=None, fee_token=None, fee_payer=False, auths=0, ka=None, sig=None, nonce=None):
    if calls is None:
        calls = [call() for _ in range(R.choice([0, 1, 1, 1, 2, 3, 5]))]
    if al is None:
        al = access_list()
    if nkey is None:
        nkey = R.choice(['zero', 'zero', 'max', 'max', '2d', 'sub', 'big'])
    nk = {'zero': b'', 'max': b'\xff' * 32, '2d': be(R.getrandbits(R.choice([8, 64, 160, 256])) | 1),
          'sub': b'\x5b' + rb(31), 'big': b'\xff' * 31 + b'\xfe'}[nkey]
    if fee_token is None:
        fee_token = R.choice([b'', b'', R.choice(TOK), rb(20)])
    fp = b'\x80'
    if fee_payer:
        fp = rl([ri(R.choice([0, 1])), rs(rb(32)), rs(rb(32))])
    au = rl([rl([ri(R.choice([0, 4217])), rs(rb(20)), ri(R.randrange(5)), rs(sig65())]) for _ in range(auths)])
    if ka is None:
        ka = key_auth() if R.random() < 0.25 else b''
    if sig is None:
        sig = sig_tempo()
    if nonce is None:
        nonce = R.choice([0, 1, 127, 128, 255, 256, 2 ** 32, 2 ** 64 - 1])
    vb = R.choice([0, 0, 1, 2 ** 31, 2 ** 64 - 1])
    va = R.choice([0, 0, 1, 2 ** 31])
    fields = [ri(R.choice([4217, 42431, 1, 0])), ri(R.choice([0, 1, 10 ** 9])), ri(R.choice([0, 1, 2 * 10 ** 10, 2 ** 127])),
              ri(R.choice([21000, 300000, 2 ** 40])), rl(calls), al, rs(nk), ri(nonce), ri(vb), ri(va), rs(fee_token), fp, au]
    if ka:
        fields.append(ka)
    fields.append(rs(sig))
    return b'\x76' + rl(fields)

def eip1559(ty=2, to=None, data=None, al=None):
    kind = R.choice(['tip20', 'fm', 'dex', 'chan', 'rand', 'none'])
    if to is None:
        to = to_addr(kind)
    if data is None:
        data = calldata(kind)
    if al is None:
        al = access_list()
    if ty == 2:
        f = [ri(R.choice([4217, 1])), ri(R.choice([0, 5, 300])), ri(R.choice([0, 1, 10 ** 9])), ri(R.choice([1, 2 * 10 ** 10])),
             ri(R.choice([21000, 10 ** 6])), rs(to), ri(R.choice([0, 1, 10 ** 18])), rs(data), al, ri(R.choice([0, 1])), rs(rb(32).lstrip(b'\0')), rs(rb(32).lstrip(b'\0'))]
        return b'\x02' + rl(f)
    if ty == 1:
        f = [ri(4217), ri(R.choice([0, 9])), ri(R.choice([1, 2 * 10 ** 10])), ri(21000), rs(to), ri(0), rs(data), al,
             ri(R.choice([0, 1])), rs(rb(32).lstrip(b'\0')), rs(rb(32).lstrip(b'\0'))]
        return b'\x01' + rl(f)
    # 7702: to required
    if not to:
        to = rb(20)
    auths = rl([rl([ri(4217), rs(rb(20)), ri(1), ri(R.choice([0, 1])), rs(rb(32).lstrip(b'\0')), rs(rb(32).lstrip(b'\0'))]) for _ in range(R.choice([0, 1, 2]))])
    f = [ri(4217), ri(3), ri(1), ri(2 * 10 ** 10), ri(10 ** 6), rs(to), ri(0), rs(data), al, auths,
         ri(R.choice([0, 1])), rs(rb(32).lstrip(b'\0')), rs(rb(32).lstrip(b'\0'))]
    return b'\x04' + rl(f)

def legacy(to=None, data=None):
    kind = R.choice(['tip20', 'fm', 'dex', 'chan', 'rand', 'none'])
    if to is None:
        to = to_addr(kind)
    if data is None:
        data = calldata(kind)
    v = R.choice([27, 28, 35 + 2 * 4217, 36 + 2 * 4217])
    return rl([ri(R.choice([0, 1, 300])), ri(R.choice([1, 2 * 10 ** 10])), ri(21000), rs(to), ri(R.choice([0, 10 ** 18])), rs(data),
               ri(v), rs(rb(32).lstrip(b'\0')), rs(rb(32).lstrip(b'\0'))])

def fill_calls(target, mk, nkey='max', **kw):
    # the most calls mk() makes that keep the transaction at most target bytes
    calls = []
    best = None
    while True:
        st = R.getstate()
        tx = tempo(calls=calls, al=rl([]), nkey=nkey, fee_token=kw.get('fee_token', b''), ka=kw.get('ka', b''), sig=kw.get('sig', bytes(64) + b'\x1b'), nonce=1)
        if len(tx) > target:
            return best
        best = tx
        calls = calls + [mk()]

out = []
EMPTY = rl([b'\x80', b'\x80', b'\x80'])
# the densest: empty calls up to 896 bytes, on every nonce kind, with and
# without a fee token
for nk in ['max', 'zero', '2d', 'big']:
    for ft in [b'', TOK[0]]:
        for tgt in [896, 895, 894, 893]:
            out.append(fill_calls(tgt, lambda: EMPTY, nkey=nk, fee_token=ft))
# TIP-20 transfers (every call to one token: the fee token is inferred)
for nk in ['max', 'zero', '2d']:
    for ft in [b'', TOK[1]]:
        out.append(fill_calls(896, lambda: rl([rs(TOK[0]), b'\x80', rs(bytes.fromhex('a9059cbb') + rb(64))]), nkey=nk, fee_token=ft))
        out.append(fill_calls(896, lambda: rl([rs(TOK[0]), b'\x80', rs(bytes.fromhex('95777d59') + rb(96))]), nkey=nk, fee_token=ft))
        out.append(fill_calls(896, lambda: call('tip20'), nkey=nk, fee_token=ft))
        out.append(fill_calls(896, lambda: call(), nkey=nk, fee_token=ft))
# access lists filling the job
for keys in [0, 1, 5, 20]:
    for nk in ['max', '2d']:
        n = 1
        while True:
            tx = tempo(calls=[call('tip20')], al=access_list(n, keys), nkey=nk, ka=b'')
            if len(tx) > 896:
                break
            out.append(tx)
            n += 1
# key authorizations: token limits, and call scopes of up to 86 selector rules
for nl in [0, 1, 5, 12]:
    out.append(tempo(calls=[call('tip20')], al=rl([]), nkey='max', ka=key_auth(limits=nl, scopes=None)))
XFER = lambda: rl([rs(TOK[0]), b'\x80', rs(bytes.fromhex('a9059cbb') + rb(64))])
for nr in [0, 1, 10, 40, 60, 80, 86, 87, 90]:
    for nk in ['max', '2d', 'zero']:
        for cl in [[EMPTY], [XFER()]]:
            st = R.getstate()
            tx = tempo(calls=cl, al=rl([]), nkey=nk, fee_token=b'', ka=key_auth(limits=None, scopes=1, rules=nr, extra=False), sig=sig65(), nonce=1)
            out.append(tx)
# token limits and as many selector rules as fit in a job
for nl in [1, 2, 4]:
    for nk in ['max', 'zero']:
        nr = 0
        best = None
        while True:
            st = R.getstate()
            tx = tempo(calls=[EMPTY], al=rl([]), nkey=nk, fee_token=b'', ka=key_auth(limits=nl, scopes=1, rules=nr, extra=False), sig=sig65(), nonce=1)
            if len(tx) > 896:
                break
            best = tx
            nr += 1
        out.append(best)
# channel settles and closes (calldata of 420 and 452 bytes)
for _ in range(40):
    out.append(tempo(calls=[rl([rs(CHAN), b'\x80', rs(chan_dyn(R.choice([1, 2]), R.random() < 0.7))]) for _ in range(R.choice([1, 2]))],
                     al=rl([]), ka=b''))
# fee payers, authorization lists, subblock nonces
for _ in range(30):
    out.append(tempo(fee_payer=True))
    out.append(tempo(auths=R.choice([1, 2])))
    out.append(tempo(nkey='sub'))
# EIP-1559, 2930, 7702 and legacy at the largest
for ty in [2, 1, 4]:
    for tgt in [896, 600]:
        d = b''
        while True:
            tx = eip1559(ty, to=TOK[0], data=bytes.fromhex('a9059cbb') + d, al=rl([]))
            if len(tx) > tgt:
                break
            best = tx
            d = d + b'\x01'
        out.append(best)
for tgt in [896, 500]:
    d = b''
    while True:
        tx = legacy(to=TOK[0], data=bytes.fromhex('a9059cbb') + d)
        if len(tx) > tgt:
            break
        best = tx
        d = d + b'\x01'
    out.append(best)
# past a job: 897 bytes and more (the general check refuses them too)
out.append(fill_calls(897, lambda: EMPTY))
out.append(fill_calls(1500, lambda: EMPTY))
out.append(fill_calls(4000, lambda: call('tip20')))
out.append(legacy(data=rb(2000)))
out.append(eip1559(2, data=rb(1200)))
# random ones
for _ in range(NRAND):
    k = R.random()
    if k < 0.6:
        tx = tempo()
    elif k < 0.75:
        tx = eip1559(2)
    elif k < 0.82:
        tx = eip1559(1)
    elif k < 0.88:
        tx = eip1559(4)
    else:
        tx = legacy()
    out.append(tx)
for tx in out:
    if tx:
        print(tx.hex())
