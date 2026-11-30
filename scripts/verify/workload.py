#!/usr/bin/env python3
# Helpers for scripts/verify/workload.sh (read its header): one fixed,
# pre-signed TIP-20 transfer workload replayed into any node, and the checks
# that every node included the same transactions and reached the same
# account state. Runs under uv (workload.sh): eth-account (rlp, keccak,
# secp256k1).
#   workload.py spec OUT CHAIN_ID A0 A1 TOKENS ABI      the fixed spec (protocol nonces)
#   workload.py spec-exp OUT PRESET CHAIN_ID A0 A1 TOKENS ABI   tempo's tip20 preset (expiring)
#   workload.py scan FILE OUTDIR [RECOVER_EVERY]        hashes, senders, recipients, expected deltas
#   workload.py chain URL OUTDIR [FROM]                 every block's txs and receipts over RPC
#   workload.py state URL OUTDIR ADDRS_FILE TOKENS      nonce and token balances per address
#   workload.py compare SCANDIR CHAINDIR...             same tx set? same end state?
#   workload.py fund URL ADDRS_FILE AMOUNT TOKENS MIN [OUT]   txgen fund without the node's faucet
import collections, json, os, sys, hashlib, urllib.request, concurrent.futures as cf

import rlp
from eth_hash.auto import keccak
from eth_keys import keys as ekeys

TT = 0x76
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
TRANSFER = bytes.fromhex("a9059cbb")


def die(m):
    print("workload.py: " + m, file=sys.stderr)
    sys.exit(1)


def b2i(b):
    return int.from_bytes(b, "big") if b else 0


def i2b(i):
    return i.to_bytes((i.bit_length() + 7) // 8, "big") if i else b""


def hx(b):
    return "0x" + b.hex()


# Tempo transactions (type 0x76; tempo crates/primitives tempo_transaction.rs):
# chain_id, max_priority_fee, max_fee, gas_limit, calls [[to, value, input]],
# access_list, nonce_key, nonce, valid_before, valid_after, fee_token,
# fee_payer_signature, authorization_list, [key_authorization], signature
def decode(raw):
    if raw[0] != TT:
        die("not a Tempo transaction (type 0x%02x)" % raw[0])
    return rlp.decode(raw[1:])


def encode(items):
    return bytes([TT]) + rlp.encode(items)


def sighash(items):
    # encode_for_signing: the fields without the signature (no fee payer here)
    f = list(items[:-1])
    if f[11] != b"":
        die("sponsored transactions are not supported")
    return keccak(bytes([TT]) + rlp.encode(f))


def recover(items):
    sig = items[-1]
    if len(sig) != 65:
        return None
    r, s, v = b2i(sig[:32]), b2i(sig[32:64]), sig[64]
    v = v - 27 if v >= 27 else v
    try:
        pk = ekeys.Signature(vrs=(v, r, s)).recover_public_key_from_msg_hash(sighash(items))
    except Exception:
        return None
    return pk.to_checksum_address().lower()


def sign(items, key):
    sg = key.sign_msg_hash(sighash(items))
    items = list(items)
    items[-1] = sg.r.to_bytes(32, "big") + sg.s.to_bytes(32, "big") + bytes([27 + sg.v])
    return items


def tx_fields(raw):
    it = decode(raw)
    out = {"nonce_key": b2i(it[6]), "nonce": b2i(it[7]), "gas": b2i(it[3]), "max_fee": b2i(it[2]),
           "chain_id": b2i(it[0]), "fee_token": hx(it[10]) if it[10] else None, "calls": []}
    for c in it[4]:
        to, val, inp = c[0], b2i(c[1]), c[2]
        d = {"to": hx(to), "value": val}
        if inp[:4] == TRANSFER and len(inp) == 68:
            d["recipient"] = hx(inp[16:36])
            d["amount"] = b2i(inp[36:68])
        out["calls"].append(d)
    return it, out


def rpc(url, method, params, timeout=60):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    err = ""
    for _ in range(5):
        try:
            req = urllib.request.Request(url, body, {"content-type": "application/json"})
            r = json.load(urllib.request.urlopen(req, timeout=timeout))
            if "error" in r:
                return None, r["error"]
            return r.get("result"), None
        except Exception as e:  # a busy node: retry
            err = str(e)
    return None, {"message": "transport: " + err}


def must(url, method, params):
    r, e = rpc(url, method, params)
    if e is not None:
        die("%s %s: %s" % (method, json.dumps(params)[:200], e))
    return r


def cmd_spec(out, chain_id, a0, a1, tokens, abi):
    toks = json.dumps(tokens.split(","))
    s = """# scripts/verify/workload.sh's fixed workload: tempo's contrib/bench/txgen
# presets/tip20.yml (tempo/v1.19.0) with protocol nonces (nonce key 0, one
# lane per sender) instead of expiring ones, so the signed file stays valid
# whenever it is replayed (no valid_before).
chain_id: %s

gas:
  max_fee_per_gas: 100000000000
  max_priority_fee_per_gas: 100000000000

accounts:
  users:
    mnemonic: "test test test test test test test test test test test junk"
    range:
      - %s
      - %s

artifacts:
  ERC20: %s

templates:
  tip20_transfer:
    type: tempo
    from:
      pool: users
      select: random
    gas_limit: 300000
    max_fee_per_gas: 100000000000
    max_priority_fee_per_gas: 100000000000
    fee_token: "0x20c0000000000000000000000000000000000000"
    call:
      to:
        choice: %s
      abi: ERC20
      function: transfer
      args:
        - pool:
            pool: users
            select: random
        - 1

mix:
  - template: tip20_transfer
    weight: 100
""" % (chain_id, a0, a1, abi, toks)
    open(out, "w").write(s)


def cmd_spec_exp(out, preset, chain_id, a0, a1, tokens, abi):
    # tempo's tip20 preset as it is (expiring nonces, valid_for_secs 10), its
    # pipeline variables filled in: generated with --defer-signing, so bench
    # send signs each transaction (valid_before = send time + 10 s) as it sends
    t = open(preset).read()
    t = t.replace("${TXGEN_ACCOUNTS}", str(a1)).replace("${TXGEN_TIP20_TOKENS}", json.dumps(tokens.split(",")))
    lines = []
    for l in t.splitlines():
        if l.startswith("chain_id:"):
            l = "chain_id: %s" % chain_id
        if l.strip().startswith("ERC20:"):
            l = "  ERC20: %s" % abi
        lines.append(l)
    t = "\n".join(lines) + "\n"
    # the users range starts at a0
    t = t.replace("range:\n      - 0\n", "range:\n      - %s\n" % a0, 1)
    open(out, "w").write("# scripts/verify/workload.sh EXP=1: tempo v1.19.0 presets/tip20.yml\n" + t)


def addr_words(inp):
    # the call's arguments that look like addresses: 32-byte words with 12
    # zero bytes and a 20-byte value too large to be an amount
    out = []
    for i in range(4, len(inp) - 31, 32):
        w = inp[i:i + 32]
        if w[:12] == bytes(12) and b2i(w[12:]) >> 140:
            out.append(hx(w[12:]))
    return out


def cmd_scan(path, od, recover_every=0):
    # WL_TOUCH_EVERY=K: of the addresses a deferred-signing file's calls name
    # (recipients), keep 1 in K (address mod K == 0) in touched; senders and
    # called contracts always
    every = int(os.environ.get("WL_TOUCH_EVERY", "1") or 1)
    os.makedirs(od, exist_ok=True)
    h = hashlib.sha256()
    hashes, touched, delta, nonces = [], set(), {}, {}
    n = 0; bad = 0
    with open(path, "rb") as f:
        for line in f:
            h.update(line)
            d = json.loads(line)
            if d.get("phase", "workload") != "workload":
                continue
            snd = d["sender"].lower()
            if d.get("late_sign"):
                # a deferred-signing record: identity (sender, nonce key, nonce)
                q = d["late_sign"]["payload"]["request"]
                fl = {"nonce": int(q["nonce"], 16), "calls": []}
                for c in q["calls"]:
                    inp = bytes.fromhex((c.get("input") or c.get("data") or "0x")[2:])
                    cc = {"to": c["to"]}
                    if c.get("to"):
                        touched.add(c["to"].lower())
                    for a in addr_words(inp):
                        if every == 1 or int(a, 16) % every == 0:
                            touched.add(a.lower())
                    if inp[:4] == TRANSFER and len(inp) == 68 and (every == 1 or int(hx(inp[16:36]), 16) % every == 0):
                        cc["recipient"] = hx(inp[16:36]); cc["amount"] = b2i(inp[36:68])
                    fl["calls"].append(cc)
                hashes.append("%s %d %d" % (snd, int(q.get("nonceKey") or "0x0", 16), fl["nonce"]))
            else:
                raw = bytes.fromhex(d["raw"][2:])
                it, fl = tx_fields(raw)
                if recover_every and n % recover_every == 0 and recover(it) != snd:
                    bad += 1
                hashes.append(hx(keccak(raw)))
            nonces.setdefault(snd, []).append(fl["nonce"])
            touched.add(snd)
            for c in fl["calls"]:
                if "recipient" in c:
                    r = c["recipient"].lower(); t = c["to"].lower(); a = c["amount"]
                    touched.add(r)
                    delta[(t, snd)] = delta.get((t, snd), 0) - a
                    delta[(t, r)] = delta.get((t, r), 0) + a
            n += 1
    if bad:
        die("%d sampled transactions do not recover to their sender field" % bad)
    hashes.sort()
    hs = "\n".join(hashes) + "\n"
    open(os.path.join(od, "hashes"), "w").write(hs)
    open(os.path.join(od, "touched"), "w").write("\n".join(sorted(touched)) + "\n")
    gaps = 0
    for s, l in nonces.items():
        l.sort()
        if l != list(range(l[0], l[0] + len(l))):
            gaps += 1
    meta = {"file": os.path.abspath(path), "sha256": h.hexdigest(), "txs": n, "senders": len(nonces), "touch_every": every,
            "touched": len(touched), "nonce_lanes_with_gaps": gaps,
            "hash_set_sha256": hashlib.sha256(hs.encode()).hexdigest()}
    json.dump({"meta": meta, "sender_txs": {s: [l[0], len(l)] for s, l in nonces.items()},
               "delta": {"%s %s" % k: v for k, v in delta.items() if v}},
              open(os.path.join(od, "expected.json"), "w"))
    json.dump(meta, open(os.path.join(od, "meta.json"), "w"), indent=1)
    print(json.dumps(meta))


def cmd_chain(url, od, frm=1, full=False):
    os.makedirs(od, exist_ok=True)
    ids = []; hid = {}
    head = int(must(url, "eth_blockNumber", []), 16)

    def one(n):
        b = must(url, "eth_getBlockByNumber", [hex(n), full])
        if full:
            for t in b.get("transactions") or []:
                i = "%s %d %d" % ((t.get("from") or "?").lower(), int(t.get("nonceKey") or "0x0", 16), int(t.get("nonce") or "0x0", 16))
                ids.append(i); hid[t["hash"]] = i
            b["transactions"] = [t["hash"] for t in b.get("transactions") or []]
        rc, e = rpc(url, "eth_getBlockReceipts", [hex(n)])
        return n, b, rc

    blocks, txs = [], []
    with cf.ThreadPoolExecutor(32) as ex:
        for n, b, rc in ex.map(one, range(frm, head + 1)):
            th = b.get("transactions") or []
            blocks.append("%d %s %s %s %s %d %d %d %d" % (
                n, b["hash"], b.get("stateRoot"), b.get("receiptsRoot"), (b.get("miner") or "").lower(),
                len(th), int(b.get("gasUsed", "0x0"), 16), int(b.get("baseFeePerGas") or "0x0", 16),
                int(b.get("timestamp", "0x0"), 16)))
            rmap = {r["transactionHash"]: r for r in (rc or [])}
            for t in th:
                r = rmap.get(t)
                if r is None:
                    r = rpc(url, "eth_getTransactionReceipt", [t])[0] or {}
                txs.append("%s %d %s %d %s %d" % (
                    t, n, int(r.get("status", "0x9"), 16), int(r.get("gasUsed", "0x0"), 16),
                    (r.get("from") or "?").lower(), int(r.get("effectiveGasPrice") or "0x0", 16)))
    open(os.path.join(od, "blocks"), "w").write("\n".join(blocks) + "\n")
    open(os.path.join(od, "txs"), "w").write("\n".join(txs) + "\n")
    if full:
        open(os.path.join(od, "ids"), "w").write("\n".join(sorted(ids)) + "\n")
        # per id: block, receipt status, gas used (the txs file's, by id)
        open(os.path.join(od, "idtxs"), "w").write("\n".join(sorted(
            "%s %s %s %s" % (hid.get(f[0], "? ? ?"), f[1], f[2], f[3]) for f in (l.split() for l in txs))) + "\n")
    print(json.dumps({"head": head, "blocks": len(blocks), "txs": len(txs)}))


def cmd_state(url, od, addrs_file, tokens, tag="latest"):
    os.makedirs(od, exist_ok=True)
    addrs = [a.strip().lower() for a in open(addrs_file) if a.strip()]
    toks = tokens.split(",")

    def one(a):
        row = [a]
        n, e = rpc(url, "eth_getTransactionCount", [a, tag])
        row.append(str(int(n, 16)) if e is None else "ERR")
        for t in toks:
            r, e = rpc(url, "eth_call", [{"to": t, "data": "0x70a08231" + "0" * 24 + a[2:]}, tag])
            row.append(str(int(r, 16)) if e is None and r and r != "0x" else "ERR")
        return " ".join(row)

    with cf.ThreadPoolExecutor(32) as ex:
        rows = list(ex.map(one, addrs))
    open(os.path.join(od, "state"), "w").write("\n".join(rows) + "\n")
    print(json.dumps({"addresses": len(rows), "errors": sum(r.count("ERR") for r in rows)}))


def cmd_fund(url, addrs_file, amount, tokens, minimum, out=None):
    # txgen fund's work without the node's faucet (tempo_fundAddress): every
    # address of ADDRS_FILE holding less than MINIMUM pathUSD gets one Tempo
    # transaction from the dev genesis issuer (txgen's mnemonic index 0, the
    # key load.sh gives the Rust node's --faucet.private-key) minting AMOUNT
    # of each token to it, as the Rust faucet's transaction does, but one
    # transaction per token (a 4-call transaction is over xe's 512-byte
    # proposal limit, docs/engine/xe_intake.md) (expiring
    # nonce: nonce key 2^256-1, nonce 0, valid before now + 25 s, so the
    # issuer's protocol nonce, which setup reads, is untouched), in address
    # order: every node gets the same funding calls.
    import time
    from eth_account import Account
    Account.enable_unaudited_hdwallet_features()
    a = Account.from_mnemonic("test test test test test test test test test test test junk", account_path="m/44'/60'/0'/0/0")
    key = ekeys.PrivateKey(bytes(a.key)); frm = key.public_key.to_checksum_address().lower()
    toks = [bytes.fromhex(x[2:]) for x in tokens.split(",")]
    amount = int(amount); minimum = int(minimum)
    addrs = sorted(set(x.strip().lower() for x in open(addrs_file).read().split() if x.strip().startswith("0x")))

    def bal(x):
        r, e = rpc(url, "eth_call", [{"to": "0x" + toks[0].hex(), "data": "0x70a08231" + "0" * 24 + x[2:]}, "latest"])
        return int(r, 16) if e is None and r and r != "0x" else -1
    with cf.ThreadPoolExecutor(32) as ex:
        bals = list(ex.map(bal, addrs))
    short = [x for x, b in zip(addrs, bals) if b < minimum]
    cid = int(must(url, "eth_chainId", []), 16)
    base = int(must(url, "eth_getBlockByNumber", ["latest", False]).get("baseFeePerGas") or "0x0", 16)
    n0 = 0
    sent = []
    for k, (x, t_) in enumerate((x, t_) for x in short for t_ in toks):
        calls = [[t_, b"", bytes.fromhex("40c10f19") + bytes(12) + bytes.fromhex(x[2:]) + amount.to_bytes(32, "big")]]
        items = [i2b(cid), i2b(1), i2b(2 * base + 1), i2b(313256), calls, [], i2b(2 ** 256 - 1), b"",
                 i2b(int(time.time()) + 25), b"", toks[0], b"", [], b""]
        items = sign(items, key)
        r, e = rpc(url, "eth_sendRawTransaction", ["0x" + encode(items).hex()])
        if e is not None:
            die("fund: %s: %s" % (x, e))
        sent.append(r)
    t0 = time.time()
    still = short
    while still and time.time() - t0 < 120:
        time.sleep(0.5)
        with cf.ThreadPoolExecutor(32) as ex:
            still = [x for x, b in zip(still, ex.map(bal, still)) if b < minimum]
    rep_ = {"from": frm, "addresses": len(addrs), "funded": len(short), "txs": len(sent), "base_fee": base,
            "still_short": len(still), "secs": round(time.time() - t0, 1)}
    if out:
        json.dump(rep_, open(out, "w"))
    print(json.dumps(rep_))
    if still:
        die("fund: %d addresses still short, e.g. %s" % (len(still), still[:3]))


def load_state(p):
    d = {}
    for l in open(p):
        f = l.split()
        if f:
            d[f[0]] = f[1:]
    return d


def cmd_compare(scan, dirs):
    # by id (deferred signing): a multiset, since public-mix's zone and vault
    # templates are expiring with nonce 0, so identical calls by one sender
    # share (sender, nonce key, nonce) and differ only in valid_before
    expc = collections.Counter(l.strip() for l in open(os.path.join(scan, "hashes")) if l.strip())
    exp = set(expc)
    by_id = bool(exp) and " " in next(iter(exp))
    rep = {"expected_txs": sum(expc.values()), "expected_distinct": len(exp), "key": "sender nonce_key nonce (multiset)" if by_id else "tx hash", "chains": {}}
    states = {}
    for d in dirs:
        name = os.path.basename(os.path.normpath(d))
        got, failed, dup = {}, 0, 0
        for l in open(os.path.join(d, "txs")):
            f = l.split()
            if not f:
                continue
            dup += f[0] in got
            got[f[0]] = f
            failed += f[2] != "1"
        gs = set(got)
        if by_id:
            idc = collections.Counter(l.strip() for l in open(os.path.join(d, "ids")) if l.strip())
            # duplicates: copies past the file's own count of that id
            dup = sum(max(0, v - max(1, expc.get(k, 0))) for k, v in idc.items())
            miss = sorted((expc - idc).elements()); extra = sorted((idc - expc).elements())
            gs = idc
        else:
            miss = sorted(exp - gs); extra = sorted(gs - exp)
        rep["chains"][name] = {"included": sum(gs.values()) if by_id else len(gs), "duplicates": dup, "failed_status": failed,
                               "missing": len(miss), "extra": len(extra),
                               "missing_sample": miss[:10], "extra_sample": extra[:10],
                               "gas_used_total": sum(int(g[3]) for g in got.values() if by_id or g[0] in exp),
                               "miners": sorted(set(l.split()[4] for l in open(os.path.join(d, "blocks")) if l.split()))}
        open(os.path.join(d, "missing"), "w").write("\n".join(miss) + "\n")
        open(os.path.join(d, "extra"), "w").write("\n".join(extra) + "\n")
        sp = os.path.join(d, "state")
        if os.path.exists(sp):
            states[name] = load_state(sp)
    # per transaction: the same status and gas used on every chain as on the first
    gots = {}
    for d in dirs:
        g = {}
        for l in open(os.path.join(d, "txs")):
            f = l.split()
            if f:
                g[f[0]] = (f[2], f[3])
        gots[os.path.basename(os.path.normpath(d))] = g
    if by_id:
        # per (sender, nonce key, nonce) of the file: the same status and gas
        gots = {}
        for d in dirs:
            g = {}
            p = os.path.join(d, "idtxs")
            if os.path.exists(p):
                for l in open(p):
                    f = l.split()
                    if len(f) == 6 and " ".join(f[:3]) in exp:
                        g.setdefault(" ".join(f[:3]), []).append((f[4], f[5]))
            gots[os.path.basename(os.path.normpath(d))] = {k: tuple(sorted(v)) for k, v in g.items()}
        # every chain's whole id set (funding and setup too) against the first
        allids = {os.path.basename(os.path.normpath(d)): collections.Counter(l.strip() for l in open(os.path.join(d, "ids")) if l.strip()) for d in dirs}
        an = list(allids)
        for b in an[1:]:
            a = an[0]
            oa = sorted((allids[a] - allids[b]).elements()); ob = sorted((allids[b] - allids[a]).elements())
            rep["chain_ids_%s_vs_%s" % (a, b)] = {"a": sum(allids[a].values()), "b": sum(allids[b].values()), "only_a": len(oa),
                                                  "only_b": len(ob), "only_a_sample": oa[:10], "only_b_sample": ob[:10]}
    # a recorded fixture preset (workload.sh record): each run's setup pass
    # output and prepared spec against the recording's
    out = os.path.normpath(scan)[:-len(".scan")] if os.path.normpath(scan).endswith(".scan") else None
    if out and os.path.exists(out + ".setup"):
        def sha(p):
            return hashlib.sha256(open(p, "rb").read()).hexdigest() if os.path.exists(p) else None

        def spec_norm(p):
            if not os.path.exists(p):
                return None
            # without the include (the run's own load directory; plain or folded onto the next line)
            ls = open(p).readlines(); keep = []; skip = False
            for l in ls:
                if skip:
                    skip = False; continue
                if l.startswith("include:"):
                    skip = l.rstrip().endswith((">-", ">", "|", "|-", "include:")); continue
                keep.append(l)
            t = "".join(keep)
            return hashlib.sha256(t.encode()).hexdigest()
        rec = {"setup_sha256": sha(out + ".setup"), "spec": spec_norm(out + ".spec.orig")}
        for d in dirs:
            name = os.path.basename(os.path.normpath(d))
            rep["setup_" + name] = {"setup_same": sha(os.path.join(d, "setup.ndjson")) == rec["setup_sha256"],
                                    "spec_same": spec_norm(os.path.join(d, "spec.yml")) == rec["spec"]}
    gn = list(gots)
    for b in gn[1:]:
        a = gn[0]
        diff = [[h, v, gots[b].get(h)] for h, v in gots[a].items() if h in gots[b] and gots[b][h] != v]
        rep["tx_diff_%s_vs_%s" % (a, b)] = {"common": len(set(gots[a]) & set(gots[b])), "differ": len(diff), "sample": diff[:10]}
    names = list(states)
    for b in names[1:]:
        a = names[0]
        diffs = [[k, v, states[b].get(k)] for k, v in states[a].items() if states[b].get(k) != v]
        rep["state_diff_%s_vs_%s" % (a, b)] = {"addresses": len(states[a]), "differ": len(diffs), "sample": diffs[:30]}
    print(json.dumps(rep, indent=1))


def main():
    a = sys.argv[1:]
    if not a:
        die("usage: spec|scan|chain|state|compare")
    c = a[0]
    if c == "spec":
        cmd_spec(*a[1:7])
    elif c == "scan":
        cmd_scan(a[1], a[2], int(a[3]) if len(a) > 3 else 0)
    elif c == "spec-exp":
        cmd_spec_exp(*a[1:8])
    elif c == "chain":
        cmd_chain(a[1], a[2], int(a[3]) if len(a) > 3 else 1, len(a) > 4 and a[4] == "full")
    elif c == "state":
        cmd_state(a[1], a[2], a[3], a[4], a[5] if len(a) > 5 else "latest")
    elif c == "fund":
        cmd_fund(*a[1:7])
    elif c == "compare":
        cmd_compare(a[1], a[2:])
    else:
        die("unknown command " + c)


if __name__ == "__main__":
    main()
