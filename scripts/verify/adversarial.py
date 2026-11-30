#!/usr/bin/env python3
# adversarial.py: send malformed or invalid Tempo transactions (type 0x76) to
# a running node's JSON-RPC and record, for each, the RPC answer and whether
# a block included it (and its receipt status), so tempolang's nodes and Rust
# tempo can be compared on the same cases. scripts/verify/workload.sh runs it
# (WL_ADV=1) on a node load.sh started, before the node stops.
#   adversarial.py URL OUTDIR [CHAIN_ID]
#   adversarial.py early URL OUTDIR SECS   chain id 0 transfers from the moment the RPC answers
# Senders are mnemonic accounts (txgen's "test ... junk") 9000..9099 (funded
# bloat holders that the workload never uses) and 20000.. (no balance).
import json, os, sys, time, urllib.request
import rlp

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from workload import encode, decode, sighash, recover, sign, i2b, b2i, rpc, keccak, SECP_N, TT  # noqa: E402
from eth_account import Account  # noqa: E402
from eth_keys import keys as ekeys  # noqa: E402

MN = "test test test test test test test test test test test junk"
PATHUSD = bytes.fromhex("20c0000000000000000000000000000000000000")
TOK1 = bytes.fromhex("20c0000000000000000000000000000000000001")
GWEI = 10 ** 9
U256MAX = 2 ** 256 - 1
Account.enable_unaudited_hdwallet_features()
_keys = {}


def key(i):
    if i not in _keys:
        a = Account.from_mnemonic(MN, account_path="m/44'/60'/0'/0/%d" % i)
        _keys[i] = ekeys.PrivateKey(bytes(a.key))
    return _keys[i]


def addr(i):
    return key(i).public_key.to_checksum_address().lower()


def transfer(to, amount):
    return bytes.fromhex("a9059cbb") + bytes(12) + bytes.fromhex(to[2:]) + amount.to_bytes(32, "big")


def build(i, nonce=0, chain_id=1337, gas=300000, max_fee=100 * GWEI, prio=100 * GWEI, token=PATHUSD,
          to=None, amount=1, nonce_key=0, valid_before=None, valid_after=None, fee_token=PATHUSD):
    to = to or addr(9099)
    items = [i2b(chain_id), i2b(prio), i2b(max_fee), i2b(gas), [[token, b"", transfer(to, amount)]], [],
             i2b(nonce_key), i2b(nonce), i2b(valid_before or 0), i2b(valid_after or 0), fee_token, b"", [], b""]
    return sign(items, key(i))


def raw(items):
    return "0x" + encode(items).hex()


def txhash(items):
    return "0x" + keccak(encode(items)).hex()


def send(url, items):
    r, e = rpc(url, "eth_sendRawTransaction", [raw(items)], timeout=20)
    return {"accepted": e is None, "rpc": r if e is None else e}


def head(url):
    r, _ = rpc(url, "eth_blockNumber", [])
    return int(r, 16) if r else -1


def wait_blocks(url, n, cap=30):
    h0 = head(url); t = time.time()
    while head(url) < h0 + n and time.time() - t < cap:
        time.sleep(0.2)


def receipt(url, h):
    r, e = rpc(url, "eth_getTransactionReceipt", [h])
    if not r:
        return None
    return {"block": int(r["blockNumber"], 16), "status": int(r.get("status", "0x9"), 16),
            "from": (r.get("from") or "").lower(), "gasUsed": int(r.get("gasUsed", "0x0"), 16)}


def nonce(url, a):
    r, _ = rpc(url, "eth_getTransactionCount", [a, "latest"])
    return int(r, 16) if r else None


def bal(url, token, a):
    r, _ = rpc(url, "eth_call", [{"to": "0x" + token.hex(), "data": "0x70a08231" + "0" * 24 + a[2:]}, "latest"])
    return int(r, 16) if r and r != "0x" else None


# ---- edge cases that must execute exactly as the reference does (step 3)
TOK2 = bytes.fromhex("20c0000000000000000000000000000000000002")
MEMO_SEL = keccak(b"transferWithMemo(address,uint256,bytes32)")[:4]


def sign_sponsored(items, sender_i, payer_i):
    # tempo_transaction.rs: the sender signs the fields with the fee token
    # left out and a 0x00 placeholder for the fee payer signature; the fee
    # payer signs 0x78 || rlp(fields with the sender's address in that place,
    # fee token kept) and its signature goes in as a [v, r, s] list
    f = list(items[:-1])
    fs = list(f); fs[10] = b""; fs[11] = b"\x00"
    sg = key(sender_i).sign_msg_hash(keccak(bytes([TT]) + rlp.encode(fs)))
    fp = list(f); fp[11] = bytes.fromhex(addr(sender_i)[2:])
    pg = key(payer_i).sign_msg_hash(keccak(bytes([0x78]) + rlp.encode(fp)))
    f[11] = [i2b(pg.v), i2b(pg.r), i2b(pg.s)]
    return f + [sg.r.to_bytes(32, "big") + sg.s.to_bytes(32, "big") + bytes([27 + sg.v])]


def raw_items(i, nonce=0, chain_id=1337, calls=None, nonce_key=0, valid_before=None, valid_after=None, fee_token=PATHUSD,
              max_fee=100 * GWEI, prio=100 * GWEI, gas=300000):
    return [i2b(chain_id), i2b(prio), i2b(max_fee), i2b(gas), calls, [], i2b(nonce_key), i2b(nonce),
            i2b(valid_before or 0), i2b(valid_after or 0), fee_token, b"", [], b""]


def edge_cases(cid, now):
    to = addr(9099)
    tr = lambda tok, amt=1: [tok, b"", transfer(to, amt)]
    memo = [PATHUSD, b"", MEMO_SEL + bytes(12) + bytes.fromhex(to[2:]) + (1).to_bytes(32, "big") + bytes(range(32))]
    E = []
    def e(name, i, items, payer=None):
        E.append((name, i, payer, sign_sponsored(items, i, payer) if payer else sign(items, key(i))))
    e("edge_token2_transfer", 9100, raw_items(9100, chain_id=cid, calls=[tr(TOK2)]))
    e("edge_fee_token_alpha", 9101, raw_items(9101, chain_id=cid, calls=[tr(PATHUSD)], fee_token=TOK1))
    e("edge_fee_token_token2", 9102, raw_items(9102, chain_id=cid, calls=[tr(PATHUSD)], fee_token=TOK2))
    e("edge_fee_token_none", 9103, raw_items(9103, chain_id=cid, calls=[tr(PATHUSD)], fee_token=b""))
    e("edge_transfer_with_memo", 9104, raw_items(9104, chain_id=cid, calls=[memo]))
    e("edge_2d_nonce_key_5", 9105, raw_items(9105, chain_id=cid, calls=[tr(PATHUSD)], nonce_key=5))
    e("edge_valid_after_past_protocol", 9106, raw_items(9106, chain_id=cid, calls=[tr(PATHUSD)], valid_after=now - 100))
    e("edge_valid_after_past_expiring", 9107, raw_items(9107, chain_id=cid, calls=[tr(PATHUSD)], nonce_key=U256MAX, nonce=5151, valid_before=now + 20, valid_after=now - 100))
    e("edge_two_calls", 9108, raw_items(9108, chain_id=cid, calls=[tr(PATHUSD), tr(TOK2, 2)]))
    e("edge_call_value_nonzero", 9109, raw_items(9109, chain_id=cid, calls=[[PATHUSD, i2b(1), transfer(to, 1)]]))
    e("edge_sponsored_pathusd", 9110, raw_items(9110, chain_id=cid, calls=[tr(PATHUSD)]), payer=9111)
    e("edge_sponsored_alpha_fee", 9112, raw_items(9112, chain_id=cid, calls=[tr(PATHUSD)], fee_token=TOK1), payer=9113)
    e("edge_sponsored_unfunded_payer", 9114, raw_items(9114, chain_id=cid, calls=[tr(PATHUSD)]), payer=20014)
    e("edge_expiring_fee_alpha", 9115, raw_items(9115, chain_id=cid, calls=[tr(PATHUSD)], nonce_key=U256MAX, nonce=6161, valid_before=now + 20, fee_token=TOK1))
    e("edge_expiring_token3", 9116, raw_items(9116, chain_id=cid, calls=[tr(bytes.fromhex("20c0000000000000000000000000000000000003"))], nonce_key=U256MAX, nonce=7171, valid_before=now + 20))
    e("edge_transfer_to_zero", 9117, [*raw_items(9117, chain_id=cid, calls=[[PATHUSD, b"", transfer("0x" + "00" * 20, 1)]])])
    e("edge_prio_below_max", 9118, raw_items(9118, chain_id=cid, calls=[tr(PATHUSD)], max_fee=100 * GWEI, prio=1))
    e("edge_gas_exact_low", 9119, raw_items(9119, chain_id=cid, calls=[tr(PATHUSD)], gas=30000))
    return E


def run_edges(url, cid, res):
    now = int(time.time())
    E = edge_cases(cid, now)
    sent = [(n, i, p, it, send(url, it)) for n, i, p, it in E]
    wait_blocks(url, 6)
    time.sleep(1)
    toks = [PATHUSD, TOK1, TOK2]
    for n, i, p, it, r in sent:
        h = txhash(it)
        row = {"case": n, "step": 3, "hash": h, "sender": addr(i), **r, "receipt": receipt(url, h),
               "sender_nonce_after": nonce(url, addr(i)),
               "balances_after": {("0x" + t.hex()[-2:]): bal(url, t, addr(i)) for t in toks},
               "recipient_balances_after": {("0x" + t.hex()[-2:]): bal(url, t, addr(9099)) for t in toks}}
        if p:
            row["payer_balances_after"] = {("0x" + t.hex()[-2:]): bal(url, t, addr(p)) for t in toks}
        res.append(row)


def early(url, od, secs):
    # chain id 0 expiring transfers (xe's hot shape), sent from the moment the
    # node's RPC answers, for secs s: does any reach a block?
    os.makedirs(od, exist_ok=True)
    t_end = time.time() + 1800; first = None; rows = []; k = 0; txs = []
    def mk(vb):
        return [build(9040 + i % 50, chain_id=0, nonce_key=U256MAX, nonce=900000 + i, valid_before=vb) for i in range(400)]
    t_mk = time.time(); txs = mk(int(t_mk) + 280)
    while time.time() < t_end and k < len(txs):
        try:
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_sendRawTransaction", "params": [raw(txs[k])]}).encode()
            r = json.load(urllib.request.urlopen(urllib.request.Request(url, body, {"content-type": "application/json"}), timeout=5))
        except Exception:
            time.sleep(0.005)
            continue
        if first is None:
            first = time.time()
            if first - t_mk > 200:  # the node took long to answer: a fresh window
                txs = mk(int(first) + 280)
                continue
        rows.append({"t": round(time.time() - first, 4), "hash": txhash(txs[k]), "accepted": "error" not in r,
                     "rpc": r.get("result", r.get("error"))})
        k += 1
        if time.time() - first > secs:
            break
        time.sleep(0.02)
    json.dump(rows, open(os.path.join(od, "early.json"), "w"), indent=1)
    print("early: %d sent, %d accepted" % (len(rows), sum(r["accepted"] for r in rows)))


def main():
    if sys.argv[1] == "early":
        return early(sys.argv[2], sys.argv[3], float(sys.argv[4]))
    url, od = sys.argv[1], sys.argv[2]
    cid = int(sys.argv[3]) if len(sys.argv) > 3 else 1337
    os.makedirs(od, exist_ok=True)
    res = []
    # self-check: our encoding recovers to the key's address
    c = build(9000, chain_id=cid)
    assert recover(c) == addr(9000), "encoding self-check failed"

    # step 1: setup that later cases build on
    s1 = {"replay_base": build(9010, chain_id=cid),
          "partial_fund": build(9011, chain_id=cid, to=addr(20011), amount=20000),
          "control": c}
    out1 = {k: send(url, v) for k, v in s1.items()}
    t = time.time()
    while time.time() - t < 30 and not all(receipt(url, txhash(v)) for v in s1.values()):
        time.sleep(0.3)
    for k, v in s1.items():
        res.append({"case": k, "step": 1, "hash": txhash(v), "sender": addr({"replay_base": 9010, "partial_fund": 9011, "control": 9000}[k]),
                    **out1[k], "receipt": receipt(url, txhash(v))})

    now = int(time.time())
    cases = []

    def add(name, items, expect, sender=None):
        cases.append((name, items, expect, sender))

    v = build(9001, chain_id=cid); sg = bytearray(v[-1]); sg[63] ^= 1; v[-1] = bytes(sg)
    add("sig_s_bitflip", v, "reject")
    v = build(9002, chain_id=cid); sg = bytearray(v[-1]); sg[31] ^= 1; v[-1] = bytes(sg)
    add("sig_r_bitflip", v, "reject")
    v = build(9003, chain_id=cid); sg = v[-1]; s = b2i(sg[32:64]); v[-1] = sg[:32] + (SECP_N - s).to_bytes(32, "big") + bytes([sg[64] ^ 1])
    add("sig_high_s", v, "reject", addr(9003))
    v = build(9004, chain_id=cid); v[-1] = v[-1][:64] + bytes([29])
    add("sig_v_29", v, "reject")
    v = build(9024, chain_id=cid); v[-1] = v[-1][:64]
    add("sig_64_bytes", v, "reject")
    add("wrong_chain_id", build(9005, chain_id=cid + 1), "reject", addr(9005))
    add("chain_id_zero_expiring", build(9028, chain_id=0, nonce_key=U256MAX, nonce=4242, valid_before=now + 20), "reject", addr(9028))
    add("chain_id_zero_protocol", build(9029, chain_id=0), "reject", addr(9029))
    a = build(9006, chain_id=cid); b = build(9006, chain_id=cid, to=addr(9098)); b[-1] = a[-1]
    add("sig_transplanted", b, "reject")
    add("signed_by_unfunded_key", build(20007, chain_id=cid), "reject", addr(20007))
    add("nonce_gap", build(9009, chain_id=cid, nonce=5), "not_included", addr(9009))
    add("nonce_replay_landed", build(9010, chain_id=cid, nonce=0, to=addr(9097)), "reject", addr(9010))
    add("fee_balance_zero", build(20012, chain_id=cid), "reject", addr(20012))
    add("fee_balance_below_gas_x_price", build(20011, chain_id=cid), "reject", addr(20011))
    add("transfer_above_balance", build(9013, chain_id=cid, token=TOK1, amount=2 ** 200), "included_failed", addr(9013))
    add("gas_above_block_gas_limit", build(9014, chain_id=cid, gas=5_000_000_001), "reject", addr(9014))
    add("gas_u64_max", build(9015, chain_id=cid, gas=2 ** 64 - 1), "reject", addr(9015))
    add("max_fee_below_base_fee", build(9016, chain_id=cid, max_fee=1, prio=0), "not_included", addr(9016))
    add("max_fee_below_floor_expiring", build(9030, chain_id=cid, nonce_key=U256MAX, nonce=4343, valid_before=now + 20, max_fee=1, prio=0), "reject", addr(9030))
    add("max_fee_at_floor_expiring", build(9031, chain_id=cid, nonce_key=U256MAX, nonce=4344, valid_before=now + 20, max_fee=600000000, prio=0), "not_included_or_included", addr(9031))
    add("prio_above_max_fee", build(9017, chain_id=cid, max_fee=100 * GWEI, prio=200 * GWEI), "reject", addr(9017))
    add("expiring_valid_before_past", build(9018, chain_id=cid, nonce_key=U256MAX, nonce=12345, valid_before=now - 60), "reject", addr(9018))
    add("expiring_valid_before_too_far", build(9020, chain_id=cid, nonce_key=U256MAX, nonce=12346, valid_before=now + 100000), "reject", addr(9020))
    add("expiring_no_valid_before", build(9025, chain_id=cid, nonce_key=U256MAX, nonce=12347), "reject", addr(9025))
    add("valid_after_future", build(9019, chain_id=cid, valid_after=now + 3600), "not_included", addr(9019))
    add("valid_before_past_protocol_nonce", build(9026, chain_id=cid, valid_before=now - 60), "reject", addr(9026))
    d = build(9021, chain_id=cid)
    add("duplicate_raw_1", d, "included", addr(9021))
    add("duplicate_raw_2", d, "reject_or_same", addr(9021))
    e = build(9022, chain_id=cid, nonce_key=U256MAX, nonce=777, valid_before=now + 20)
    add("duplicate_expiring_1", e, "included", addr(9022))
    add("duplicate_expiring_2", e, "reject_or_same", addr(9022))
    add("expiring_valid", build(9023, chain_id=cid, nonce_key=U256MAX, nonce=778, valid_before=now + 20), "included", addr(9023))
    add("protocol_valid_control2", build(9027, chain_id=cid), "included", addr(9027))

    sent = []
    for name, items, expect, snd in cases:
        r = send(url, items)
        sent.append((name, items, expect, snd, r))
    wait_blocks(url, 6)
    time.sleep(1)
    for name, items, expect, snd, r in sent:
        h = txhash(items)
        rc = receipt(url, h)
        row = {"case": name, "step": 2, "hash": h, "expect": expect, "sender": snd, "recovers_to": recover(items),
               **r, "receipt": rc}
        if snd:
            row["sender_nonce_after"] = nonce(url, snd)
        res.append(row)
    res.append({"case": "balances_after", "20011_pathusd": bal(url, PATHUSD, addr(20011)),
                "9013_tok1": bal(url, TOK1, addr(9013)), "9013_pathusd": bal(url, PATHUSD, addr(9013))})
    run_edges(url, cid, res)
    ep = os.path.join(od, "early.json")
    if os.path.exists(ep):
        ea = json.load(open(ep))
        inc = [e["hash"] for e in ea if receipt(url, e["hash"])]
        res.append({"case": "early_chain_id_zero", "sent": len(ea), "accepted": sum(e["accepted"] for e in ea), "included": len(inc), "included_hashes": inc[:20],
                    "first_accept_t": next((e["t"] for e in ea if e["accepted"]), None)})
    tp, _ = rpc(url, "txpool_status", [])
    res.append({"case": "txpool_status", "value": tp})
    json.dump(res, open(os.path.join(od, "adversarial.json"), "w"), indent=1)
    for r in res:
        if "step" in r:
            print("%-34s acc=%-5s incl=%s rpc=%s" % (r["case"], r["accepted"], r["receipt"] and (r["receipt"]["block"], r["receipt"]["status"]),
                                               json.dumps(r["rpc"])[:120]))


if __name__ == "__main__":
    main()
