#!/usr/bin/env python3
"""Writes tests/evm/genesis/tempo_fee.txt: the static Tempo genesis lines the
fee-mode differential (tests/evm/diff.sh FEES=1) adds to every Tempo-fork case,
in the shim's line protocol (acct / slot). Taken from the moderato genesis
alloc (tests/store/vectors/tempo_moderato.json, tempo's genesis builder output):
  pathUSD 0x20c0..00   code 0xef, its scalar slots (keys < 0x100: name, symbol,
                       currency "USD", quote token, transfer policy 1, supply,
                       supply cap, rewards); per-holder mappings left out (the
                       emitter seeds the sender's balance itself)
  fee manager 0xfeec.., TIP-403 registry 0x403c.., DEX 0xdec0..,
  nonce manager 0x4e4f4e4345..   code 0xef, no slots (user and validator
                       tokens unset: both default to pathUSD)
usage: tests/evm/genesis/gen.py > tests/evm/genesis/tempo_fee.txt
"""
import json, os
root = os.path.dirname(os.path.abspath(__file__)) + "/../../.."
alloc = json.load(open(root + "/tests/store/vectors/tempo_moderato.json"))["alloc"]
alloc = {k.lower(): v for k, v in alloc.items()}
keep = ["0x20c0000000000000000000000000000000000000", "0xfeec000000000000000000000000000000000000",
        "0x403c000000000000000000000000000000000000", "0xdec0000000000000000000000000000000000000",
        "0x4e4f4e4345000000000000000000000000000000"]
for a in keep:
    v = alloc[a]
    print("acct %s %s %s %s" % (a, v.get("nonce", "0x0"), v.get("balance", "0x0"), v.get("code") or "-"))
for a in keep:
    for k, x in sorted(alloc[a].get("storage", {}).items()):
        if int(k, 16) < 0x100 and int(x, 16) != 0:
            print("slot %s %s %s" % (a, hex(int(k, 16)), hex(int(x, 16))))
