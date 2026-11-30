#!/usr/bin/env python3
# Count weights for a mixed txgen preset (scripts/storage/load.sh, LOAD_MIX=gas).
# tempo's pipeline passes --gas-weighted-mix to txgen-tempo generate, which reads
# each mix weight as a share of block gas: it simulates one instance of every mix
# entry with eth_simulateV1 (at startup and every 10 s) and picks entry i with
# probability (weight_i / gas_i) over the sum. tempolang's RPC has no
# eth_simulateV1, so load.sh drops the flag for both implementations; this writes
# the spec with each top-level mix weight replaced by the count weight
#   w_i = round(SCALE * (share_i / gas_i) / sum_j (share_j / gas_j))
# (share_i: the preset's weight; gas_i: the entry's gas per transaction, GAS below
# or LOAD_MIX_GAS), so a count-weighted run gives the gas shares the preset asks
# for, and both implementations get the same stream. Only the weights change:
# the rest of the file is copied byte for byte. stdout: one line per entry,
#   <entry> share <share> gas <gas> weight <w_i> tx_pct <w_i over sum w, in %>
#   mixw.py <spec> <out spec>
#   mixw.py --check <spec>      prints 1 when the spec's own top-level mix has
#                               two or more entries of positive weight, else 0
# LOAD_MIX_GAS: "entry=gas,entry=gas" overriding GAS (entry: a mix entry's
# template or sequence name); an entry with neither stops with exit 1.
import os, re, sys

SCALE = 1_000_000
# Gas per transaction (block gasUsed of one instance, which is what txgen's
# sampler charges), for public-mix's entries (tempo contrib/bench/txgen/presets
# at tempo/v1.19.0). Estimates, not samples: override with LOAD_MIX_GAS.
GAS = {
    # TIP-20 transfer to an existing balance, expiring nonce (TIP-1106, T12+):
    # this harness's tip20 load on bloat10g, Mgas/s over tx/s on both nodes
    # (docs/REAL_STATE.md: Rust tempo 117.5 / 2,246 = 52.3K, tempolang
    # 32.2 / 615 = 52.4K)
    "public_transfer": 52_300,
    # the same with transferWithMemo's 32-byte memo (calldata and the memo
    # event's data): about +1.2K, estimated
    "public_transfer_memo": 53_500,
    # pathUSD mint to an existing balance by its issuer: a transfer's balance
    # write plus the issuer-role, supply-cap and total-supply slots, estimated
    "public_mint": 60_000,
    # one TIP-20 Channel Reserve open by a payer with a reserve balance: tempo's
    # crates/node/tests/it/gas snapshot open_new_channel_existing_reserve_balance
    # (T7); a payer's first open costs 798,125
    "mpp_open_only": 298_825,
    # zone portal deposit with its synthetic settle, warm: presets/zones.yml (~160K)
    "zone_deposit": 160_000,
    # zone portal withdrawal settle, warm: presets/zones.yml (~690K)
    "zone_withdraw": 690_000,
    # Earn vault approve + deposit, and redeem: presets/vault/base.yml
    # ("~450-760K used"), its midpoint
    "vault_deposit": 605_000,
    "vault_withdraw": 605_000,
}

ENTRY = re.compile(r"^\s*-\s+(?:template|sequence):\s*([A-Za-z0-9_.-]+)\s*(?:#.*)?$")
WEIGHT = re.compile(r"^(\s*weight:\s*)(\d+)(\s*(?:#.*)?)$")
FLOW = re.compile(r"^(\s*-\s*\{.*\b(?:template|sequence):\s*)([A-Za-z0-9_.-]+)(.*\bweight:\s*)(\d+)(.*\}\s*(?:#.*)?)$")


def mix_entries(lines):
    """[name, share, line index of its weight, kind] for each entry of the top-level mix."""
    out, inmix, cur = [], False, None
    for i, l in enumerate(lines):
        if re.match(r"^mix:\s*(?:#.*)?$", l):
            inmix, cur = True, None
            continue
        if not inmix:
            continue
        if l and not l[0].isspace() and l[0] not in "#-":
            break
        m = FLOW.match(l)
        if m:
            out.append([m.group(2), int(m.group(4)), i, "flow"])
            cur = None
            continue
        m = ENTRY.match(l)
        if m:
            cur = [m.group(1), None, None, "block"]
            out.append(cur)
            continue
        m = WEIGHT.match(l)
        if m and cur is not None and cur[2] is None:
            cur[1], cur[2] = int(m.group(2)), i
    return out


def die(msg):
    print(f"mixw: {msg}", file=sys.stderr)
    sys.exit(1)


if sys.argv[1] == "--check":
    ents = mix_entries(open(sys.argv[2]).read().split("\n"))
    print(1 if sum(1 for e in ents if (e[1] or 0) > 0) >= 2 else 0)
    sys.exit(0)

src, dst = sys.argv[1], sys.argv[2]
lines = open(src).read().split("\n")
ents = mix_entries(lines)
if not ents:
    die(f"no top-level mix in {src}")
gas = dict(GAS)
for kv in filter(None, os.environ.get("LOAD_MIX_GAS", "").replace(" ", "").split(",")):
    k, _, v = kv.partition("=")
    if not v.isdigit() or int(v) <= 0:
        die(f"LOAD_MIX_GAS: {kv!r} is not entry=<positive gas>")
    gas[k] = int(v)
for name, share, idx, _ in ents:
    if idx is None:
        die(f"mix entry {name} has no weight line")
    if share > 0 and name not in gas:
        die(f"no gas per transaction for mix entry {name} (set LOAD_MIX_GAS={name}=<gas>)")
tot = sum(s / gas[n] for n, s, _, _ in ents if s > 0)
ws = [max(1, round(SCALE * (s / gas[n]) / tot)) if s > 0 else 0 for n, s, _, _ in ents]
wt = sum(ws)
for (name, share, idx, kind), w in zip(ents, ws):
    m = (FLOW if kind == "flow" else WEIGHT).match(lines[idx])
    if kind == "flow":
        lines[idx] = m.group(1) + m.group(2) + m.group(3) + str(w) + m.group(5)
    else:
        lines[idx] = m.group(1) + str(w) + m.group(3)
    print(f"{name} share {share} gas {gas.get(name, 0)} weight {w} tx_pct {100 * w / wt:.2f}")
open(dst, "w").write("\n".join(lines))
