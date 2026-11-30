#!/usr/bin/env bash
# tests/store/datadir.sh: tempolang datadir v2 (Store Format 3): the
# datadir tool (src-tl/store/datadir.tl over store/v2_eng.tl's eng_* API,
# built by scripts/harness/build-datadir.sh, state.v2 with slot preimages
# kept so db-state and dump-lines have raw keys) and
# scripts/harness/tl-datadir.
#
# Roots are checked against drivers/node_state_full.tl (the node's own state
# stack) fed with tests/store/datadir_oracle.py's model of what Rust tempo
# holds (RUST_SEMANTICS.md): genesis U dump non-zero entries, the larger
# value on a repeated key, regenesis replacing synced accounts whole.
# db-state is checked byte for byte against the worked example in
# RUST_SEMANTICS.md 5 (ValidatorConfigV2 of the dev genesis).
# (Datadir v1, Store Format 2 over store/eng.tl, and node/store_load.tl,
# which loaded it into a full node, were deleted.)
# Usage: bash tests/store/datadir.sh        (about 10 s; 1 core)
set -euo pipefail
cd "$(dirname "$0")/../.."
REPO=$(pwd)
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
PASS=0
FAIL=0
ok() { echo "ok   $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL $1"; FAIL=$((FAIL + 1)); }
eq() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: got '$2' want '$3'"; fi; }
SF=state.v2 FMT=3
export TL_DATADIR_V2=1 TL_V2_PREIMAGES=1

# ---- builds ----
TOOL=$W/datadir_tool
nice sh scripts/harness/build-datadir.sh "$TOOL"
build_oracle() {
  local S=src-tl TLC=tests/store/tlc
  export STATE_FILES=full
  # shellcheck disable=SC1091
  . "$S/node/sources.sh" > /dev/null
  local TD; TD=$(mktemp -d -p "$W")
  echo 'fn sf_exec_full() -> u64 { return 0; }' > "$TD/sf_exec.tl"
  # node/iface.tl's if_nohist, which node/state_full.tl reads (f60d20c9): this build links no iface.tl
  echo 'var if_nohist: u64;' >> "$TD/sf_exec.tl"
  # and its if_root_here, which node/state_full.tl sets (TL_FULL_R3)
  echo 'var if_root_here: u64;' >> "$TD/sf_exec.tl"
  # shellcheck disable=SC2154
  local SF; SF=$(echo " $ST " | sed "s| $S/node/state_full_canary_none.tl | $S/tests/sf_canary.tl |; s| $S/node/state_full.tl | |; s| [^ ]*/sf_exec.tl | $TD/sf_exec.tl |")
  # shellcheck disable=SC2086
  nice "$TLC" build0 $S/rt.tl $S/node/hex.tl $S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/vectors.tl \
    $S/crypto/keccak.tl $S/crypto/keccak_f.tl $S/store/mpt.tl $S/store/state_root.tl $SF \
    $S/node/state_full.tl $S/node/state_api.tl $S/sys.tl $S/drivers/node_state_full.tl -o "$W/sf"
}
build_oracle
oroot() { "$W/sf" 0 < "$1" | sed -n 's/.*genesis_root=\([0-9a-f]*\).*/0x\1/p' | head -1; }
troot() { sed -n 's/.* root=\(0x[0-9a-f]*\).*/\1/p' | head -1; }
tkv() { tr ' ' '\n' | sed -n "s/^$1=//p" | head -1; }
model() { python3 -I "$REPO/tests/store/datadir_oracle.py" "$@"; }
gen() { python3 -I "$REPO/tests/store/temposb_gen.py" "$@"; }

G=tests/store/vectors/tempo_dev.json
sh src-tl/node/genesis.sh "$G" - > "$W/g.lines"
VEC=$(awk '$1 == "tempo_dev" { print $2 }' tests/store/vectors/state_roots.txt)
P0=0x20c0000000000000000000000000000000000000
P1=0x20c0000000000000000000000000000000000001
P3=0x20c0000000000000000000000000000000000003
FE=0xfeec000000000000000000000000000000000000
VC2=0xcccccccc00000000000000000000000000000001
NOSTOR=0x4e4f4e4345000000000000000000000000000000  # nonce precompile: code, no genesis storage

# ---- init ----
eq "alloc-root of the dev genesis = vector" "$("$TOOL" alloc-root < "$W/g.lines")" "$VEC"
OUT=$("$TOOL" init "$W/a.kv" < "$W/g.lines")
eq "init root = vector" "$(echo "$OUT" | troot)" "$VEC"
eq "init alloc_root = vector" "$(echo "$OUT" | tkv alloc_root)" "$VEC"
eq "init accounts" "$(echo "$OUT" | tkv accounts)" "$(grep -c '^A' "$W/g.lines")"
"$TOOL" dump-lines "$W/a.kv" > "$W/a.lines"
eq "init: dump-lines root (node_state_full) = vector" "$(oroot "$W/a.lines")" "$VEC"

# ---- a small synthetic dump ----
# random slots over three genesis tokens/precompiles, two blocks each, zero
# values and repeated keys inside the dump; then collisions with genesis
# slots of P0 (one larger, one smaller, one zero) and a block for a genesis
# account without storage.
gen "$W/d1.bin" "$P0,$P1,$FE" 1500 --blocks-per-addr 2 --seed 7 --zero-every 7 --dup-every 11
mapfile -t GS < <(grep "^S $P0 " "$W/g.lines" | awk '$4 !~ /^0+$/ { print $3 }' | head -3)
python3 -I - "$W/d1.bin" "$P0" "${GS[0]}" "${GS[1]}" "${GS[2]}" "$NOSTOR" <<'EOF'
import struct, sys
out, p0, s0, s1, s2, ns = sys.argv[1:]
def blk(addr, pairs):
    b = b"TEMPOSB\0" + struct.pack(">HH", 1, 0) + bytes.fromhex(addr[2:]) + struct.pack(">Q", len(pairs))
    return b + b"".join(bytes.fromhex(s) + v.to_bytes(32, "big") for s, v in pairs)
with open(out, "ab") as f:
    f.write(blk(p0, [(s0, (1 << 256) - 1), (s1, 1), (s2, 0)]))
    f.write(blk(ns, [("00" * 31 + "07", 0x1234), ("00" * 31 + "08", 0)]))
EOF
model "$W/g.lines" --dump "$W/d1.bin" > "$W/m1.lines"
M1=$(oroot "$W/m1.lines")
NZ=$(python3 -I -c '
import sys
d=open(sys.argv[1],"rb").read(); i=0; n=0
while i < len(d):
    k=int.from_bytes(d[i+32:i+40],"big"); i+=40
    for j in range(k):
        n += d[i+64*j+32:i+64*j+64] != bytes(32)
    i+=64*k
print(n)' "$W/d1.bin")
OUT=$("$TOOL" import "$W/a.kv" "$W/d1.bin" < "$W/g.lines")
echo "$OUT"
eq "import root = model root (node_state_full)" "$(echo "$OUT" | troot)" "$M1"
eq "import alloc_root = vector" "$(echo "$OUT" | tkv alloc_root)" "$VEC"
eq "import entries = non-zero dump entries" "$(echo "$OUT" | tkv entries)" "$NZ"
"$TOOL" dump-lines "$W/a.kv" > "$W/b.lines"
eq "import: dump-lines root (node_state_full)" "$(oroot "$W/b.lines")" "$M1"
eq "collision: genesis slot takes the larger dump value" \
  "$("$TOOL" slots "$W/a.kv" "$P0" | awk -v s="${GS[0]}" '$3 "" == s "" { print $4 }')" "$(printf 'f%.0s' $(seq 64))"
eq "collision: genesis value kept over a smaller dump value" \
  "$("$TOOL" slots "$W/a.kv" "$P0" | awk -v s="${GS[1]}" '$3 "" == s "" { print $4 }')" \
  "$(awk -v a="$P0" -v s="${GS[1]}" '$1 == "S" && $2 "" == a "" && $3 "" == s "" { print $4 }' "$W/g.lines")"
eq "meta" "$("$TOOL" meta "$W/a.kv" | tkv entries)/$("$TOOL" meta "$W/a.kv" | tkv flags)/$("$TOOL" meta "$W/a.kv" | tkv format)" "$NZ/1/2"
eq "get-account = genesis A line" "$("$TOOL" get-account "$W/a.kv" "$P1" | awk '{ print $2, $4 }')" \
  "$(grep "^A $P1 " "$W/g.lines" | awk '{ print $2, $4 }')"

# ---- repeated keys: the larger value wins, whatever the order ----
# Keys the dump repeats with different values (the larger first, inside a
# block and across blocks, with a zero between), on an account with genesis
# storage (P1), one without (NOSTOR) and on genesis slots of P0 (a larger
# dump value then smaller ones; only smaller ones). The engine's bulk
# import keeps the larger value of equal keys (eng_bulk_finish, #759); a
# store that kept the last put would hold K1=4, K2=1 and N1=8.
mapfile -t GX < <(grep "^S $P0 " "$W/g.lines" | awk '$4 !~ /^0+$/ { print $3 }' | sed -n '4,5p')
python3 -I - "$W/d3.bin" "$P0" "$P1" "$NOSTOR" "${GX[0]}" "${GX[1]}" <<'EOF'
import struct, sys
out, p0, p1, ns, g3, g4 = sys.argv[1:]
k1, k2, n1 = "a1" * 32, "b2" * 32, "c3" * 32
def blk(addr, pairs):
    b = b"TEMPOSB\0" + struct.pack(">HH", 1, 0) + bytes.fromhex(addr[2:]) + struct.pack(">Q", len(pairs))
    return b + b"".join(bytes.fromhex(s) + v.to_bytes(32, "big") for s, v in pairs)
with open(out, "wb") as f:
    f.write(blk(p1, [(k1, 5), (k2, 2), (k1, 3)]))
    f.write(blk(p0, [(g3, (1 << 256) - 2), (g4, 1)]))
    f.write(blk(ns, [(n1, 6), (n1, 0x10), (n1, 8)]))
    f.write(blk(p1, [(k1, 4), (k2, 0), (k2, 9), (k2, 1)]))
    f.write(blk(p0, [(g3, 1), (g4, 2), (g3, 7)]))
EOF
model "$W/g.lines" --dump "$W/d3.bin" > "$W/m3.lines"
M3=$(oroot "$W/m3.lines")
OUT=$("$TOOL" import "$W/c.kv" "$W/d3.bin" < "$W/g.lines")
eq "repeated keys: import root = model root (node_state_full)" "$(echo "$OUT" | troot)" "$M3"
eq "repeated keys: entries = non-zero dump entries" "$(echo "$OUT" | tkv entries)" 14
sv() { "$TOOL" slots "$W/c.kv" "$1" | awk -v s="$2" '$3 "" == s "" { print $4 }'; }
eq "repeated keys: K1 keeps its first, larger value" "$(sv "$P1" "$(printf 'a1%.0s' $(seq 32))")" "$(printf '%064x' 5)"
eq "repeated keys: K2 keeps its larger value from a later block" "$(sv "$P1" "$(printf 'b2%.0s' $(seq 32))")" "$(printf '%064x' 9)"
eq "repeated keys: an account without genesis storage keeps the larger value" "$(sv "$NOSTOR" "$(printf 'c3%.0s' $(seq 32))")" "$(printf '%064x' 16)"
eq "repeated keys: genesis slot takes the larger of repeated dump values" "$(sv "$P0" "${GX[0]}")" "$(printf 'f%.0s' $(seq 63))e"
eq "repeated keys: genesis value kept over repeated smaller dump values" "$(sv "$P0" "${GX[1]}")" \
  "$(awk -v a="$P0" -v s="${GX[1]}" '$1 == "S" && $2 "" == a "" && $3 "" == s "" { print $4 }' "$W/g.lines")"
"$TOOL" dump-lines "$W/c.kv" > "$W/c.lines"
eq "repeated keys: dump-lines = model lines" "$(grep '^S' "$W/c.lines" | sort | md5sum)" "$(grep '^S' "$W/m3.lines" | sort | md5sum)"

# ---- db-state (reth JSON) ----
cat > "$W/vc2.json" <<'EOF'
{
  "account": {
    "balance": "0",
    "code_hash": "0x309b8896ee4c1ff7ec1966155373dee42663b6b40c3fedc70ba501684848d2a3",
    "nonce": 0
  },
  "address": "0xCcCCCCcC00000000000000000000000000000001",
  "block": null,
  "storage": [
    {
      "key": "0x290decd9548b62a8d60345a988386fc84ba6bc95484008f6362f93160ef3e563",
      "value": "0x000000000000000000000001f39fd6e51aad88f6f4ce6ab8827279cfffb92266"
    }
  ]
}
EOF
cat > "$W/absent.json" <<'EOF'
{
  "account": null,
  "address": "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
  "block": null,
  "storage": []
}
EOF
if "$TOOL" db-state "$W/a.kv" "$VC2" 144 | cmp -s - "$W/vc2.json"; then ok "db-state ValidatorConfigV2 byte for byte"; else bad "db-state ValidatorConfigV2"; fi
if "$TOOL" db-state "$W/a.kv" 0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed | cmp -s - "$W/absent.json"; then ok "db-state absent account, EIP-55"; else bad "db-state absent account"; fi
J=$("$TOOL" db-state "$W/a.kv" "$FE" 5)
eq "db-state --limit 5" "$(echo "$J" | jq '.storage | length')" 5
eq "db-state keys in hashed order" "$(echo "$J" | jq -r '.storage[].key' | sort -c && echo sorted)" sorted
eq "db-state --limit 0 gives one entry (reth's check after push)" "$("$TOOL" db-state "$W/a.kv" "$FE" 0 | jq '.storage | length')" 1

# ---- dump errors: exit 3, store untouched ----
R0=$("$TOOL" meta "$W/a.kv" | troot)
dump_err() {
  local name=$1 file=$2 rc=0
  "$TOOL" import "$W/a.kv" "$file" < "$W/g.lines" > /dev/null 2> "$W/err" || rc=$?
  if [ "$rc" = 3 ] && [ "$("$TOOL" meta "$W/a.kv" | troot)" = "$R0" ]; then
    ok "rejects $name ($(sed 's/^tl-datadir: //' "$W/err"))"
  else
    bad "rejects $name: rc=$rc $(cat "$W/err")"
  fi
}
hdr() { python3 -I -c '
import struct, sys
m, ver, fl, addr, n, body = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], int(sys.argv[5]), int(sys.argv[6])
sys.stdout.buffer.write(m.encode() + b"\0" * (8 - len(m)) + struct.pack(">HH", ver, fl) + bytes.fromhex(addr[2:]) + struct.pack(">Q", n) + b"\x11" * body)' "$@"; }
: > "$W/e_empty.bin"; dump_err "an empty dump" "$W/e_empty.bin"
hdr TEMPOSX 1 0 "$P0" 1 64 > "$W/e1.bin"; dump_err "bad magic" "$W/e1.bin"
hdr TEMPOSB 2 0 "$P0" 1 64 > "$W/e2.bin"; dump_err "version 2" "$W/e2.bin"
hdr TEMPOSB 1 1 "$P0" 1 64 > "$W/e3.bin"; dump_err "flags 1" "$W/e3.bin"
hdr TEMPOSB 1 0 "$P0" 0 0 > "$W/e4.bin"; dump_err "an empty block" "$W/e4.bin"
hdr TEMPOSB 1 0 "$P0" 2 100 > "$W/e5.bin"; dump_err "a truncated entry" "$W/e5.bin"
{ cat "$W/d1.bin"; head -c 39 "$W/e1.bin"; } > "$W/e6.bin"; dump_err "a truncated header" "$W/e6.bin"
hdr TEMPOSB 1 0 0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed 1 64 > "$W/e7.bin"; dump_err "an address missing from genesis" "$W/e7.bin"

# ---- tl-datadir, harness argv ----
export TL_DATADIR_TOOL=$TOOL
D=$W/datadir
H=scripts/harness/tl-datadir
eq "store-format" "$($H store-format)" "$FMT"
$H init --chain "$G" --datadir "$D" > /dev/null
$H init-from-binary-dump --chain "$G" --datadir "$D" "$W/d1.bin" > "$W/imp.out"
eq "tl-datadir import root" "$(troot < "$W/imp.out")" "$M1"
eq "FORMAT" "$(cat "$D/tempolang/FORMAT")" "$FMT"
eq "import.json root" "$(jq -r .root "$D/tempolang/import.json")" "$M1"
if $H db-state -q db --datadir "$D" --chain "$G" state --format json --limit 144 "$VC2" | cmp -s - "$W/vc2.json"; then
  ok "tl-datadir db-state with the harness argv"; else bad "tl-datadir db-state with the harness argv"; fi
$H node-input --datadir "$D" > "$W/ni"
eq "node-input ends with F <state.kv>" "$(tail -1 "$W/ni")" "F $D/tempolang/$SF"
eq "node-input starts with the L sizes" "$(head -1 "$W/ni" | awk '{ print $1, NF, ($3 > 16777216) }')" "L 6 1"
eq "node-input genesis lines" "$(sed '1d;$d' "$W/ni" | md5sum)" "$(md5sum < "$W/g.lines")"
G9=$W/other.json
jq '.config.chainId = 99' "$G" > "$G9"
rc=0; $H init --chain "$G9" --datadir "$D" 2> /dev/null || rc=$?
eq "init refuses a different genesis" "$rc" 2
# genesis / run-dir / initialized (the front's node path), v0's contract
eq "initialized" "$($H initialized --datadir "$D" && echo yes)" yes
eq "not initialized" "$($H initialized --datadir "$W/none" || echo no)" no
eq "store-format of the datadir" "$(TL_DATADIR_V2=0 $H store-format --datadir "$D")" "$FMT"
eq "run-dir" "$($H run-dir --datadir "$D")" "$(readlink -m "$D")/tempolang/run"
GJ=$($H genesis --datadir "$D")
eq "genesis = header genesis with the state alloc" "$(jq -S -c . "$GJ" | md5sum)" \
  "$(jq -S -c '.alloc |= with_entries(.key |= ascii_downcase)' "$G" | md5sum)"
rc=0; $H run-dir --datadir "$W/none" > /dev/null 2>&1 || rc=$?
eq "run-dir refuses a datadir that is not initialized" "$rc" 2
# from the repository new datadirs are v2 without TL_DATADIR_V2 (as in a
# disk3 bundle); TL_DATADIR_V2=0 makes v0 (the default of a STATE_FILES=full
# bundle), and an existing v0 datadir stays v0 with TL_DATADIR_V2=1
eq "store-format from the repository without TL_DATADIR_V2" "$(env -u TL_DATADIR_V2 $H store-format)" 3
eq "store-format with TL_DATADIR_V2=0" "$(TL_DATADIR_V2=0 $H store-format)" 1
D0=$W/datadir0
TL_DATADIR_V2=0 $H init --chain "$G" --datadir "$D0" > /dev/null
TL_DATADIR_V2=0 $H init-from-binary-dump --chain "$G" --datadir "$D0" "$W/d1.bin" > /dev/null
eq "v0 datadir" "$(cat "$D0/tempolang-v0/STORE_FORMAT")/$([ -e "$D0/tempolang" ] && echo v2 || echo none)" 1/none
eq "v0 is kept with TL_DATADIR_V2=1" "$($H store-format --datadir "$D0")/$($H node-input --datadir "$D0" | tail -1)" "1/F $(readlink -m "$D0")/tempolang-v0/dump"
eq "v0 run-dir" "$($H run-dir --datadir "$D0")" "$(readlink -m "$D0")/tempolang-v0/run"

# ---- regenesis ----
G2=$W/g2.json
jq --arg vc "$VC2" --arg p0 "$P0" '
  .alloc[$vc].balance = "0x5" |
  .alloc[$vc].storage["0x0000000000000000000000000000000000000000000000000000000000000001"] = "0x0000000000000000000000000000000000000000000000000000000000000004" |
  .alloc[$p0].storage = {"0x0000000000000000000000000000000000000000000000000000000000000009": "0x00000000000000000000000000000000000000000000000000000000000000aa",
                         "0x000000000000000000000000000000000000000000000000000000000000000a": "0x0000000000000000000000000000000000000000000000000000000000000000"} |
  .alloc[$p1].balance = "0x77" | .alloc[$p1].storage = {"0x0000000000000000000000000000000000000000000000000000000000000001": "0x0000000000000000000000000000000000000000000000000000000000000002"} |
  .alloc["0x4444444444444444444444444444444444444444"] = {"balance": "0x1", "storage": {"0x0000000000000000000000000000000000000000000000000000000000000001": "0x0000000000000000000000000000000000000000000000000000000000000003"}} |
  del(.alloc[$p3])' --arg p1 "$P1" --arg p3 "$P3" "$G" > "$G2"
sh src-tl/node/genesis.sh "$G2" - > "$W/g2.lines"
model "$W/g.lines" --dump "$W/d1.bin" --regenesis "$W/g2.lines" "$VC2" "$P0" > "$W/m2.lines"
M2=$(oroot "$W/m2.lines")
P13="$("$TOOL" slots "$D/tempolang/$SF" "$P1" | md5sum)/$("$TOOL" slots "$D/tempolang/$SF" "$P3" | md5sum)"
OUT=$($H regenesis --chain "$G2" --datadir "$D" --sync-validator-config-v2 --sync-genesis-account "$P0,$VC2" 2> "$W/rg.err")
eq "regenesis root = model root" "$(echo "$OUT" | troot)" "$M2"
eq "regenesis synced 2 accounts (sorted, deduplicated)" "$(echo "$OUT" | tkv synced)" 2
eq "regenesis alloc_root = new genesis root" "$(echo "$OUT" | tkv alloc_root)" "$("$TOOL" alloc-root < "$W/g2.lines")"
if grep -q 'warning: synced account state root differs' "$W/rg.err"; then ok "regenesis warns on the bloated root"; else bad "regenesis warning missing"; fi
eq "regenesis: P0's bloat replaced by the new genesis storage" "$("$TOOL" slots "$D/tempolang/$SF" "$P0" | wc -l)" 1
eq "regenesis: db-state VC2 slots" "$($H db-state -q db --datadir "$D" --chain "$G2" state --format json --limit 144 "$VC2" | jq '.storage | length')" 2
eq "regenesis: genesis.json is the new genesis" "$(md5sum < "$D/tempolang/genesis.json")" "$(md5sum < "$G2")"
# the store keeps G's P1 and P3 and lacks G2's new account (it overrides
# the alloc)
eq "regenesis: the store keeps G's P1 and P3, not G2's" "$("$TOOL" slots "$D/tempolang/$SF" "$P1" | md5sum)/$("$TOOL" slots "$D/tempolang/$SF" "$P3" | md5sum)" "$P13"
rc=0; $H regenesis --chain "$G2" --datadir "$D" --sync-genesis-account 0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed > /dev/null 2>&1 || rc=$?
eq "regenesis refuses an account missing from the new alloc" "$rc" 3
eq "  ... and leaves the store as it was" "$("$TOOL" meta "$D/tempolang/$SF" | troot)" "$M2"

# ---- put-lines ----
printf 'S %s %064x %064x\nS %s %064x %064x\nA %s %064x 3 0x6001\nA %s %064x 1 0x\n' "$FE" 5 7 "$P1" 1 0 \
  0x1111111111111111111111111111111111111111 9 0x2222222222222222222222222222222222222222 10 \
  | sed '$a A 0x3333333333333333333333333333333333333333 ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff 18446744073709551615 0x' \
  | "$TOOL" put-lines "$W/a.kv" 1 > "$W/put.out"
"$TOOL" dump-lines "$W/a.kv" > "$W/c.lines"
eq "put-lines root = node_state_full over dump-lines" "$(troot < "$W/put.out")" "$(oroot "$W/c.lines")"
eq "db-state code_hash null without code" "$("$TOOL" db-state "$W/a.kv" 0x2222222222222222222222222222222222222222 | jq -r '.account.code_hash')" null
eq "db-state balance decimal, nonce number" "$("$TOOL" db-state "$W/a.kv" 0x1111111111111111111111111111111111111111 | jq -c '[.account.balance, .account.nonce]')" '["9",3]'
eq "db-state U256::MAX balance, u64::MAX nonce" "$("$TOOL" db-state "$W/a.kv" 0x3333333333333333333333333333333333333333 | jq -r '.account.balance')/$("$TOOL" db-state "$W/a.kv" 0x3333333333333333333333333333333333333333 | grep -o '"nonce": [0-9]*')" \
  '115792089237316195423570985008687907853269984665640564039457584007913129639935/"nonce": 18446744073709551615'

# ---- SIGKILL during a bulk import ----
gen "$W/d2.bin" "$P0,$FE" 120000 --seed 3
model "$W/g.lines" --dump "$W/d2.bin" > "$W/m3.lines"
M3=$(oroot "$W/m3.lines")
"$TOOL" init "$W/k.kv" < "$W/g.lines" > /dev/null
python3 -I - "$TOOL" "$W/k.kv" "$W/d2.bin" "$W/g.lines" <<'EOF'
import os, signal, subprocess, sys, time
t, kv, dump, lines = sys.argv[1:]
p = subprocess.Popen([t, "import", kv, dump], stdin=open(lines), stdout=subprocess.DEVNULL)
# the engine recreates the store at eng_bulk_begin (its header marks the
# import incomplete until eng_bulk_finish): wait for the new file, then
# for the stream to be under way
ino = os.stat(kv).st_ino
end = time.time() + 30
def started():
    try:
        return os.stat(kv).st_ino != ino or os.stat(kv).st_mtime_ns > t0
    except FileNotFoundError:
        return False
t0 = os.stat(kv).st_mtime_ns
while not started() and time.time() < end and p.poll() is None:
    time.sleep(0.002)
time.sleep(0.05)
if p.poll() is None:
    p.send_signal(signal.SIGKILL)
p.wait()
print("killed" if p.returncode == -9 else "finished %d" % p.returncode)
EOF
rc=0; "$TOOL" meta "$W/k.kv" > /dev/null 2> "$W/kerr" || rc=$?
if [ "$rc" = 4 ] && grep -q 'incomplete import' "$W/kerr"; then ok "store after SIGKILL mid-import fails cleanly (incomplete import)"; else bad "after SIGKILL: rc=$rc $(cat "$W/kerr")"; fi
eq "rerun import after SIGKILL" "$("$TOOL" import "$W/k.kv" "$W/d2.bin" < "$W/g.lines" | troot)" "$M3"

echo "datadir: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
