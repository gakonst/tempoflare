#!/bin/sh
# Diverse, scripted traffic against a tempo dev chain (scripts/node-rpc/devnet.sh)
# with cast, for RPC parity fixtures. Senders are the dev mnemonic's accounts
# 1..9 (account 0 is the node's faucet) plus fresh accounts derived from labels.
#   setup: the Probe contract below deployed as EIP-1559, legacy and 0x76
#     creates; a TIP-20 token (DDD) made through the factory, its issuer role,
#     mints and a fee AMM pool against pathUSD (so DDD pays fees); a DEX order;
#     an access key authorized on chain (AccountKeychain.authorizeKey, with a
#     pathUSD spending limit); a wallet session (its key authorization rides in
#     its first 0x76 tx); fresh accounts funded by transfer and by the faucet.
#   each round: legacy (EIP-155 and unprotected pre-155, built by hand), legacy
#     create, EIP-2930 (legacy with an access list), EIP-1559 (with and without
#     an access list, creates, multi-event and storage-clearing calls), EIP-7702
#     (a fresh account's signed authorization sent by another account, then a
#     call to it; self-delegation and undelegation), reverts mined with status 0
#     (require reason, bare revert, custom error, revert after a write, an 0x76
#     batch with a reverting call), TIP-20 transfer / transferWithMemo / approve
#     / transferFrom / mint / burn on pathUSD, AlphaUSD and DDD, and 0x76 txs: a
#     chosen fee token (AlphaUSD, BetaUSD, DDD), nonce keys (fresh and reused),
#     expiring nonces, batches of 3 calls, a sponsored (fee payer) tx, an access
#     key (keychain signature) and the session's key; every 4th round a burst
#     of 8 expiring-nonce 0x76 txs sent at once.
# Every tx sent is a line "<kind> <hash>" of <out>; at the end each gets its
# receipt's status, type and block ("<kind> <hash> <status> <type> <block>"),
# and the last line printed is the summary.
# usage: scripts/node-rpc/traffic.sh <rpc url> <out file> [rounds, default 8]
# env: MNEMONIC (default the dev one), TAG (labels for fresh keys, default
#      rpc-devnet; a second run on the same chain needs another), PACE (seconds
#      between rounds, default 0), TEMPO_HOME (cast's session store; default <out>.tempo)
set -eu
RPC=$1; OUT=$2; ROUNDS=${3:-8}
export ETH_RPC_URL=$RPC
M=${MNEMONIC:-test test test test test test test test test test test junk}
TAG=${TAG:-rpc-devnet}; PACE=${PACE:-0}
export TEMPO_HOME=${TEMPO_HOME:-$OUT.tempo}; mkdir -p "$TEMPO_HOME"
: > "$OUT"
P=0x20c0000000000000000000000000000000000000; AL=0x20c0000000000000000000000000000000000001
BE=0x20c0000000000000000000000000000000000002
KC=0xaaaaaaaa00000000000000000000000000000000; FEEAMM=0xfeec000000000000000000000000000000000000
DEX=0xdec0000000000000000000000000000000000000
CHAIN=$(printf '%d' "$(cast chain-id)")
i=1; while [ $i -le 9 ]; do
  eval "K$i=$(cast wallet private-key --mnemonic "$M" --mnemonic-index $i)"
  eval "A$i=\$(cast wallet address \$K$i)"; i=$((i + 1))
done
fk() { cast keccak "$TAG/$1"; }   # a fresh key from a label
# nonce keys of this TAG's run: NK+1..NK+rounds fresh, NK+77 reused
NK=$(( $(printf '%d' "0x$(cast keccak "$TAG" | cut -c3-9)") * 1000 ))
fa() { cast wallet address "$(fk "$1")"; }
b32() { printf '%s' "$1" | od -An -tx1 | tr -d ' \n' | awk '{ s = $0; while (length(s) < 64) s = s "0"; print "0x" s }'; }
# The Probe contract (solc 0.8.28 --optimize, evm cancun), its creation code below:
#   // SPDX-License-Identifier: MIT
#   pragma solidity ^0.8.20;
#   contract Probe {
#       event Stored(address indexed who, uint256 indexed key, uint256 value);
#       event Pinged(bytes32 indexed tag, address indexed from, uint256 indexed n, bytes data);
#       event Anon(uint256 a) anonymous;
#       error Nope(uint256 code);
#       mapping(uint256 => uint256) public slots;
#       uint256 public count;
#       constructor(uint256 seed) { slots[0] = seed; emit Stored(msg.sender, 0, seed); }
#       function store(uint256 key, uint256 value) external { slots[key] = value; count += 1; emit Stored(msg.sender, key, value); }
#       function ping(bytes32 tag, bytes calldata data) external { count += 1; emit Pinged(tag, msg.sender, count, data); emit Anon(count); }
#       function many(uint256 n) external { for (uint256 i = 0; i < n; i++) { slots[1000 + i] = i + 1; emit Stored(msg.sender, 1000 + i, i + 1); } }
#       function clear(uint256 key) external { delete slots[key]; }
#       function failReason(uint256 x) external pure { require(x == 42, "Probe: not the answer"); }
#       function failBare() external pure { revert(); }
#       function failCustom(uint256 c) external pure { revert Nope(c); }
#       function failAfterWrite(uint256 key) external { slots[key] = 7; emit Stored(msg.sender, key, 7); revert("Probe: undone"); }
#       function burnGas() external view returns (uint256 s) { for (uint256 i = 0; i < 100000; i++) { s += i; } }
#       receive() external payable {}
#   }
PROBE_CODE=0x$(tr -d ' \n' << 'EOF'
6080604052348015600e575f5ffd5b50604051610660380380610660833981016040819052602b916090565b5f80805260208181527fad3228b676f7
d3cd4284a5443f17f1962b36e491b30a40b2405849e597ba5fb583905560405183815233917f57b5bc58e84f246a27bda0afd72c9648d1ee3b3ad341
9b8c543d89c3912bc02b910160405180910390a35060a6565b5f60208284031215609f575f5ffd5b5051919050565b6105ad806100b35f395ff3fe60
806040526004361061009d575f3560e01c8063525753b511610062578063525753b5146101595780636ed28ed014610178578063a7b8133a14610197
578063b9554c59146101b6578063c0fe1af8146101ca578063e0f2d9ab146101f4575f5ffd5b806306661abd146100a8578063387dd9e9146100cf57
806342739be0146100fa578063490cc3591461011b5780634e7cb32b1461013a575f5ffd5b366100a457005b5f5ffd5b3480156100b3575f5ffd5b50
6100bd60015481565b60405190815260200160405180910390f35b3480156100da575f5ffd5b506100bd6100e9366004610476565b5f602081905290
8152604090205481565b348015610105575f5ffd5b50610119610114366004610476565b610207565b005b348015610126575f5ffd5b506101196101
35366004610476565b610290565b348015610145575f5ffd5b5061011961015436600461048d565b610316565b348015610164575f5ffd5b50610119
610173366004610476565b610386565b348015610183575f5ffd5b50610119610192366004610504565b6103d1565b3480156101a2575f5ffd5b5061
01196101b1366004610476565b610434565b3480156101c1575f5ffd5b506100bd610450565b3480156101d5575f5ffd5b506101196101e436600461
0476565b5f90815260208190526040812055565b3480156101ff575f5ffd5b506101195f5ffd5b5f5b8181101561028c5761021c816001610524565b
5f8061022a846103e8610524565b815260208101919091526040015f2055610246816103e8610524565b337f57b5bc58e84f246a27bda0afd72c9648
d1ee3b3ad3419b8c543d89c3912bc02b610273846001610524565b60405190815260200160405180910390a3600101610209565b5050565b5f818152
60208181526040918290206007908190559151918252829133917f57b5bc58e84f246a27bda0afd72c9648d1ee3b3ad3419b8c543d89c3912bc02b91
0160405180910390a360405162461bcd60e51b815260206004820152600d60248201526c50726f62653a20756e646f6e6560981b6044820152606401
5b60405180910390fd5b6001805f8282546103279190610524565b9091555050600154604051339085907fa3aa79bea046b57085ee6783aa05c7f922
f7f4f3741a7d4040a0c8979de1f7b2906103659087908790610549565b60405180910390a460015460405190815260200160405180910390a0505050
565b80602a146103ce5760405162461bcd60e51b8152602060048201526015602482015274283937b1329d103737ba103a34329030b739bbb2b96059
1b604482015260640161030d565b50565b5f82815260208190526040812082905560018054909182916103f4908390610524565b9091555050604051
818152829033907f57b5bc58e84f246a27bda0afd72c9648d1ee3b3ad3419b8c543d89c3912bc02b9060200160405180910390a35050565b60405163
63a2a81f60e01b81526004810182905260240161030d565b5f805b620186a0811015610472576104688183610524565b9150600101610453565b5090
565b5f60208284031215610486575f5ffd5b5035919050565b5f5f5f6040848603121561049f575f5ffd5b83359250602084013567ffffffffffffff
ff8111156104bc575f5ffd5b8401601f810186136104cc575f5ffd5b803567ffffffffffffffff8111156104e2575f5ffd5b86602082840101111561
04f3575f5ffd5b939660209190910195509293505050565b5f5f60408385031215610515575f5ffd5b50508035926020909101359150565b80820180
82111561054357634e487b7160e01b5f52601160045260245ffd5b92915050565b60208152816020820152818360408301375f818301604090810191
909152601f909201601f1916010191905056fea2646970667358221220670bc776d997bd7d7a94f84885f50cb4db922fbd549f147a4bd4cf505d5921
ad64736f6c634300081c0033
EOF
)
ok=0; bad=0
ND=$(mktemp -d); trap 'rm -rf "$ND"' EXIT
rec() { echo "$1 $2" >> "$OUT"; ok=$((ok + 1)); }
# protocol nonces, counted here (cast --async reads the latest nonce, not the pool's)
nn() { [ -f "$ND/$1" ] || printf '%d' "$(cast rpc eth_getTransactionCount "$1" pending | tr -d '"')" > "$ND/$1"; cat "$ND/$1"; }
bump() { echo $(($(cat "$ND/$1") + 1)) > "$ND/$1"; }
# snd <kind> <sender address, or - when the args carry the nonce> <cast send args...>:
# sends without waiting and records the hash (yes answers the EIP-7702 prompt)
snd() { sub=send; one "$@"; }
bsnd() { sub=batch-send; one "$@"; }
one() {
  k=$1; a=$2; shift 2; nf=
  [ "$a" = - ] || nf="--nonce $(nn "$a")"
  if o=$(yes | timeout 60 cast $sub --async $nf "$@" 2>&1); then
    h=$(printf '%s\n' "$o" | grep -o '0x[0-9a-f]\{64\}' | tail -1)
    if [ -n "$h" ]; then rec "$k" "$h"; [ "$a" = - ] || bump "$a"; return 0; fi
  fi
  bad=$((bad + 1)); echo "traffic: $k not sent: $(printf '%s' "$o" | grep -v '^\s*$' | tail -1)" >&2; return 0
}
receipt() { cast rpc eth_getTransactionReceipt "$1" 2> /dev/null || echo null; }
# settle: waits until every recorded tx has a receipt (60 s at most each)
settle() {
  for h in $(awk '{ print $2 }' "$OUT"); do
    n=0; while [ "$(receipt "$h")" = null ] && [ $n -lt 120 ]; do sleep 0.5; n=$((n + 1)); done
  done
}
q() { if [ "$1" = 0 ]; then echo 0x; else v=$(printf '%x' "$1"); [ $((${#v} % 2)) = 0 ] || v=0$v; echo "0x$v"; fi; }
st() { v=$(echo "$1" | sed 's/^0x//; s/^\(00\)*//'); echo "0x$v"; }
# a legacy tx without EIP-155 replay protection, signed by hand: <key> <to> <data> <gas> <address>
pre155() {
  a=$5; n=$(nn "$a"); gp=30000000000
  f="\"$(q "$n")\",\"$(q $gp)\",\"$(q "$4")\",\"$2\",\"0x\",\"$3\""
  sg=$(cast wallet sign --no-hash --private-key "$1" "$(cast keccak "$(cast to-rlp "[$f]")")")
  raw=$(cast to-rlp "[$f,\"0x$(echo "$sg" | cut -c131-132)\",\"$(st "0x$(echo "$sg" | cut -c3-66)")\",\"$(st "0x$(echo "$sg" | cut -c67-130)")\"]")
  if o=$(cast publish --async "$raw" 2>&1); then rec legacy-pre155 "$(cast keccak "$raw")"; bump "$a"
  else bad=$((bad + 1)); echo "traffic: legacy-pre155 not sent: $o" >&2; fi
}
created() { cast rpc eth_getTransactionReceipt "$(awk -v k="$1" '$1 == k { h = $2 } END { print h }' "$OUT")" | jq -r .contractAddress; }

echo "traffic: chain $CHAIN, $ROUNDS rounds" >&2
# --- setup
SEED=$(cast abi-encode 'f(uint256)' 5 | cut -c3-)
snd create-1559 "$A1" --private-key "$K1" --create "$PROBE_CODE$SEED"
snd create-legacy "$A2" --legacy --private-key "$K2" --create "$PROBE_CODE$SEED"
# cast builds no 0x76 create, so the 0x76 deploys through the CREATE2 deployer
C2=0x4e59b44847b379578588920ca78fbf26c0b4956c; SALT=$(fk salt)
PROBE2=0x$(cast keccak "0xff${C2#0x}${SALT#0x}$(cast keccak "$PROBE_CODE$SEED" | cut -c3-)" | cut -c27-)
snd create2-0x76 "$A3" --private-key "$K3" --tempo.fee-token PathUSD $C2 "$SALT${PROBE_CODE#0x}$SEED"
snd tip20-create "$A7" --private-key "$K7" 0x20fc000000000000000000000000000000000000 \
  'createToken(string,string,string,address,address,bytes32)' "Devnet Dollar" DDD USD $P "$A7" "$(fk ddd)"
settle
PROBE=$(created create-1559)
DDD=$(cast rpc eth_getTransactionReceipt "$(awk '$1 == "tip20-create" { print $2 }' "$OUT")" \
  | jq -r '[.logs[].address | select(startswith("0x20c0") and . != "'$P'")][0]')
echo "traffic: probe $PROBE, probe (0x76) $PROBE2, token DDD $DDD" >&2
ISSUER=$(cast keccak ISSUER_ROLE)
snd tip20-grant-role "$A7" --private-key "$K7" "$DDD" 'grantRole(bytes32,address)' "$ISSUER" "$A7"
AK1=$(fk access-key-1); AK1A=$(cast wallet address "$AK1")
snd keychain-authorize "$A8" --private-key "$K8" $KC \
  'authorizeKey(address,uint8,(uint64,bool,(address,uint256,uint64)[],bool,(address,(bytes4,address[])[])[]))' \
  "$AK1A" 0 "(18446744073709551615,true,[($P,100000000,0)],true,[])"
r=1; while [ $r -le "$ROUNDS" ]; do
  snd tip20-transfer "$A1" --private-key "$K1" $P 'transfer(address,uint256)' "$(fa "fresh-$r")" 50000000
  r=$((r + 1))
done
cast rpc --raw tempo_fundAddress "[\"$(fa faucet-1)\"]" 2> /dev/null | jq -r '.[]?' 2> /dev/null | while read -r h; do echo "faucet $h" >> "$OUT"; done
snd fee-setUserToken "$A5" --private-key "$K5" $FEEAMM 'setUserToken(address)' $AL
snd tip20-approve "$A6" --private-key "$K6" $P 'approve(address,uint256)' $DEX 1000000000000
settle
snd tip20-mint "$A7" --private-key "$K7" "$DDD" 'mint(address,uint256)' "$A7" 100000000000000
settle
for i in 1 2 3 4 5 6; do eval "a=\$A$i"; snd tip20-mint "$A7" --private-key "$K7" "$DDD" 'mint(address,uint256)' "$a" 1000000000000; done
snd tip20-mintWithMemo "$A7" --private-key "$K7" "$DDD" 'mintWithMemo(address,uint256,bytes32)' "$A8" 1000000000 "$(b32 genesis-mint)"
snd feeamm-mint "$A7" --private-key "$K7" $FEEAMM 'mint(address,address,uint256,address)' "$DDD" $P 1000000000 "$A7"
snd feeamm-mint "$A7" --private-key "$K7" $FEEAMM 'mint(address,address,uint256,address)' $BE $P 1000000000 "$A7"
snd dex-place "$A6" --private-key "$K6" $DEX 'place(address,uint128,bool,int16)' $AL 100000000 true 0
snd tip20-approve "$A3" --private-key "$K3" "$DDD" 'approve(address,uint256)' "$A4" 1000000000000
SO=$(timeout 60 cast wallet session create --root "$A9" --chain-id "$CHAIN" --expires 2h --scope $P \
  --spend-limit $P:100000000 --private-key "$K9" 2>&1) || true
SID=$(printf '%s\n' "$SO" | grep -o '0x[0-9a-f]\{64\}' | head -1)
[ -n "$SID" ] || echo "traffic: no session: $SO" >&2
settle

# --- rounds
r=1; while [ $r -le "$ROUNDS" ]; do
  FK=$(fk "fresh-$r"); FA=$(cast wallet address "$FK")
  snd legacy-155 "$A1" --legacy --private-key "$K1" "$PROBE" 'store(uint256,uint256)' $r $((r * 100))
  pre155 "$K2" $P "$(cast calldata 'transfer(address,uint256)' "$A3" $((1000 + r)))" 400000 "$A2"
  [ $((r % 3)) != 1 ] || snd create-legacy "$A2" --legacy --private-key "$K2" --create "$PROBE_CODE$SEED"
  snd eip2930 "$A3" --legacy --private-key "$K3" --access-list "[{\"address\":\"$PROBE\",\"storageKeys\":[\"$(printf '0x%064x' 1)\"]}]" \
    "$PROBE" 'ping(bytes32,bytes)' "$(b32 "round-$r")" 0x$(printf '%02x' $r)beef
  snd eip1559-accesslist "$A4" --private-key "$K4" --access-list "[{\"address\":\"$P\",\"storageKeys\":[]}]" \
    "$PROBE" 'many(uint256)' $((r % 4 + 1))
  snd eip1559 "$A5" --private-key "$K5" "$PROBE" 'clear(uint256)' $((r - 1))
  [ $((r % 2)) = 0 ] || snd create-1559 "$A5" --private-key "$K5" --create "$PROBE_CODE$(cast abi-encode 'f(uint256)' $r | cut -c3-)"
  # EIP-7702: the fresh account delegates to Probe in a tx A6 pays for, then
  # A6 calls it (the store lands in the fresh account's storage)
  AUTH=$(cast wallet sign-auth --private-key "$FK" --nonce 0 --chain "$CHAIN" "$PROBE")
  o7=$ok; snd eip7702 "$A6" --private-key "$K6" --gas-limit 2000000 --auth "$AUTH" "$FA" 'store(uint256,uint256)' 7 $r
  # self-delegation: the authorization's nonce is the tx's plus one
  if [ $((r % 2)) = 1 ]; then D=$PROBE2; k=eip7702-self; else D=0x0000000000000000000000000000000000000000; k=eip7702-undelegate; fi
  AUTH=$(cast wallet sign-auth --private-key "$K6" --nonce $(($(nn "$A6") + 1)) --chain "$CHAIN" $D)
  o=$ok; snd $k "$A6" --private-key "$K6" --gas-limit 600000 --auth "$AUTH" "$A6" 'count()'
  [ $ok = "$o" ] || bump "$A6"
  # reverts mined with status 0 (a fixed gas limit skips estimation)
  case $((r % 4)) in
    0) snd revert-reason "$A1" --private-key "$K1" --gas-limit 300000 "$PROBE" 'failReason(uint256)' $r;;
    1) snd revert-bare "$A2" --private-key "$K2" --gas-limit 300000 "$PROBE" 'failBare()';;
    2) snd revert-custom "$A3" --legacy --private-key "$K3" --gas-limit 300000 "$PROBE" 'failCustom(uint256)' $r;;
    3) snd revert-after-write "$A4" --private-key "$K4" --gas-limit 300000 "$PROBE" 'failAfterWrite(uint256)' $r;;
  esac
  bsnd revert-0x76-batch "$A5" --private-key "$K5" --tempo.fee-token PathUSD --gas-limit 900000 \
    --call "$P::transfer(address,uint256):$A1,1" --call "$PROBE::failReason(uint256):$r"
  # TIP-20
  snd tip20-transfer "$A1" --private-key "$K1" $P 'transfer(address,uint256)' "$A2" $((10 + r))
  snd tip20-transferWithMemo "$A2" --private-key "$K2" "$DDD" 'transferWithMemo(address,uint256,bytes32)' "$A3" $((20 + r)) "$(b32 "invoice-$r")"
  snd tip20-transferFrom "$A4" --private-key "$K4" "$DDD" 'transferFrom(address,address,uint256)' "$A3" "$A5" $((30 + r))
  snd tip20-approve "$A3" --private-key "$K3" $AL 'approve(address,uint256)' "$A4" $((40 + r))
  [ $((r % 4)) != 0 ] || snd tip20-burn "$A7" --private-key "$K7" "$DDD" 'burn(uint256)' 1000
  # Tempo 0x76
  snd tempo-feetoken-beta "$A5" --private-key "$K5" --tempo.fee-token BetaUSD $AL 'transfer(address,uint256)' "$A6" $((50 + r))
  snd tempo-feetoken-ddd "$A6" --private-key "$K6" --tempo.fee-token "$DDD" $P 'transfer(address,uint256)' "$A7" $((60 + r))
  snd tempo-noncekey-fresh - --private-key "$K7" --tempo.nonce-key $((NK + r)) --nonce 0 --tempo.fee-token AlphaUSD \
    "$PROBE" 'store(uint256,uint256)' $((2000 + r)) $r
  snd tempo-noncekey-reused - --private-key "$K7" --tempo.nonce-key $((NK + 77)) --nonce $((r - 1)) --tempo.fee-token PathUSD \
    $P 'transfer(address,uint256)' "$A1" $r
  snd tempo-expiring - --private-key "$K8" --tempo.expires 120 --tempo.fee-token PathUSD $P 'transfer(address,uint256)' "$A2" $((70 + r))
  bsnd tempo-batch "$A1" --private-key "$K1" --tempo.fee-token AlphaUSD \
    --call "$P::transfer(address,uint256):$A5,$r" --call "$DDD::transfer(address,uint256):$A6,$r" \
    --call "$PROBE::ping(bytes32,bytes):$(b32 "batch-$r"),0x$(printf '%04x' $r)"
  snd tempo-sponsored "$A2" --private-key "$K2" --tempo.fee-token PathUSD --tempo.sponsor "$A3" \
    --tempo.sponsor-signer "private-key://$K3" $P 'transfer(address,uint256)' "$A4" $((80 + r))
  snd tempo-keychain "$A8" --tempo.access-key "$AK1" --tempo.root-account "$A8" --tempo.fee-token PathUSD \
    $P 'transfer(address,uint256)' "$A5" $((90 + r))
  if [ -n "$SID" ]; then
    k=tempo-session; [ $r -gt 1 ] || k=tempo-keyauth
    snd $k "$A9" --tempo.session "$SID" --tempo.fee-token PathUSD $P 'transfer(address,uint256)' "$A6" $((100 + r))
  fi
  # the fresh account, delegated and funded, sends its own 0x76
  [ $ok = "$o7" ] || snd tempo-delegated-sender - --nonce 1 --private-key "$FK" --tempo.fee-token PathUSD $P 'transfer(address,uint256)' "$A1" 1
  # every 4th round, a burst: an expiring-nonce 0x76 from each of accounts 1..8 at once
  if [ $((r % 4)) = 0 ]; then
    for i in 1 2 3 4 5 6 7 8; do
      eval "key=\$K$i"; snd tempo-expiring-burst - --private-key "$key" --tempo.expires 120 $P 'transfer(address,uint256)' "$A9" $((r * 10 + i)) &
    done; wait
  fi
  echo "traffic: round $r sent, $(wc -l < "$OUT") txs so far" >&2
  sleep "$PACE"
  r=$((r + 1))
done
settle
# receipts: "<kind> <hash> <status> <type> <block>"
T=$(mktemp)
while read -r k h; do
  printf '%s %s %s\n' "$k" "$h" "$(receipt "$h" | jq -r 'if . == null then "none none none" else "\(.status) \(.type) \(.blockNumber)" end')"
done < "$OUT" > "$T"
mv "$T" "$OUT"
awk -v bad=$bad '{ n++; c[$1]++; if ($3 == "0x0") f++; if ($3 == "none") u++; t[$4]++ }
  END { printf "traffic: %d txs (%d status 0, %d unmined, %d not sent), types", n, f, u, bad;
        for (x in t) printf " %s=%d", x, t[x]; printf ", kinds %d\n", length(c) }' "$OUT"
