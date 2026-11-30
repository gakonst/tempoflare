# Helpers of the tests/node/rpc_pool scenarios (sourced with RPC and W set):
# ask NAME REQ sends REQ with every @X@ replaced by the id filter X got
# (NAME, unless "-", names the id the answer holds) and records it with the
# head it was answered at ("<head> <request>" in W/req, the answer in
# W/resp); send KIND RAW sends one raw transaction and, when the answer is a
# hash and KIND is "p" (it goes pending on a chain that mines it), waits for
# the block that mines it, so every later request sees a settled pool;
# pool asks txpool_status, _content, _inspect and _contentFrom(A0).
K0=ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
K1=59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d
K2=5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a
K3=7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6
FK=0x0000000000000000000000000000000000000000000000000000000000003039
A0=0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266
A1=0x70997970c51812dc3a010c7d01b50e0d17dc79c8
A3=0x90f79bf6eb2c4f870365e785982e1f101e93b906
P=0x20c0000000000000000000000000000000000000
T1=0x20c0000000000000000000000000000000000001
id=0
call() { curl -s -m 30 -X POST -H 'content-type: application/json' --data "$1" "$RPC"; }
head_() { printf '%d' "$(call '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' | jq -r .result)"; }
ask() {
  id=$((id + 1)); q=$2
  while read -r n v; do q=$(printf '%s' "$q" | sed "s/@$n@/$v/g"); done < "$W/ids"
  q=$(printf '%s' "$q" | sed "s/\"id\":0,/\"id\":$id,/g")
  h=$(head_)
  a=$(call "$q" | jq -c .)
  printf '%s %s\n' "$h" "$q" >> "$W/req"; printf '%s\n' "$a" >> "$W/resp"
  [ "$1" = - ] || printf '%s %s\n' "$1" "$(printf '%s' "$a" | jq -r .result)" >> "$W/ids"
  last=$a; lasth=$h
}
j() { printf '{"jsonrpc":"2.0","id":0,"method":"%s","params":[%s]}' "$1" "$2"; }
send() {
  ask - "$(j eth_sendRawTransaction "\"$2\"")"
  if [ "$1" = p ] && printf '%s' "$last" | jq -e .result > /dev/null; then
    n=0; while [ "$(head_)" = "$lasth" ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n + 1)); done
  fi
}
mk() { cast mktx --rpc-url "$RPC" --chain 1337 "$@"; }
pool() {
  ask - "$(j txpool_status '')"
  ask - "$(j txpool_content '')"
  ask - "$(j txpool_inspect '')"
  ask - "$(j txpool_contentFrom "\"$A0\"")"
}
