#!/bin/sh
# The follower's JSON-RPC (node/rpc.tl) against the Rust node, call by call,
# offline. Each fixture is a block stream for drivers/node_follow.tl, the
# requests scripts/node-rpc/queries.sh made for it and the Rust node's
# answers to them (scripts/node-rpc/record.sh): the follower imports the
# blocks ("H 0" keeps them for the RPC), answers every request as a
# "J <request>" line, and scripts/node-rpc/compare.sh matches each answer
# with Rust's (results exactly, after jq -S; errors by code).
#   presto_40m: mainnet blocks 40000000..40000039 (prestate lines, PRE=1;
#               25 txs: 0x76 TIP-20 transfers with memos, a 0x2 and two
#               legacy txs), state queries on the last block's accounts
#   moderato_43m: testnet blocks 43905946..43905955 (54 txs: 0x0, 0x2 and
#               0x76, sponsored ones among them, contract calls with logs)
#   presto_fin: mainnet blocks 48952906..48952935 as the live follower
#               reads them (scripts/node-follow/fetch-live.sh, FIN=1: each
#               block's finalization certificate, BLS-verified), with
#               consensus_getFinalization for every height
#   devnet_dev: a tempo v1.18.3 --dev chain (scripts/node-rpc/devnet.sh and
#               traffic.sh) from genesis to block 120, replayed with the full
#               state (STATE_FILES=full): 399 txs of every type (legacy with
#               and without EIP-155, 0x1, 0x2, 0x4 delegations, creates, 0x76
#               with fee tokens, nonce keys, expiring nonces, batches, a
#               sponsor, access keys), reverts mined with status 0, TIP-20,
#               fee AMM and DEX calls; state queries on every account and
#               slot the blocks touched, at the head
#   presto_wit: mainnet block 48965097 with its witness (W lines: the
#               parent state's trie nodes for every touched account and
#               slot, scripts/node-witness/fetch-recent.sh) on the prestate
#               build, and eth_getProof at it (rpc.tempo.xyz's answers): the
#               touched accounts and slots and absent slots of empty
#               storage prove exactly from the witness; absent keys whose
#               path leaves it (9 of 21) print proof_miss and prove from
#               proofs.txt.gz, the M lines of upstream's answers to them
#               (scripts/node-witness/fetch-proofs.sh); and the same
#               requests each after an eth_call (presto_wit_call): the
#               simulated block leaves the post-state trie in place
#   presto_wit2: mainnet block 49005803 the same way with 60 probes: its 20
#               touched accounts with their slots and three absent ones
#               each, and 20 untouched or absent accounts with five slots
#               each; proofs.txt.gz is fetch-proofs.sh's answer to the
#               witness-only run's proof_miss lines. Both also run without
#               M lines (witness_only: the misses counted) and with every M
#               node's last byte changed (forged: no forged node may be
#               served, so the count is witness_only's)
#   proof_*: devnet_dev's eth_getProof requests at the head (every account
#               and slot the blocks touched, absent ones, key forms, block
#               tags and errors) and at older blocks (every account each
#               block touched, at the block and its parent;
#               scripts/node-rpc/proof_queries.sh) with the answers of the
#               chain imported into tempo v1.18.3 run with
#               --rpc.eth-proof-window 5000 (devnet.sh NODE_ARGS), as rpc.tempo.xyz
#   hist_*: devnet_dev's calls and state reads at older blocks (each
#               block's first and last transaction as eth_call,
#               eth_estimateGas, eth_createAccessList, trace_call and
#               debug_traceCall at the block and its parent, all its
#               transactions as one trace_callMany at its parent, the
#               senders' and targets' state there, block ids by number, hash
#               and tag, unknown and future blocks;
#               scripts/node-rpc/hist_queries.sh) with the answers of the
#               chain imported into tempo v1.18.3, run on the state
#               positioned at the block (node/rpc.tl rh_goto)
#   more_*: the requests queries.sh gained after a fixture was recorded
#               (ONLY=more) with the Rust node's answers: the public RPCs for
#               the mainnet and moderato windows, the dev chain imported into
#               a fresh tempo v1.18.3 (scripts/node-rpc/devnet.sh import) for
#               devnet_dev, whose eth_syncing (an imported node reports its
#               stages) is left out
#   trace_*: debug_traceTransaction / debug_traceBlockByNumber / ByHash with
#               callTracer (withLog, onlyTopCall), prestateTracer (diffMode,
#               disableCode / disableStorage), 4byteTracer and noopTracer
#               (queries.sh ONLY=trace), recorded the same way
#   Each also checks tempo_forkSchedule against Rust's recorded answer,
#   read at the follower's head timestamp.
#   devnet_heads: head-relative calls on the devnet_dev chain at every
#               height H: the requests scripts/node-rpc/heads.sh makes for
#               H (eth_gasPrice, eth_maxPriorityFeePerGas, eth_blobBaseFee,
#               and the block, receipt, log, fee and state methods under
#               latest, pending, safe, finalized and earliest) with the
#               answers of a tempo v1.18.3 whose head was H (its blocks
#               1..H imported: scripts/node-rpc/heights.sh), asked right
#               after block H's R line; counted per method(tag)
# The per-method counts must equal tests/node/rpc/expected.txt (UPDATE=1
# rewrites it), so a lost match fails and a new one is recorded.
# usage: tests/node/rpc/run.sh <tlc>        (from the repository root)
set -eu
# every stored receipt's log list checks its encoding's round trip (node/rpc_logz.tl)
export TL_RPC_LZ_CHECK=1
TLC=$1
D=tests/node/rpc
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
sh scripts/node-follow/build.sh "$TLC" "$OUT/follow_pre" > /dev/null
STATE_FILES=full sh scripts/node-follow/build.sh "$TLC" "$OUT/follow_full" > /dev/null
: > "$OUT/actual"
for fx in presto_40m moderato_43m presto_fin devnet_dev presto_wit presto_wit2; do
  bin=$OUT/follow_pre
  case $fx in devnet_*) bin=$OUT/follow_full;; esac
  gzip -dc "$D/$fx/requests.jsonl.gz" > "$OUT/q"
  gzip -dc "$D/$fx/rust.jsonl.gz" > "$OUT/ref"
  # the requests added after a fixture was recorded (queries.sh ONLY=more)
  # with the Rust node's answers, recorded the same way
  # (more_*), and eth_getProof at the head (proof_*: scripts/node-rpc/proof_queries.sh)
  # and debug_trace* (trace_*: queries.sh ONLY=trace, every held block
  # re-executed over the state its import read, node/rpc_trace.tl)
  for x in more proof trace hist; do
    if [ -f "$D/$fx/${x}_requests.jsonl.gz" ]; then
      gzip -dc "$D/$fx/${x}_requests.jsonl.gz" >> "$OUT/q"
      gzip -dc "$D/$fx/${x}_rust.jsonl.gz" >> "$OUT/ref"
    fi
  done
  # upstream's proof nodes (M lines) for the paths the witness left
  touch "$OUT/m"; : > "$OUT/m"
  if [ -f "$D/$fx/proofs.txt.gz" ]; then gzip -dc "$D/$fx/proofs.txt.gz" > "$OUT/m"; fi
  { echo "H 0"; echo "Q 1000000 0"; gzip -dc "$D/$fx/stream.txt.gz"; cat "$OUT/m"; sed 's/^/J /' "$OUT/q"; } | "$bin" > "$OUT/log"
  grep '^rpc ' "$OUT/log" | cut -c5- > "$OUT/tl"
  grep '^summary' "$OUT/log" | tail -1 | sed -E 's/ (wall_ms|blocks_per_s_x100|mgas_per_s_x100|import_us_avg|lag_ms_avg|fin_us_avg|fin_us_max|[a-z_]*_us|[a-z_]*_ms)=[0-9]+//g' | sed "s|^|$fx: |" >> "$OUT/actual"
  MAX=3 sh scripts/node-rpc/compare.sh "$OUT/q" "$OUT/ref" "$OUT/tl" 2> "$OUT/mis" | sed "s|^|$fx: |" >> "$OUT/actual" || true
  # tempo_forkSchedule: Rust's answer (recorded at its own head) as it reads
  # at the follower's head timestamp: forks past it inactive, without an id
  if [ -f "$D/$fx/fork_schedule.json" ]; then
    { echo "H 0"; echo "Q 1000000 0"; gzip -dc "$D/$fx/stream.txt.gz"
      echo 'J {"jsonrpc":"2.0","id":1,"method":"tempo_forkSchedule","params":[]}'
      echo 'J {"jsonrpc":"2.0","id":2,"method":"eth_getBlockByNumber","params":["latest",false]}'; } | "$bin" | grep '^rpc ' | cut -c5- > "$OUT/fs"
    ts=$(sed -n 2p "$OUT/fs" | jq -r '.result.timestamp' | xargs printf '%d')
    jq -cS --argjson ts "$ts" '.schedule |= map(if .activationTime > $ts then (.active = false | del(.forkId)) else . end)
      | .active = ([.schedule[] | select(.active) | .name] | last)' "$D/$fx/fork_schedule.json" > "$OUT/fs_ref"
    if [ "$(sed -n 1p "$OUT/fs" | jq -cS .result)" = "$(cat "$OUT/fs_ref")" ]; then r=1; else r=0; fi
    echo "$fx: tempo_forkSchedule $r/1" >> "$OUT/actual"
    # eth_blockNumber: the last block of the stream (the Rust node's head at
    # that block; scripts/node-rpc/live.sh measures the live lag)
    last=$(gzip -dc "$D/$fx/stream.txt.gz" | awk '$1 == "B" { n = $2 } END { print n }')
    if [ "$(sed -n 2p "$OUT/fs" | jq -r '.result.number')" = "$(printf '0x%x' "$last")" ]; then r=1; else r=0; fi
    echo "$fx: eth_blockNumber $r/1" >> "$OUT/actual"
  fi
  # node/rpc_cache.tl: the block, receipt and log answers twice (the
  # second from the parts the first wrote) against the same answers
  # without the cache (the H line's fifth number 1), byte for byte
  grep -E '"method":"(eth_getBlockBy(Number|Hash)|eth_getTransactionReceipt|eth_getBlockReceipts|eth_getLogs)"' "$OUT/q" > "$OUT/cq" || :
  for nc in 0 1; do
    { echo "H 0 0 0 0 $nc"; echo "Q 1000000 0"; gzip -dc "$D/$fx/stream.txt.gz"; cat "$OUT/m"; sed 's/^/J /' "$OUT/cq"; sed 's/^/J /' "$OUT/cq"; } | "$bin" | grep '^rpc ' > "$OUT/c$nc" || :
  done
  echo "$fx: cache $(wc -l < "$OUT/c0") answers, $(cmp -s "$OUT/c0" "$OUT/c1" && echo identical || echo DIFFERENT)" >> "$OUT/actual"
  # node/rpc_memo.tl: the call, proof and trace answers twice (the second
  # from the kept bytes) against the same answers without it
  grep -E '"method":"(eth_call|eth_estimateGas|eth_getProof|eth_createAccessList|debug_trace[A-Za-z]*|trace_[A-Za-z]*)"' "$OUT/q" > "$OUT/mq" || :
  for nc in 0 1; do
    { echo "H 0 0 0 0 $nc"; echo "Q 1000000 0"; gzip -dc "$D/$fx/stream.txt.gz"; cat "$OUT/m"; sed 's/^/J /' "$OUT/mq"; sed 's/^/J /' "$OUT/mq"; } | "$bin" | grep '^rpc ' > "$OUT/k$nc" || :
  done
  echo "$fx: memo $(wc -l < "$OUT/k0") answers, $(cmp -s "$OUT/k0" "$OUT/k1" && echo identical || echo DIFFERENT)" >> "$OUT/actual"
done
# The witness fixtures without upstream's nodes (witness_only, with the
# proof_miss lines printed) and with forged ones (every M node's last byte
# changed: its hash no longer matches, so it must never be served)
for fx in presto_wit presto_wit2; do
  gzip -dc $D/$fx/requests.jsonl.gz > "$OUT/wq"
  gzip -dc $D/$fx/rust.jsonl.gz > "$OUT/wr"
  for v in witness_only forged; do
    : > "$OUT/m"
    if [ $v = forged ]; then gzip -dc $D/$fx/proofs.txt.gz | sed -E 's/0$/X/; s/[1-9a-f]$/0/; s/X$/1/' > "$OUT/m"; fi
    { echo "H 0"; echo "Q 1000000 0"; gzip -dc $D/$fx/stream.txt.gz; cat "$OUT/m"; sed 's/^/J /' "$OUT/wq"; } | "$OUT/follow_pre" > "$OUT/wl"
    grep '^rpc ' "$OUT/wl" | cut -c5- > "$OUT/wt"
    miss=$(grep -c '^proof_miss ' "$OUT/wl" || true)
    MAX=0 sh scripts/node-rpc/compare.sh "$OUT/wq" "$OUT/wr" "$OUT/wt" 2> /dev/null | grep eth_getProof | sed "s|^|${fx}_$v: |; s|$| proof_miss=$miss|" >> "$OUT/actual" || true
  done
done
# presto_wit_call: presto_wit's proofs, each after an eth_call
gzip -dc $D/presto_wit/requests.jsonl.gz > "$OUT/wq"
gzip -dc $D/presto_wit/rust.jsonl.gz > "$OUT/wr"
{ echo "H 0"; echo "Q 1000000 0"; gzip -dc $D/presto_wit/stream.txt.gz; gzip -dc $D/presto_wit/proofs.txt.gz
  sed 's/^/J {"jsonrpc":"2.0","id":0,"method":"eth_call","params":[{"to":"0x20c0000000000000000000000000000000000000","data":"0x18160ddd"},"latest"]}\nJ /' "$OUT/wq"; } |
  "$OUT/follow_pre" | grep '^rpc ' | cut -c5- | grep -v '^{"jsonrpc":"2.0","id":0,' > "$OUT/wt" || true
MAX=3 sh scripts/node-rpc/compare.sh "$OUT/wq" "$OUT/wr" "$OUT/wt" 2>> "$OUT/mis" | sed 's|^|presto_wit_call: |' >> "$OUT/actual" || true
# devnet_heads: each height's requests after its block's R line
gzip -dc $D/devnet_heads/requests.txt.gz > "$OUT/hq"
gzip -dc $D/devnet_dev/stream.txt.gz | awk -v Q="$OUT/hq" '
  BEGIN { while ((getline l < Q) > 0) { i = index(l, " "); h = substr(l, 1, i - 1); r[h] = r[h] "J " substr(l, i + 1) "\n" } }
  { print } $1 == "B" { n = $2 } $1 == "R" && (n in r) { printf "%s", r[n] }' > "$OUT/hs"
{ echo "H 0"; echo "Q 1000000 0"; cat "$OUT/hs"; } | "$OUT/follow_full" | grep '^rpc ' | cut -c5- > "$OUT/h_tl"
cut -d' ' -f2- "$OUT/hq" | jq -c '(.params | tostring | [match("latest|pending|safe|finalized|earliest"; "g").string] | unique | join(","))
  as $t | .method += (if $t == "" then "" else "(" + $t + ")" end)' > "$OUT/hq_lab"
gzip -dc $D/devnet_heads/rust.jsonl.gz > "$OUT/h_ref"
MAX=3 sh scripts/node-rpc/compare.sh "$OUT/hq_lab" "$OUT/h_ref" "$OUT/h_tl" 2>> "$OUT/mis" | sed 's|^|devnet_heads: |' >> "$OUT/actual" || true
# eth_call / eth_estimateGas through the follower's dispatcher: the
# tests/node/rpc_call fixture (a dev chain with J lines between its blocks)
# with "H 0" first; every answer must equal the Rust node's byte for byte.
{ echo "H 0"; gzip -dc tests/node/rpc_call/input.txt.gz; } | "$OUT/follow_full" | grep '^rpc ' | cut -c5- > "$OUT/rc_tl"
gzip -dc tests/node/rpc_call/expected.jsonl.gz > "$OUT/rc_ref"
gzip -dc tests/node/rpc_call/input.txt.gz | sed -n 's/^J //p' | jq -r .method > "$OUT/rc_m"
paste -d '\t' "$OUT/rc_m" "$OUT/rc_ref" "$OUT/rc_tl" | awk -F '\t' '{ t[$1]++; if ($2 == $3) m[$1]++ } END { for (k in t) printf "rpc_call: %s %d/%d\n", k, m[k], t[k] | "sort" }' >> "$OUT/actual"
# eth_createAccessList (node/rpc_access.tl): tests/node/rpc_access's
# requests on the same chain, the "0x5" ones after block 5 and the rest
# after block 9; every answer must equal the Rust node's byte for byte.
gzip -dc tests/node/rpc_access/requests.jsonl.gz > "$OUT/al_q"
grep '"0x5"\]}$' "$OUT/al_q" > "$OUT/al_mid" || true
grep -v '"0x5"\]}$' "$OUT/al_q" > "$OUT/al_fin" || true
{ echo "H 0"; gzip -dc tests/node/rpc_call/input.txt.gz | awk -v M="$OUT/al_mid" -v F="$OUT/al_fin" '
    /^J / { if (!m) { m = 1; while ((getline l < M) > 0) print "J " l } next }
    { print }
    END { while ((getline l < F) > 0) print "J " l }'; } | "$OUT/follow_full" | grep '^rpc ' | cut -c5- > "$OUT/al_tl"
cat "$OUT/al_mid" "$OUT/al_fin" | jq -r .method > "$OUT/al_m"
gzip -dc tests/node/rpc_access/rust.jsonl.gz | paste -d '\t' "$OUT/al_m" - "$OUT/al_tl" | awk -F '\t' '{ t[$1]++; if ($2 == $3) m[$1]++; else if (bad++ < 3) print "rpc_access mismatch " NR ": rust " substr($2, 1, 300) " tl " substr($3, 1, 300) > "/dev/stderr" } END { for (k in t) printf "rpc_access: %s %d/%d\n", k, m[k], t[k] | "sort" }' >> "$OUT/actual" 2>> "$OUT/mis"
# debug_traceCall / trace_call (node/rpc_trace_call.tl): tests/node/rpc_trace_call's
# requests on the same chain, those at "0x5" after block 5 and the rest
# after block 9; every answer must equal the Rust node's byte for byte.
gzip -dc tests/node/rpc_trace_call/requests.jsonl.gz > "$OUT/tc_q"
gzip -dc tests/node/rpc_trace_call/rust.jsonl.gz > "$OUT/tc_r"
jq -c '(.params | index("0x5")) != null' "$OUT/tc_q" | paste -d '\t' - "$OUT/tc_q" "$OUT/tc_r" | awk -F '\t' -v M="$OUT/tc_mid" -v F="$OUT/tc_fin" '
  $1 == "true" { print $2 "\t" $3 > M; next } { print $2 "\t" $3 > F }'
touch "$OUT/tc_mid" "$OUT/tc_fin"
{ echo "H 0"; gzip -dc tests/node/rpc_call/input.txt.gz | awk -v M="$OUT/tc_mid" -v F="$OUT/tc_fin" '
    /^J / { if (!m) { m = 1; while ((getline l < M) > 0) { sub(/\t.*/, "", l); print "J " l } } next }
    { print }
    END { while ((getline l < F) > 0) { sub(/\t.*/, "", l); print "J " l } }'; } | "$OUT/follow_full" | grep '^rpc ' | cut -c5- > "$OUT/tc_tl"
cat "$OUT/tc_mid" "$OUT/tc_fin" | paste -d '\t' - "$OUT/tc_tl" | awk -F '\t' '{ m = $1; sub(/.*"method":"/, "", m); sub(/".*/, "", m); t[m]++; if ($2 == $3) k[m]++; else if (bad++ < 3) print "rpc_trace_call mismatch " NR ": rust " substr($2, 1, 300) " tl " substr($3, 1, 300) > "/dev/stderr" } END { for (x in t) printf "rpc_trace_call: %s %d/%d\n", x, k[x], t[x] | "sort" }' >> "$OUT/actual" 2>> "$OUT/mis"
# The tracer's rare paths (tests/node/rpc_trace_edge, regen.sh): a dev chain
# of hand-assembled contracts (self-destructs, deep recursion, value without
# balance, CREATE2 collisions, nested reverts, precompile out of gas, halts),
# its txs and blocks traced every way and its calls traced at the head;
# every answer must equal the Rust node's byte for byte.
gzip -dc tests/node/rpc_trace_edge/requests.jsonl.gz > "$OUT/te_q"
{ echo "H 0"; gzip -dc tests/node/rpc_trace_edge/input.txt.gz; sed 's/^/J /' "$OUT/te_q"; } | "$OUT/follow_full" > "$OUT/te_log"
grep '^rpc ' "$OUT/te_log" | cut -c5- > "$OUT/te_tl"
echo "rpc_trace_edge: blocks state=ok $(grep -c '^blk [1-9].* state=ok' "$OUT/te_log")/$(grep -c '^blk [1-9]' "$OUT/te_log")" >> "$OUT/actual"
gzip -dc tests/node/rpc_trace_edge/rust.jsonl.gz | paste -d '\t' "$OUT/te_q" - "$OUT/te_tl" | awk -F '\t' '{ m = $1; sub(/.*"method":"/, "", m); sub(/".*/, "", m); t[m]++; if ($2 == $3) k[m]++; else if (bad++ < 3) print "rpc_trace_edge mismatch " NR ": rust " substr($2, 1, 300) " tl " substr($3, 1, 300) > "/dev/stderr" } END { for (x in t) printf "rpc_trace_edge: %s %d/%d\n", x, k[x], t[x] | "sort" }' >> "$OUT/actual" 2>> "$OUT/mis"
# A traced call past the tracer's frame table (exec/trace.tl TR_MAXF,
# 262,144 frames: a loop of STATICCALLs to the caller under 50M gas opens
# about 390,000) answers the response-size error with each tracer instead
# of stopping the follower, which then answers eth_chainId. reth keeps no
# frame table and answers such a trace in full while it fits its 160 MB
# response cap, so these answers are tl's own, not the Rust node's.
TX=0x00000000000000000000000000000000000f4a3e
TF='{"from":"0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266","to":"'$TX'","gas":"0x2faf080"}'
TO='{"'$TX'":{"code":"0x5b5f5f5f5f325afa505f56"}}'
{ echo "H 0"; gzip -dc tests/node/rpc_call/input.txt.gz | grep -v '^J '
  echo 'J {"jsonrpc":"2.0","id":1,"method":"debug_traceCall","params":['"$TF"',"latest",{"tracer":"callTracer","stateOverrides":'"$TO"'}]}'
  echo 'J {"jsonrpc":"2.0","id":2,"method":"debug_traceCall","params":['"$TF"',"latest",{"tracer":"prestateTracer","stateOverrides":'"$TO"'}]}'
  echo 'J {"jsonrpc":"2.0","id":3,"method":"trace_call","params":['"$TF"',["trace"],"latest",'"$TO"']}'
  echo 'J {"jsonrpc":"2.0","id":4,"method":"eth_chainId","params":[]}'; } | "$OUT/follow_full" | grep '^rpc ' | cut -c5- > "$OUT/tf_tl" || :
echo "rpc_trace_frames: size errors $(grep -c '"code":-32008' "$OUT/tf_tl")/3, then $(grep -c '"id":4,"result"' "$OUT/tf_tl") answer" >> "$OUT/actual"
# State and block overrides (node/rpc_override.tl): tests/node/rpc_override's
# requests on the rpc_call chain after block 9; byte for byte.
gzip -dc tests/node/rpc_override/requests.jsonl.gz > "$OUT/ov_q"
{ echo "H 0"; gzip -dc tests/node/rpc_call/input.txt.gz | grep -v '^J '; sed 's/^/J /' "$OUT/ov_q"; } | "$OUT/follow_full" | grep '^rpc ' | cut -c5- > "$OUT/ov_tl"
gzip -dc tests/node/rpc_override/rust.jsonl.gz | paste -d '\t' "$OUT/ov_q" - "$OUT/ov_tl" | awk -F '\t' '{ m = $1; sub(/.*"method":"/, "", m); sub(/".*/, "", m); t[m]++; if ($2 == $3) k[m]++; else if (bad++ < 3) print "rpc_override mismatch " NR ": rust " substr($2, 1, 300) " tl " substr($3, 1, 300) > "/dev/stderr" } END { for (x in t) printf "rpc_override: %s %d/%d\n", x, k[x], t[x] | "sort" }' >> "$OUT/actual" 2>> "$OUT/mis"
# debug_traceCall txIndex on the devnet_dev chain (tests/node/rpc_override idx_*)
gzip -dc tests/node/rpc_override/idx_requests.jsonl.gz > "$OUT/ix_q"
{ echo "H 0"; echo "Q 1000000 0"; gzip -dc $D/devnet_dev/stream.txt.gz; sed 's/^/J /' "$OUT/ix_q"; } | "$OUT/follow_full" | grep '^rpc ' | cut -c5- > "$OUT/ix_tl"
gzip -dc tests/node/rpc_override/idx_rust.jsonl.gz | paste -d '\t' "$OUT/ix_q" - "$OUT/ix_tl" | awk -F '\t' '{ t++; if ($2 == $3) k++; else if (bad++ < 3) print "rpc_override txIndex mismatch " NR ": rust " substr($2, 1, 300) " tl " substr($3, 1, 300) > "/dev/stderr" } END { printf "rpc_override: debug_traceCall txIndex (devnet_dev) %d/%d\n", k, t }' >> "$OUT/actual" 2>> "$OUT/mis"
# The trace capture ring follows the RPC's block window
# (node/rpc_trace_state.tl): presto_40m with a block ring of RB bytes
# ("H 0 RB": it keeps the newest few blocks and wraps). The summary's
# rpc_oldest / trace_oldest give the window; every by-number trace request
# for a block both keep must equal the Rust node's answer, one the block
# ring keeps but the capture lost must answer -32000 (historical state
# unavailable), and older ones are only counted.
gzip -dc $D/presto_40m/trace_rust.jsonl.gz > "$OUT/rg_r"
gzip -dc $D/presto_40m/trace_requests.jsonl.gz | paste -d '\t' - "$OUT/rg_r" \
  | grep -E '"method":"(debug_traceBlockByNumber|trace_block|trace_replayBlockTransactions)","params":\["0x' > "$OUT/rg_qr" || true
cut -f1 "$OUT/rg_qr" > "$OUT/rg_q"
cut -f2 "$OUT/rg_qr" | jq -cS 'if has("error") then {error: .error.code} else {result: .result} end' > "$OUT/rg_ref"
jq -r '[.method, (.params[0] | ltrimstr("0x") | explode | reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 else $c - 48 end)))] | @tsv' "$OUT/rg_q" > "$OUT/rg_mb"
for rb in 16384 32768; do
  { echo "H 0 $rb"; echo "Q 1000000 0"; gzip -dc $D/presto_40m/stream.txt.gz; sed 's/^/J /' "$OUT/rg_q"; } | "$OUT/follow_pre" > "$OUT/rg_log"
  sm=$(grep '^summary' "$OUT/rg_log" | tail -1)
  ro=$(echo "$sm" | sed -n 's/.* rpc_oldest=\([0-9]*\).*/\1/p'); to=$(echo "$sm" | sed -n 's/.* trace_oldest=\([0-9]*\).*/\1/p')
  echo "ring_$rb: $(echo "$sm" | grep -o 'rpc_oldest=.*' | sed 's/ trace_code_bytes=[0-9]*//')" >> "$OUT/actual"
  grep '^rpc ' "$OUT/rg_log" | cut -c5- | jq -cS 'if has("error") then {error: .error.code} else {result: .result} end' > "$OUT/rg_tl"
  paste -d '\t' "$OUT/rg_mb" "$OUT/rg_ref" "$OUT/rg_tl" | awk -F '\t' -v ro="$ro" -v to="$to" -v rb="$rb" '
    { m = $1; b = $2 + 0; n[m]++
      if (b >= ro && b >= to) { t[m]++; if ($3 == $4) k[m]++; else if (bad++ < 3) print "ring mismatch " m " " b ": rust " substr($3, 1, 200) " tl " substr($4, 1, 200) > "/dev/stderr" }
      else if (b >= ro) { u[m]++; if ($4 == "{\"error\":-32000}") uk[m]++ }
      else o[m]++ }
    END { for (x in n) printf "ring_%s: %s traced %d/%d, unavailable %d/%d, older %d\n", rb, x, k[x], t[x], uk[x], u[x], o[x] | "sort" }' >> "$OUT/actual" 2>> "$OUT/mis"
done
# The capture's code table is kept by reference (node/rpc_trace_state.tl):
# a code entry lives while a block in the capture ring read it, and a block
# whose code does not fit the table drops the capture's oldest blocks first.
# presto_fin (30 blocks) and moderato_43m (10) with every block kept
# ("H 0 0 CB": a code table of CB bytes): the table stays within CB, every
# by-number trace of a block the capture keeps equals the Rust node's
# answer, and one whose code went answers -32000 like a lost block.
for spec in presto_fin:32768 presto_fin:57344 moderato_43m:40960; do
  fx=${spec%:*}; cb=${spec#*:}
  gzip -dc $D/$fx/trace_rust.jsonl.gz > "$OUT/cc_r"
  gzip -dc $D/$fx/trace_requests.jsonl.gz | paste -d '\t' - "$OUT/cc_r" \
    | grep -E '"method":"(debug_traceBlockByNumber|trace_block|trace_replayBlockTransactions)","params":\["0x' > "$OUT/cc_qr" || true
  cut -f1 "$OUT/cc_qr" > "$OUT/cc_q"
  cut -f2 "$OUT/cc_qr" | jq -cS 'if has("error") then {error: .error.code} else {result: .result} end' > "$OUT/cc_ref"
  jq -r '[.method, (.params[0] | ltrimstr("0x") | explode | reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 else $c - 48 end)))] | @tsv' "$OUT/cc_q" > "$OUT/cc_mb"
  { echo "H 0 0 $cb"; echo "Q 1000000 0"; gzip -dc $D/$fx/stream.txt.gz; sed 's/^/J /' "$OUT/cc_q"; } | "$OUT/follow_pre" > "$OUT/cc_log"
  sm=$(grep '^summary' "$OUT/cc_log" | tail -1)
  ro=$(echo "$sm" | sed -n 's/.* rpc_oldest=\([0-9]*\).*/\1/p'); to=$(echo "$sm" | sed -n 's/.* trace_oldest=\([0-9]*\).*/\1/p')
  cbytes=$(echo "$sm" | sed -n 's/.* trace_code_bytes=\([0-9]*\).*/\1/p')
  if [ "$cbytes" -le "$cb" ]; then within=1; else within=0; fi
  echo "code_${fx}_$cb: $(echo "$sm" | grep -o 'rpc_oldest=.*') within=$within" >> "$OUT/actual"
  grep '^rpc ' "$OUT/cc_log" | cut -c5- | jq -cS 'if has("error") then {error: .error.code} else {result: .result} end' > "$OUT/cc_tl"
  paste -d '\t' "$OUT/cc_mb" "$OUT/cc_ref" "$OUT/cc_tl" | awk -F '\t' -v ro="$ro" -v to="$to" -v tag="${fx}_$cb" '
    { m = $1; b = $2 + 0; n[m]++
      if (b >= ro && b >= to) { t[m]++; if ($3 == $4) k[m]++; else if (bad++ < 3) print "code table mismatch " m " " b ": rust " substr($3, 1, 200) " tl " substr($4, 1, 200) > "/dev/stderr" }
      else if (b >= ro) { u[m]++; if ($4 == "{\"error\":-32000}") uk[m]++ }
      else o[m]++ }
    END { for (x in n) printf "code_%s: %s traced %d/%d, unavailable %d/%d, older %d\n", tag, x, k[x], t[x], uk[x], u[x], o[x] | "sort" }' >> "$OUT/actual" 2>> "$OUT/mis"
done
# The read workers (node/rpc_workers.tl): devnet_dev's requests over HTTP,
# one at a time, from a follower with 4 workers (H <port> 0 0 4) once it
# holds the chain, through drivers/rpc_bench.tl's dump mode: the same
# answers as the J lines; then 8 connections of head reads kept busy while
# the chain imports again in a fresh follower, a generation per block, every
# request answered.
"$TLC" build0 src-tl/rt.tl src-tl/lib/mem.tl src-tl/lib/layout.tl src-tl/node/hex.tl src-tl/sys.tl src-tl/drivers/rpc_bench.tl -o "$OUT/rpc_bench"
P=$(( 20000 + $$ % 20000 ))
fx=devnet_dev
: > "$OUT/q"; : > "$OUT/ref"
for x in "" more_ proof_ trace_ hist_; do
  if [ -f "$D/$fx/${x}requests.jsonl.gz" ]; then
    gzip -dc "$D/$fx/${x}requests.jsonl.gz" >> "$OUT/q"
    gzip -dc "$D/$fx/${x}rust.jsonl.gz" >> "$OUT/ref"
  fi
done
last=$(gzip -dc "$D/$fx/stream.txt.gz" | awk '$1 == "B" { n = $2 } END { printf "0x%x", n }')
echo 'bn {"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' > "$OUT/bnq"
rpcw_head() { # the follower's head once it answers (empty before)
  "$OUT/rpc_bench" "$P" 1 1 1 1 < "$OUT/bnq" 2> /dev/null | jq -r '.result // empty' 2> /dev/null || :; }
rm -f "$OUT/wdone"
{ echo "H $P 0 0 4"; echo "Q 1000000 0"; gzip -dc "$D/$fx/stream.txt.gz"
  while [ ! -e "$OUT/wdone" ]; do sleep 0.1; done; } | "$OUT/follow_full" > "$OUT/wlog" &
i=0; until [ "$(rpcw_head)" = "$last" ] || [ $i -gt 600 ]; do sleep 0.1; i=$((i + 1)); done
sed 's/^/q /' "$OUT/q" | "$OUT/rpc_bench" "$P" 1 "$(wc -l < "$OUT/q")" 0 1 > "$OUT/wtl" || :
touch "$OUT/wdone"; wait
MAX=3 sh scripts/node-rpc/compare.sh "$OUT/q" "$OUT/ref" "$OUT/wtl" 2>> "$OUT/mis" | grep 'rpc parity' | sed "s|^|workers $fx: |" >> "$OUT/actual" || true
rm -f "$OUT/wdone"
{ echo "H $P 0 0 4"; echo "Q 1000000 0"
  gzip -dc "$D/$fx/stream.txt.gz" | awk '{ print } $1 == "R" { fflush(); system("sleep 0.01") }'
  while [ ! -e "$OUT/wdone" ]; do sleep 0.1; done; } | "$OUT/follow_full" > "$OUT/wlog" &
i=0; until [ -n "$(rpcw_head)" ] || [ $i -gt 600 ]; do sleep 0.1; i=$((i + 1)); done
{ cat "$OUT/bnq"; echo 'blk {"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["latest",true]}'; } > "$OUT/lq"
"$OUT/rpc_bench" "$P" 8 4000 < "$OUT/lq" | awk '$1 == "T" { printf "workers devnet_dev import: %d answered\n", $2 }' >> "$OUT/actual" || :
touch "$OUT/wdone"; wait
if [ "${UPDATE:-0}" = 1 ]; then cp "$OUT/actual" $D/expected.txt; fi
if ! diff -u $D/expected.txt "$OUT/actual"; then cat "$OUT/mis" >&2; exit 1; fi
grep 'rpc parity' "$OUT/actual" | tr '\n' ' ' | sed 's/ $//'; echo
