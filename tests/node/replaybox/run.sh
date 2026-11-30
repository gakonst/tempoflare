#!/bin/sh
# The box tooling's non-network parts (scripts/node-replay/box-setup.sh,
# box-run.sh, tempo-snap.sh; docs/ARCHITECTURE.md, Node): the scripts
# parse, senders.sh's splitter does not deadlock on long lines, and
# box-run.sh replays presto blocks 1..39 from the pinned genesis vector through scripts/node-replay/run.sh, with SENDERS=2 sender workers,
# against a stand-in RPC (a curl on PATH that answers eth_blockNumber and
# batched debug_getRawBlock from the vector's R lines): first to block 20
# with snapshots every 10 blocks, then resuming from that snapshot to 39.
# Every block must be all ok, the snapshots must carry their block numbers
# (box-run.sh block) and keep the newest KEEP (box-run.sh keep).
# usage: tests/node/replaybox/run.sh <tlc>   (from the repository root)
# Exits 1 on any failure.
set -eu
TLC=$1
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
fail=0; n=0
ok() { n=$((n + 1)); if [ "$1" = 1 ]; then echo "ok   $2"; else echo "FAIL $2"; fail=1; fi; }
s=1; for f in box-setup.sh box-run.sh tempo-snap.sh run.sh fetch.sh senders.sh state-lines.sh; do sh -n "scripts/node-replay/$f" || s=0; done
ok "$s" "scripts parse"
# senders.sh's splitter with three short lines then one of 400 kB per round
# and cat as the workers: a line for worker 0 left in the splitter's buffer
# while it blocks on worker 3 (whose output paste is not reading yet) hangs
# the pipeline; every line must come back, in order
awk 'BEGIN { s = ""; while (length(s) < 400000) s = s "0123456789abcdef"; for (i = 0; i < 16; i++) if (i % 4 == 3) print i " " s; else print i " short" }' > "$OUT/sp.in"
printf '#!/bin/sh\nexec cat\n' > "$OUT/cat.sh"; chmod +x "$OUT/cat.sh"
{ timeout 60 sh scripts/node-replay/senders.sh run "$OUT/cat.sh" 4 < "$OUT/sp.in" || :; } | grep -v '^$' > "$OUT/sp.out" || :
ok "$(cmp -s "$OUT/sp.in" "$OUT/sp.out" && echo 1)" "sender split with long lines: $(wc -l < "$OUT/sp.out") of 16 lines back in order"
D=$OUT/d; mkdir -p "$D/bin"
STATE_FILES=full sh scripts/node-follow/build.sh "$TLC" "$D/bin/node_follow" > /dev/null
sh scripts/node-replay/senders.sh build "$TLC" "$D/bin/node_senders"
# the stand-in RPC: blocks 0..39 (the vector's R lines, in order), head 39
gzip -dc tests/node/vectors/presto_genesis.txt.gz | awk '/^R / { h = $2; sub(/^0x/, "", h); print "0x" h }' | jq -R . | jq -s . > "$OUT/blocks.json"
mkdir -p "$OUT/path"
cat > "$OUT/path/curl" << 'EOF'
#!/bin/sh
o=; d=
while [ $# -gt 0 ]; do
  case $1 in -o) o=$2; shift 2 ;; --data|-d) d=$2; shift 2 ;; -m|-H|-X|-w) shift 2 ;; *) shift ;; esac
done
case $d in @*) d=$(cat "${d#@}") ;; esac
r=$(printf '%s' "$d" | jq -c --slurpfile b "$STUB_BLOCKS" '
  def num: .[2:] | ascii_downcase | explode | reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 else $c - 48 end));
  def one: if .method == "eth_blockNumber" then {jsonrpc: "2.0", id, result: "0x27"}
    else {jsonrpc: "2.0", id, result: $b[0][.params[0] | num]} end;
  if type == "array" then map(one) else one end') || exit 22
if [ -n "$o" ]; then printf '%s\n' "$r" > "$o"; else printf '%s\n' "$r"; fi
EOF
chmod +x "$OUT/path/curl"
export PATH="$OUT/path:$PATH" STUB_BLOCKS="$OUT/blocks.json"
sm() { grep '^summary ' "$D/A.log" | tail -1; }
# fetch.sh exits 0 after a complete fetch (its EXIT trap kills workers that
# already finished: that kill fails, and under set -e must not set the exit status)
st=0; JOBS=3 CHUNK=5 REQ=2 sh scripts/node-replay/fetch.sh http://stub 1 12 > "$OUT/f.out" 2> "$OUT/f.err" || st=$?
ok "$( [ "$st" = 0 ] && [ "$(wc -l < "$OUT/f.out")" = 12 ] && echo 1)" "fetch.sh 1..12: exit $st, $(wc -l < "$OUT/f.out") of 12 R lines"
D=$D RPC=http://stub FOLLOW=0 SENDERS=2 SNAP_EVERY=10 KEEP=2 sh scripts/node-replay/box-run.sh 20 2> "$OUT/r1.err" || true
ok "$(sm | grep -q ' all_ok=21 ' && tail -1 "$D/A.log" | grep -q '^exit=0 ' && echo 1)" "replay 0..20 with 2 sender workers: all ok ($(sm | grep -o 'all_ok=[0-9]*'))"
ok "$( [ "$(sh scripts/node-replay/box-run.sh block "$D/snap.bin")" = 20 ] && echo 1)" "snapshot at block 20"
ok "$( [ "$(ls "$D/snaps")" = "$(printf "snap-20.bin")" ] && echo 1)" "snapshots kept: $(ls "$D/snaps" | tr '\n' ' ')"
D=$D RPC=http://stub FOLLOW=0 SENDERS=2 SNAP_EVERY=10 KEEP=2 sh scripts/node-replay/box-run.sh 39 2> "$OUT/r2.err" || true
ok "$(grep -q 'resuming from .* at block 21' "$D/A.log" && grep -q '^snapshot_load .*snapshot_root=ok' "$D/A.log" && sm | grep -q ' all_ok=19 ' && echo 1)" "resumed from block 20: 21..39 all ok ($(sm | grep -o 'all_ok=[0-9]*'))"
ok "$( [ "$(sh scripts/node-replay/box-run.sh block "$D/snap.bin")" = 39 ] && [ "$(ls "$D/snaps")" = "$(printf "snap-20.bin\nsnap-39.bin")" ] && echo 1)" "snapshot at block 39, newest 2 kept: $(ls "$D/snaps" | tr '\n' ' ')"
ok "$( [ "$(grep -c '^run [^ ]* commit [0-9a-f]' "$D/runs.txt")" = 2 ] && head -1 "$D/A.log" | grep -q '^run ' && echo 1)" "each run recorded its run line (runs.txt, A.log)"
sh scripts/node-replay/box-run.sh keep "$D/snap.bin" "$D/snaps" 1
ok "$( [ "$(ls "$D/snaps")" = snap-39.bin ] && echo 1)" "keep 1: $(ls "$D/snaps" | tr "\n" " ")"
[ "$fail" = 0 ] || { tail -n 5 "$D/A.log" "$OUT"/r*.err >&2; exit 1; }
echo "$n checks"
