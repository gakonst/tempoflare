#!/bin/sh
# Shows that finalization depends on given validators: stops the OFF nodes
# (so that exactly a quorum is left), checks the chain still finalizes for
# SECS, then stops the CRIT node too and checks it stalls, restarts CRIT and
# checks it resumes within RESUME seconds (and logs how long that took),
# then restarts the OFF nodes. Each step logs the finalized height of a
# tempo validator that is neither OFF nor CRIT to MIXNET/quorum.log (a
# follower's head lags behind a stall, so it is never the witness); exits 1
# when a phase does not behave as expected.
# usage: scripts/mixnet/quorum-test.sh "<OFF names>" <CRIT name> [secs]
# env: MIXNET (default ~/mixnet/net), RPC (default: the first registered
#      tempo validator that is not OFF or CRIT), RESUME (default 300),
#      WITNESS (a tl-validator node that is not OFF or CRIT: its log's
#      highest "F ... n=<height>" is the finalized height instead of an
#      RPC's; the default when every tempo validator is OFF or CRIT)
set -u
OFF=$1; CRIT=$2; SECS=${3:-90}; RESUME=${RESUME:-300}
D=$(cd "$(dirname "$0")" && pwd); N="$D/node.sh"
export MIXNET=${MIXNET:-$HOME/mixnet/net}
if [ -z "${RPC:-}" ]; then
  for d in "$MIXNET"/run/*/; do n=$(basename "$d"); case " $OFF $CRIT " in *" $n "*) continue;; esac
    [ "$(cat "$d/kind" 2> /dev/null)" = tempo ] && [ "$(cat "$d/role" 2> /dev/null)" = validator ] &&
      [ -f "$d/rpc" ] && { RPC=$(cat "$d/rpc"); break; }; done
fi
if [ -z "${RPC:-}" ] && [ -z "${WITNESS:-}" ]; then
  for d in "$MIXNET"/run/*/; do n=$(basename "$d"); case " $OFF $CRIT " in *" $n "*) continue;; esac
    [ "$(cat "$d/kind" 2> /dev/null)" = tl-validator ] && { WITNESS=$n; break; }; done
fi
[ -n "${RPC:-}" ] || [ -n "${WITNESS:-}" ] || { echo "quorum-test: no tempo or tl validator left to watch" >&2; exit 2; }
if [ -n "${WITNESS:-}" ]; then
  WL=$(cat "$MIXNET/run/$WITNESS/log" 2> /dev/null || echo "$MIXNET/run/$WITNESS/out"); RPC="log:$WITNESS"
  fin() { awk '$1 == "F" { for (i = 4; i <= NF; i++) if ($i ~ /^n=/ && substr($i, 3) + 0 > m) m = substr($i, 3) + 0 } END { print m + 0 }' "$WL"; }
else
fin() { curl -s -m 5 -X POST -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["finalized",false]}' "$RPC" |
  jq -r '.result.number // "0x0"' | xargs printf '%d'; }
fi
L=$MIXNET/quorum.log; bad=0
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$L"; }
log "start off=[$OFF] crit=$CRIT rpc=$RPC fin=$(fin)"
for n in $OFF; do "$N" stop "$n" > /dev/null; done
a=$(fin); log "stopped [$OFF] fin=$a"; sleep "$SECS"; b=$(fin)
log "quorum incl. $CRIT for ${SECS}s: fin $a -> $b (+$((b - a)))"; [ "$b" -gt "$a" ] || { log "FAIL: no progress with $CRIT in quorum"; bad=1; }
"$N" stop "$CRIT" > /dev/null; sleep 5; a=$(fin); sleep "$SECS"; b=$(fin)
log "without $CRIT for ${SECS}s: fin $a -> $b (+$((b - a)))"; [ "$b" -le "$((a + 1))" ] || { log "FAIL: finalized without $CRIT"; bad=1; }
"$N" start "$CRIT" > /dev/null; a=$(fin); t=0
while [ "$(fin)" -le "$a" ] && [ "$t" -lt "$RESUME" ]; do sleep 5; t=$((t + 5)); done
b=$(fin)
if [ "$b" -gt "$a" ]; then
  log "$CRIT restarted: finality resumed after ${t}s (fin $a -> $b)"
  a=$b; sleep "$SECS"; b=$(fin); log "$CRIT back, next ${SECS}s: fin $a -> $b (+$((b - a)))"
  [ "$b" -gt "$a" ] || { log "FAIL: finality stopped again after $CRIT came back"; bad=1; }
else log "FAIL: no progress within ${RESUME}s of restarting $CRIT"; bad=1; fi
for n in $OFF; do "$N" start "$n" > /dev/null; done
sleep 30; log "restarted [$OFF] fin=$(fin) result=$([ $bad = 0 ] && echo PASS || echo FAIL)"
exit $bad
