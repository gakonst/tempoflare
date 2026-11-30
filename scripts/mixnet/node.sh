#!/bin/sh
# The mixed devnet's node registry: one directory per node under
# MIXNET/run/<name>/ with one-line files
#   kind   tempo | zempo | tl-follow | tl-validator
#   role   validator | follower
#   rpc    HTTP JSON-RPC URL (tempo, zempo)
#   ports  TCP ports it listens on for p2p, consensus port first
#   cmd    shell command that runs the node in the foreground (absent for a
#          node another process manages, such as the shared Rust devnet's
#          validators: start/stop then refuse, and the fault tools skip it)
#   log    its log file (MIXNET/run/<name>/out unless given)
#   pid    pid of the running process group leader
# usage: scripts/mixnet/node.sh add <name> <kind> <role> <rpc|-> <ports|-> <log|-> [cmd...]
#        scripts/mixnet/node.sh start|stop|restart|status <name>
#        scripts/mixnet/node.sh list
# start runs cmd under setsid (its own process group, so stop ends the
# whole pipeline), appending to log; stop sends TERM then KILL to the group,
# then KILL to whatever else is left in its session.
set -eu
MIXNET=${MIXNET:-$HOME/mixnet}; RUN=$MIXNET/run
op=${1:-list}; [ $# -gt 0 ] && shift
alive() { [ -f "$1/pid" ] && kill -0 "$(cat "$1/pid")" 2> /dev/null; }
case $op in
add)
  n=$1 k=$2 r=$3 u=$4 p=$5 l=$6; shift 6
  d=$RUN/$n; mkdir -p "$d"
  echo "$k" > "$d/kind"; echo "$r" > "$d/role"
  if [ "$u" != - ]; then echo "$u" > "$d/rpc"; else rm -f "$d/rpc"; fi
  if [ "$p" != - ]; then echo "$p" | tr ',' ' ' > "$d/ports"; else rm -f "$d/ports"; fi
  if [ "$l" != - ]; then echo "$l" > "$d/log"; else echo "$d/out" > "$d/log"; fi
  if [ $# -gt 0 ]; then echo "$*" > "$d/cmd"; else rm -f "$d/cmd"; fi
  echo "added $n";;
start)
  d=$RUN/$1; [ -f "$d/cmd" ] || { echo "$1: no cmd (managed elsewhere)" >&2; exit 1; }
  if alive "$d"; then echo "$1 already running pid $(cat "$d/pid")"; exit 0; fi
  echo "=== start $(date -u +%FT%TZ)" >> "$(cat "$d/log")"
  # the wrapper logs how the node ended ("=== exit 141" is SIGPIPE)
  # the session leader writes its own pid: setsid(1) forks when its caller
  # leads a process group (a shell with job control), so $! may be a parent
  # that already exited, and a second start would then run a second signer
  rm -f "$d/pid"
  setsid sh -c "echo \$\$ > \"\$2\"; sh -c \"\$1\"; echo \"=== exit \$? \$(date -u +%FT%TZ)\"" mixnet-node "$(cat "$d/cmd")" "$d/pid" >> "$(cat "$d/log")" 2>&1 < /dev/null &
  i=0; while [ ! -s "$d/pid" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
  echo "$1 started pid $(cat "$d/pid" 2> /dev/null)";;
stop)
  d=$RUN/$1; [ -f "$d/cmd" ] || { echo "$1: no cmd (managed elsewhere)" >&2; exit 1; }
  if alive "$d"; then
    # procps kill: dash's builtin cannot signal a process group. It runs in
    # a session of its own: signalling the node's group from the caller's
    # group took the caller down too on the hosted Hand (a quorum test or a
    # soak would end with the node it stops)
    p=$(cat "$d/pid"); setsid -w env kill -s CONT -- "-$p" 2> /dev/null || true; setsid -w env kill -s TERM -- "-$p" 2> /dev/null || true
    i=0; while kill -0 "$p" 2> /dev/null && [ $i -lt 20 ]; do sleep 0.5; i=$((i + 1)); done
    setsid -w env kill -s KILL -- "-$p" 2> /dev/null || true
    # and the rest of its session: a process group of its own (a TL_PAR
    # worker tree, node/import.tl imp_px_spawn) is out of reach of the
    # group's KILL, and one left holds the node's ports
    setsid -w pkill -KILL -s "$p" 2> /dev/null || true
    i=0; while pgrep -s "$p" > /dev/null 2>&1 && [ $i -lt 20 ]; do sleep 0.1; i=$((i + 1)); done
    kill -0 "$p" 2> /dev/null && { echo "$1: pid $p survives" >&2; exit 1; }
    pgrep -s "$p" > /dev/null 2>&1 && { echo "$1: session $p survives: $(pgrep -s "$p" | tr '\n' ' ')" >&2; exit 1; }
    echo "=== stop $(date -u +%FT%TZ)" >> "$(cat "$d/log")"
  fi
  rm -f "$d/pid"; echo "$1 stopped";;
restart) "$0" stop "$1"; "$0" start "$1";;
status)
  d=$RUN/$1; s=down; alive "$d" && s="up pid $(cat "$d/pid")"
  [ -f "$d/cmd" ] || s="external"
  echo "$1 $(cat "$d/kind") $(cat "$d/role") $s";;
list) for d in "$RUN"/*/; do [ -d "$d" ] && "$0" status "$(basename "$d")"; done;;
*) echo "usage: node.sh add|start|stop|restart|status|list" >&2; exit 2;;
esac
