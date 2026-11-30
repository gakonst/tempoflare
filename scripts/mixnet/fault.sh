#!/usr/bin/env bash
# Fault injection for the mixed devnet, on nodes of the registry
# (MIXNET/run, scripts/mixnet/node.sh). Only nodes with a cmd file (managed
# by node.sh) are signalled, moved or delayed; external nodes (no cmd, such
# as the shared Rust devnet's validators) only appear as the far side of a
# partition or isolation. Every network rule lives in a dedicated iptables
# chain MIXNET (filter and mangle tables, jumped to from OUTPUT); heal
# removes exactly that chain.
#
#   kill <name>               SIGKILL its whole process group
#   start <name>              node.sh start, then join its cgroup
#   restart <name>            node.sh stop + start, then join its cgroup
#   pause <name> [secs]       SIGSTOP the group; with secs (> 0), SIGCONT
#                             after secs (stays in the foreground; Ctrl-C
#                             resumes it at once)
#   resume <name>             SIGCONT
#   partition <a,..> <b,..>   drop TCP between the groups in both directions
#   isolate <name>            partition <name> from every other node
#   delay <name> <ms> [jit]   stall the node ms (+- jit) out of every PERIOD
#                             ms (see delay() below: no qdiscs in this kernel)
#   undelay [name]            remove one node's delay, or all
#   loss <name> <pct>         drop pct% of the TCP packets the node sends
#   heal-net                  remove partitions and loss only (flush the chain)
#   heal [--start]            remove every MIXNET rule, delay and loss, resume
#                             paused nodes; --start also starts managed nodes
#                             that are down
#   status                    rules, delays, loss, paused nodes, node states
#
# How a partition holds on one host (everything is 127.0.0.1): each managed
# node's processes move into the cgroup v2 /sys/fs/cgroup/mixnet/<name>
# (children inherit it). New connections: packets from a group-A cgroup to
# any listen port of group B (p2p ports and rpc port) are dropped, and the
# reverse, so neither side can dial the other (the dialer's SYN never
# leaves). When B holds external nodes (which can't be moved), packets to
# A's p2p ports from any process outside A's cgroups are dropped instead.
# Connections already open: their 4-tuples (ss -tnp, owners mapped to
# nodes by pid) get DROP rules in both directions, so they go silent at
# once (the kernel here refuses ss -K). Nodes in neither group stay
# connected to both. A restarted node rejoins its cgroup, so rules hold.
# Root work is batched into one sudo per command (iptables-restore
# --noflush), since each iptables run is slow on a loaded host.
# Every fault is appended to MIXNET/faults.log.
# env: MIXNET (~/mixnet), IPT (/usr/sbin/iptables)
set -u
export LC_ALL=C
D=$(cd "$(dirname "$0")" && pwd)
. "$D/reg.sh"
S=$MIXNET/fault; mkdir -p "$S"
FLOG=$MIXNET/faults.log
CH=MIXNET
IPR=${IPT}-restore
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
: > "$W/pre"; : > "$W/filter"; : > "$W/mangle"; : > "$W/post"

log() { echo "$(now) $*" >> "$FLOG"; echo "$*"; }
die() { echo "fault.sh: $*" >&2; exit 1; }
have() { [ -d "$RUN/$1" ] && [ -f "$RUN/$1/kind" ]; }
need_managed() { have "$1" || die "no node $1"; reg_managed "$1" || die "$1 is external (no cmd): not faulted"; }

# queue: root shell lines before the rules (cgroups), rules per table, root
# shell lines after them (tc); apply runs it all under one sudo
pre() { echo "$*" >> "$W/pre"; }
post() { echo "$*" >> "$W/post"; }
rule() { local t=$1; shift; echo "-A $CH $*" >> "$W/$t"; }
apply() {
  {
    echo "set +e"
    cat "$W/pre"
    echo "for t in filter mangle; do"
    echo "  $IPT -w -t \$t -nL $CH > /dev/null 2>&1 || $IPT -w -t \$t -N $CH"
    echo "  $IPT -w -t \$t -C OUTPUT -j $CH 2> /dev/null || $IPT -w -t \$t -I OUTPUT 1 -j $CH"
    echo "done"
    if [ -s "$W/filter" ] || [ -s "$W/mangle" ]; then
      echo "$IPR -w --noflush << 'EOF'"
      [ -s "$W/filter" ] && { echo "*filter"; cat "$W/filter"; echo COMMIT; }
      [ -s "$W/mangle" ] && { echo "*mangle"; cat "$W/mangle"; echo COMMIT; }
      echo "EOF"
      echo 'r=$?; [ $r -eq 0 ] || echo "iptables-restore failed ($r)" >&2'
    fi
    cat "$W/post"
  } > "$W/root.sh"
  sudo sh "$W/root.sh"
  : > "$W/pre"; : > "$W/filter"; : > "$W/mangle"; : > "$W/post"
}
cg() { reg_cg_lines "$1" >> "$W/pre" || true; }

# drop_to MATCH... -- PORTS...: DROP tcp matching MATCH to any of PORTS
drop_to() {
  local m="" i l
  while [ $# -gt 0 ] && [ "$1" != -- ]; do m="$m $1"; shift; done
  shift
  local -a p=("$@")
  for ((i = 0; i < ${#p[@]}; i += 15)); do
    l=$(IFS=,; echo "${p[*]:i:15}")
    rule filter "-p tcp$m -m multiport --dports $l -j DROP"
  done
}
pids_of() { if reg_managed "$1"; then reg_pids "$1"; else reg_ext_pids "$1"; fi; }

# estab_proc <pid>...: "S <local> <peer> pid=<pid>" for each established
# IPv4 TCP connection of the pids, from /proc (as ss -tnp would, where ss
# is missing)
estab_proc() {
  local x f i
  { for x in "$@"; do
      for f in /proc/"$x"/fd/*; do
        i=$(readlink "$f" 2> /dev/null) || continue
        case $i in "socket:["*) echo "I ${i//[!0-9]/} $x" ;; esac
      done
    done
    cat /proc/net/tcp; } | awk '
    function hx(h,   v, k, c) { v = 0; for (k = 1; k <= length(h); k++) { c = index("0123456789ABCDEF", toupper(substr(h, k, 1))) - 1; v = v * 16 + c }; return v }
    function ad(a,   ip, pt) { split(a, ip, ":"); pt = hx(ip[2]); a = ip[1]
      return hx(substr(a, 7, 2)) "." hx(substr(a, 5, 2)) "." hx(substr(a, 3, 2)) "." hx(substr(a, 1, 2)) ":" pt }
    $1 == "I" { own[$2] = $3; next }
    $4 == "01" && ($10 in own) { print "S", ad($2), ad($3), "pid=" own[$10] }'
}

# cut_pairs: "P <pid> A|B" lines (each side's pids), then "S <local>
# <peer> ... pid=<pid> ..." lines (ss -Htnp, or estab_proc) -> "<A end> <B
# end>" for every connection between the sides, by its 4-tuple: a listen
# address is the local end of one connection per peer that dialed it, so
# keying connections by local address alone cut only the last of them and
# an "isolated" node stayed connected to the peers that had dialed it.
cut_pairs() {
  awk '
    $1 == "P" { g[$2] = $3; next }
    { loc = $2; peer = $3; own = ""
      s = $0; while (match(s, /pid=[0-9]+/)) { p = substr(s, RSTART + 4, RLENGTH - 4); if (p in g) own = g[p]; s = substr(s, RSTART + RLENGTH) }
      if (own != "") side[loc] = own
      nc++; cl[nc] = loc; cp[nc] = peer }
    END { for (i = 1; i <= nc; i++) { l = cl[i]; r = cp[i]
        if (!(l in side) || !(r in side) || side[l] == side[r]) continue
        if (side[l] == "B") { t = l; l = r; r = t }
        if (!((l, r) in done)) { done[l, r] = 1; print l, r } } }'
}

# DROP both directions of every established TCP connection between a
# process of group A and one of group B (A and B: names, space separated)
cut_existing() {
  local a="$1" b="$2" n x l r
  { for n in $a; do for x in $(pids_of "$n"); do echo "P $x A"; done; done
    for n in $b; do for x in $(pids_of "$n"); do echo "P $x B"; done; done
    if command -v ss > /dev/null; then
      ss -Htnp state established 2> /dev/null | awk '{ print "S", $3, $4, $0 }'
    else
      estab_proc $(for n in $a $b; do pids_of "$n"; done)
    fi
  } | cut_pairs > "$W/cuts"
  while read -r l r; do
    local la=${l%:*} lp=${l##*:} ra=${r%:*} rp=${r##*:}
    case $la$ra in *[!0-9.]*) continue ;; esac   # IPv4 only
    rule filter "-p tcp -s $la --sport $lp -d $ra --dport $rp -j DROP"
    rule filter "-p tcp -s $ra --sport $rp -d $la --dport $lp -j DROP"
    echo "  cut $l <-> $r"
  done < "$W/cuts"
}

partition() {
  local -a A=() B=()
  IFS=, read -r -a A <<< "$1"; IFS=, read -r -a B <<< "$2"
  local n ext_a=0 ext_b=0
  for n in "${A[@]}" "${B[@]}"; do have "$n" || die "no node $n"; done
  for n in "${A[@]}"; do reg_managed "$n" || ext_a=1; done
  for n in "${B[@]}"; do reg_managed "$n" || ext_b=1; done
  if [ $ext_a = 1 ]; then
    [ $ext_b = 0 ] || die "external nodes on both sides: one side must be all managed"
    local -a t=("${A[@]}"); A=("${B[@]}"); B=("${t[@]}"); ext_b=1
  fi
  for n in "${A[@]}" "${B[@]}"; do reg_managed "$n" && cg "$n"; done
  local LA="" LB="" PA=""
  for n in "${A[@]}"; do LA="$LA $(reg_lports "$n")"; PA="$PA $(reg_ports "$n")"; done
  for n in "${B[@]}"; do LB="$LB $(reg_lports "$n")"; done
  # shellcheck disable=SC2086
  for n in "${A[@]}"; do [ -n "${LB// /}" ] && drop_to -m cgroup --path "mixnet/$n" -- $LB; done
  for n in "${B[@]}"; do
    # shellcheck disable=SC2086
    reg_managed "$n" && [ -n "${LA// /}" ] && drop_to -m cgroup --path "mixnet/$n" -- $LA
  done
  if [ $ext_b = 1 ] && [ -n "${PA// /}" ]; then
    local neg=""
    for n in "${A[@]}"; do neg="$neg -m cgroup ! --path mixnet/$n"; done
    # shellcheck disable=SC2086
    drop_to $neg -- $PA
  fi
  apply   # no new connection between the sides from here on
  cut_existing "${A[*]}" "${B[*]}"
  apply   # then silence the ones already open
  echo "${A[*]} | ${B[*]}" >> "$S/parts"
  log "partition ${A[*]} | ${B[*]}"
}

# delay: this kernel has no traffic-control qdiscs at all (tc reports every
# kind, netem and prio included, as unknown), so a node's latency is
# emulated by a duty cycle: every PERIOD ms (default 1000) its process group
# is stopped for ms (+- jitter) and resumed, which holds back everything it
# sends, receives and times by up to ms. loss drops a share of every TCP
# packet the node sends (iptables statistic match on its cgroup), so TCP
# stalls on retransmission timeouts (200 ms minimum on lo).
delay() {
  local n=$1 ms=$2 jit=${3:-0} per=${PERIOD:-1000} p
  need_managed "$n"
  case $ms$jit$per in *[!0-9]*) die "delay: ms, jitter and PERIOD are integers" ;; esac
  [ $((ms + jit)) -lt "$per" ] || die "delay: ms + jitter must stay below PERIOD ($per ms)"
  undelay_one "$n" quiet
  p=$(reg_leader "$n") || die "$n is not running"
  # the loop signals the group only while its leader is the process it
  # started on (same start time): a node killed meanwhile ends the loop
  # instead of stopping whoever gets its pid next
  st=$(cut -d' ' -f22 "/proc/$p/stat" 2> /dev/null) || die "$n is not running"
  setsid bash -c '
    p=$1; ms=$2; jit=$3; per=$4; st=$5
    same() { [ "$(cut -d" " -f22 "/proc/$p/stat" 2> /dev/null)" = "$st" ]; }
    trap "same && kill -CONT -- -$p 2> /dev/null; exit 0" TERM INT
    while same; do
      d=$ms; [ "$jit" -gt 0 ] && d=$((ms - jit + RANDOM % (2 * jit + 1))); [ $d -lt 0 ] && d=0
      same || break
      kill -STOP -- "-$p" 2> /dev/null
      sleep "$(printf %d.%03d $((d / 1000)) $((d % 1000)))"
      same && kill -CONT -- "-$p" 2> /dev/null
      r=$((per - d)); sleep "$(printf %d.%03d $((r / 1000)) $((r % 1000)))"
    done' delay "$p" "$ms" "$jit" "$per" "$st" > /dev/null 2>&1 < /dev/null &
  echo "$n $! $ms $jit $per" >> "$S/delays"
  log "delay $n ${ms}ms jitter ${jit}ms every ${per}ms (stop/cont duty cycle, pid $!)"
}
undelay_one() {
  local n=$1 lp
  [ -s "$S/delays" ] || return 0
  lp=$(awk -v n="$n" '$1 == n { print $2 }' "$S/delays" | head -1)
  [ -n "$lp" ] || return 0
  kill -TERM "$lp" 2> /dev/null; sleep 0.2; sig CONT "$n"
  awk -v n="$n" '$1 != n' "$S/delays" > "$S/delays.new"; mv "$S/delays.new" "$S/delays"
  [ "${2:-}" = quiet ] || log "undelay $n"
}
undelay_all() {
  local n
  if [ -s "$S/delays" ]; then for n in $(awk '{ print $1 }' "$S/delays"); do undelay_one "$n"; done; fi
  rm -f "$S/delays"
}
loss() {
  local n=$1 pct=$2 pr
  need_managed "$n"
  case $pct in *[!0-9]* | "") die "loss: percent is an integer 1..100" ;; esac
  [ "$pct" -ge 1 ] && [ "$pct" -le 100 ] || die "loss: percent is an integer 1..100"
  pr=$(printf '0.%02d' "$pct"); [ "$pct" = 100 ] && pr=1
  cg "$n"
  rule filter "-p tcp -m cgroup --path mixnet/$n -m statistic --mode random --probability $pr -j DROP"
  apply
  echo "$n $pct" >> "$S/loss"
  log "loss $n ${pct}% of its tcp packets"
}

sig() { # SIGNAL NAME: the whole group and every pid of the node
  local p x
  p=$(reg_leader "$2") || return 0
  kill -"$1" -- "-$p" 2> /dev/null || true
  for x in $(reg_pids "$2"); do kill -"$1" "$x" 2> /dev/null || true; done
}
resume() {
  sig CONT "$1"
  [ -f "$S/paused" ] && { awk -v n="$1" '$1 != n' "$S/paused" > "$S/paused.new"; mv "$S/paused.new" "$S/paused"; }
  log "resume $1"
}

heal() {
  local n t
  undelay_all
  [ -s "$S/parts" ] && log "heal partitions: $(paste -sd ';' "$S/parts")"
  [ -s "$S/loss" ] && log "heal loss: $(paste -sd ';' "$S/loss")"
  rm -f "$S/loss"
  for t in filter mangle; do
    post "while $IPT -w -t $t -C OUTPUT -j $CH 2> /dev/null; do $IPT -w -t $t -D OUTPUT -j $CH; done"
    post "$IPT -w -t $t -F $CH 2> /dev/null; $IPT -w -t $t -X $CH 2> /dev/null"
  done
  { echo "set +e"; cat "$W/post"; } > "$W/root.sh"; sudo sh "$W/root.sh"; : > "$W/post"
  rm -f "$S/parts"
  if [ -s "$S/paused" ]; then for n in $(awk '{ print $1 }' "$S/paused"); do resume "$n"; done; fi
  rm -f "$S/paused"
  if [ "${1:-}" = --start ]; then
    for n in $(reg_names); do
      reg_managed "$n" || continue
      reg_alive "$n" || { "$D/node.sh" start "$n" > /dev/null && sleep 0.5 && reg_cg_attach "$n" && log "start $n (heal)"; }
    done
  fi
  log heal
}

status() {
  local n p
  echo "== iptables filter/mangle $CH"
  sudo sh -c "$IPT -w -t filter -S $CH 2> /dev/null | sed 1d; $IPT -w -t mangle -S $CH 2> /dev/null | sed 1d"
  echo "== partitions"; cat "$S/parts" 2> /dev/null
  echo "== delays (name looppid ms jitter period)"; cat "$S/delays" 2> /dev/null
  echo "== loss (name pct)"; cat "$S/loss" 2> /dev/null
  echo "== paused (name since secs)"; cat "$S/paused" 2> /dev/null
  echo "== nodes"
  for n in $(reg_names); do
    local s=down
    reg_managed "$n" || s=external
    if reg_alive "$n"; then p=$(reg_get "$n" pid); s="up pid $p cgroup $(cut -d: -f3 /proc/"$p"/cgroup 2> /dev/null)"; fi
    echo "  $n $(reg_get "$n" kind) $(reg_get "$n" role) $s"
  done
}

# listens <port> <pid>...: one of the pids has a TCP socket listening on
# port (from /proc: ss is not on every host)
listens() {
  local q=$1 x f; shift
  local ino
  ino=$(awk -v q="$(printf '%04X' "$q")" '$4 == "0A" { split($2, a, ":"); if (a[2] == q) print $10 }' /proc/net/tcp /proc/net/tcp6 2> /dev/null)
  [ -n "$ino" ] || return 1
  for x in "$@"; do
    for f in /proc/"$x"/fd/*; do
      case $(readlink "$f" 2> /dev/null) in "socket:["*"]")
        f=$(readlink "$f"); f=${f//[!0-9]/}
        printf '%s
' $ino | grep -qxF "$f" && return 0;;
      esac
    done
  done
  return 1
}

# after a start: the new pid stays up for 3 s, the old one is gone, and
# its first p2p port (if any) is listened on by one of its processes
verify_up() {
  local n=$1 old=${2:-} p q i
  sleep 3
  p=$(reg_get "$n" pid) || { echo "fault.sh: $n has no pid after start" >&2; return 1; }
  kill -0 "$p" 2> /dev/null || { echo "fault.sh: $n (pid $p) died right after start: tail $(reg_get "$n" log)" >&2; return 1; }
  [ -n "$old" ] && [ "$old" != "$p" ] && kill -0 "$old" 2> /dev/null && { echo "fault.sh: $n old pid $old still alive" >&2; return 1; }
  q=$(reg_ports "$n"); q=${q%% *}
  [ -n "$q" ] || return 0
  for ((i = 0; i < 20; i++)); do
    listens "$q" $(reg_pids "$n") && return 0
    sleep 1
  done
  echo "fault.sh: $n is up but nothing of it listens on port $q after 23 s" >&2
  return 1
}

op=${1:-}; [ $# -gt 0 ] && shift
case $op in
kill) need_managed "${1:?name}"; sig KILL "$1"; log "kill $1" ;;
start)
  need_managed "${1:?name}"; "$D/node.sh" start "$1"; sleep 0.5; reg_cg_attach "$1"; log "start $1"
  verify_up "$1" || { log "start $1 FAILED verification"; exit 1; } ;;
restart)
  need_managed "${1:?name}"; old=$(reg_get "$1" pid || true)
  "$D/node.sh" stop "$1" > /dev/null || { log "restart $1: stop failed"; exit 1; }
  "$D/node.sh" start "$1"; sleep 0.5
  reg_cg_attach "$1"; log "restart $1"
  verify_up "$1" "$old" || { log "restart $1 FAILED verification"; exit 1; } ;;
pause)
  need_managed "${1:?name}"; n=$1; secs=${2:-0}
  sig STOP "$n"; echo "$n $(date +%s) $secs" >> "$S/paused"; log "pause $n ${secs}s"
  if [ "$secs" -gt 0 ]; then
    trap 'resume "$n"; rm -rf "$W"; exit 130' INT TERM
    sleep "$secs" & wait $!
    resume "$n"
  fi ;;
resume) need_managed "${1:?name}"; resume "$1" ;;
partition) partition "${1:?group a}" "${2:?group b}" ;;
isolate)
  have "${1:?name}" || die "no node $1"
  others=$(reg_names | grep -vx "$1" | paste -sd, -)
  [ -n "$others" ] || die "no other nodes"
  partition "$1" "$others" ;;
delay) delay "${1:?name}" "${2:?ms}" "${3:-0}" ;;
undelay) if [ -n "${1:-}" ]; then undelay_one "$1"; else undelay_all; fi ;;
loss) loss "${1:?name}" "${2:?percent}" ;;
heal) heal "${1:-}" ;;
heal-net)
  { [ -s "$S/parts" ] || [ -s "$S/loss" ]; } && log "heal-net: $(cat "$S/parts" "$S/loss" 2> /dev/null | paste -sd ';')"
  sudo "$IPT" -w -t filter -F $CH 2> /dev/null; rm -f "$S/parts" "$S/loss" ;;
status) status ;;
cut-pairs) cut_pairs ;;   # the matcher alone, on stdin (tests/node/mixnet)
*) sed -n '2,44p' "$0" >&2; exit 2 ;;
esac
