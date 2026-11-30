#!/bin/sh
# scripts/mixnet/soak.sh's scheduler on a virtual clock (SOAK_FAKE_CLOCK=1)
# over a registry of four stub validators (max-down 1), with stub fault.sh
# and check.sh: a validator is out from its fault until CATCH seconds after
# the fault ends (it votes again only once it caught up), and check rounds
# report it lagging until then. Over a 40-minute schedule no second
# validator may be out while one is: with --cool 10 (shorter than CATCH, so
# the catch-up condition, not the delay, frees the budget) the timeline
# holds at most one out at any second; the canary --cool 0 (the budget freed
# at the heal) must put two out at once.
# Then fault.sh's connection matcher (cut-pairs): node A's listen address
# holds three connections B's nodes dialed, A dialed one of B and B's nodes
# one another; all four A-B connections must be cut, and none inside B.
# Then check.sh on a tempolang-only registry (three tl-validator logs, no
# RPC node): their F lines' heights give each a head and the log nodes'
# majority is the reference, so the round passes with every height
# compared; the canary, one validator finalizing another digest at one
# height, must fail the round with that HASH mismatch.
# usage: tests/node/mixnet/run.sh [tlc, unused]     (from the repository root)
set -eu
R=$(pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
CATCH=25
mkstubs() { # <dir>
  cat > "$1/fault.sh" << 'EOF'
#!/bin/sh
# stub: "<now> down|up <node>" per validator into MIXNET/timeline
S=$MIXNET/stub; mkdir -p "$S"; t=$SOAK_NOW
down() { for n in $(echo "$1" | tr , ' '); do echo "$t down $n" >> "$MIXNET/timeline"; : > "$S/$n.down"; rm -f "$S/$n.up"; done; }
up() { [ -f "$S/$1.down" ] || return 0; rm -f "$S/$1.down"; echo "$t" > "$S/$1.up"; echo "$t up $1" >> "$MIXNET/timeline"; }
case $1 in
kill | pause | delay | loss) down "$2"; [ "$1" = loss ] && echo "$2" > "$S/net" ;;
partition) down "$2"; echo "$2" | tr , '\n' > "$S/net" ;;
start | resume | undelay) up "$2" ;;
heal-net) [ -f "$S/net" ] && for n in $(cat "$S/net"); do up "$n"; done; rm -f "$S/net" ;;
heal) for f in "$S"/*.down; do [ -e "$f" ] || continue; n=${f##*/}; up "${n%.down}"; done ;;
esac
exit 0
EOF
  cat > "$1/check.sh" << EOF
#!/bin/sh
# stub: one check.log line, a node lagging 40 while down or caught up less
# than CATCH s ago
[ "\${1:-}" = --summary ] && exit 0
S=\$MIXNET/stub; t=\$SOAK_NOW; line="\$t"
for d in "\$MIXNET"/run/*/; do n=\$(basename "\$d"); l=0
  [ -f "\$S/\$n.down" ] && l=40
  [ -f "\$S/\$n.up" ] && [ \$t -lt \$((\$(cat "\$S/\$n.up") + $CATCH)) ] && l=40
  line="\$line \$n=1000(-\$l)"; done
echo "\$line live=yes(+1)" >> "\$MIXNET/check.log"
exit 0
EOF
  chmod +x "$1/fault.sh" "$1/check.sh"
}
# run <cool> -> the most validators out at one second of the timeline
run() {
  M=$T/net$1; mkdir -p "$M/run"
  for i in 0 1 2 3; do mkdir -p "$M/run/v$i"; echo tempo > "$M/run/v$i/kind"; echo validator > "$M/run/v$i/role"; echo true > "$M/run/v$i/cmd"; done
  mkstubs "$M"
  MIXNET=$M SOAK_FAKE_CLOCK=1 SOAK_FAULT=$M/fault.sh SOAK_CHECK=$M/check.sh \
    bash "$R/scripts/mixnet/soak.sh" --seed 7 --minutes 40 --interval 20 --cool "$1" --converge 120 > "$M/out" 2>&1 || { tail -3 "$M/out" >&2; echo "soak --cool $1 failed" >&2; exit 1; }
  nf=$(grep -c ' soak \(kill\|pause\|delay\|loss\|partition\) ' "$M/faults.log" || true)
  # out: from down until CATCH s after up; the most at once
  mx=$(awk -v c=$CATCH '$2 == "down" { e[++k] = $1 " 1" } $2 == "up" { e[++k] = ($1 + c) " -1" }
    END { for (i = 1; i <= k; i++) print e[i] }' "$M/timeline" | sort -n -k1,1 -k2,2n |
    awk '{ o += $2; if (o > m) m = o } END { print m + 0 }')
  cooled=$(grep -c ' soak cooled ' "$M/faults.log" || true)
  echo "cool=$1 faults=$nf cooled=$cooled max_out=$mx"
}
a=$(run 10); echo "$a"
b=$(run 0); echo "$b"
case $a in *" max_out=1") ;; *) echo "FAIL: --cool 10 put two validators out at once" >&2; exit 1 ;; esac
case $a in *" faults=0 "*) echo "FAIL: no faults scheduled" >&2; exit 1 ;; esac
case $b in *" max_out=1") echo "FAIL: canary --cool 0 never overlapped two validators" >&2; exit 1 ;; esac
echo "soak scheduler ok ($a; canary $b)"
cut=$(MIXNET=$T/cp bash "$R/scripts/mixnet/fault.sh" cut-pairs << 'EOF' | sort
P 10 A
P 20 B
P 21 B
S 127.0.0.1:9000 127.0.0.1:50001 users:(("a",pid=10,fd=1))
S 127.0.0.1:50001 127.0.0.1:9000 users:(("b",pid=20,fd=1))
S 127.0.0.1:9000 127.0.0.1:50002 users:(("a",pid=10,fd=2))
S 127.0.0.1:50002 127.0.0.1:9000 users:(("b",pid=21,fd=1))
S 127.0.0.1:9000 127.0.0.1:50003 users:(("a",pid=10,fd=3))
S 127.0.0.1:50003 127.0.0.1:9000 users:(("b",pid=21,fd=2))
S 127.0.0.1:40000 127.0.0.1:9100 users:(("a",pid=10,fd=4))
S 127.0.0.1:9100 127.0.0.1:40000 users:(("b",pid=20,fd=2))
S 127.0.0.1:9100 127.0.0.1:50004 users:(("b",pid=20,fd=3))
S 127.0.0.1:50004 127.0.0.1:9100 users:(("b",pid=21,fd=3))
EOF
)
want='127.0.0.1:40000 127.0.0.1:9100
127.0.0.1:9000 127.0.0.1:50001
127.0.0.1:9000 127.0.0.1:50002
127.0.0.1:9000 127.0.0.1:50003'
[ "$cut" = "$want" ] || { echo "FAIL: cut-pairs gave:" >&2; echo "$cut" >&2; exit 1; }
echo "fault cut-pairs ok (4 of 4 A-B connections, 0 inside B)"
tlonly() { # <dir> <digest of c at height 4>
  local M=$1 n h
  for n in a b c; do
    mkdir -p "$M/run/$n"; echo tl-validator > "$M/run/$n/kind"; echo validator > "$M/run/$n/role"
    echo "$M/$n.out" > "$M/run/$n/log"
    for h in 1 2 3 4 5 6; do
      d=$(printf '%064x' $((h * 7)))
      [ $n = c ] && [ $h = 4 ] && d=$2
      echo "F $((h + 10)) $d * n=$h w=$((1000 + h))"
    done > "$M/$n.out"
  done
  MIXNET=$M QUIET=1 bash "$R/scripts/mixnet/check.sh"
}
tlonly "$T/tl" "$(printf '%064x' 28)" || { echo "FAIL: check.sh on tl validators only:" >&2; tail -1 "$T/tl/check.log" >&2; cat "$T/tl/mismatch.log" >&2 2> /dev/null; exit 1; }
l=$(tail -1 "$T/tl/check.log")
case $l in *" a=6(-0) b=6(-0) c=6(-0) "*" pairs=18 hash_mm=0 "*) ;; *) echo "FAIL: check.sh on tl validators only: $l" >&2; exit 1 ;; esac
if tlonly "$T/tlbad" "$(printf '%064x' 99)"; then echo "FAIL: canary: c's other digest at height 4 passed" >&2; exit 1; fi
grep -q ' c height=4 HASH ' "$T/tlbad/mismatch.log" || { echo "FAIL: canary: no HASH mismatch for c at height 4" >&2; cat "$T/tlbad/mismatch.log" >&2; exit 1; }
echo "check tl-only ok (3 validators, 18 heights compared; canary: c height=4 HASH)"
