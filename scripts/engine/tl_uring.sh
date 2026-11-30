#!/usr/bin/env bash
# tl_uring.sh: tempolang's own ring (store/uring.tl, uring_test mode 4) on the
# fio file, buffered reads of cold pages (page cache dropped before each arm),
# one core (taskset CPU), N rounds: pread QD1 and the ring at QD 1/16/64/256.
#   scripts/engine/tl_uring.sh FILE UT [CPU]
set -u
F=${1:?FILE}; B=${2:?uring_test}; C=${3:-0}; N=${N:-3}; ITEMS=${ITEMS:-400000}
for r in $(seq 1 $N); do
  for a in p1 r1 r16 r64 r256; do
    case $a in p1) mode=0; qd=1;; r*) mode=1; qd=${a#r};; esac
    sync; echo 3 | sudo tee /proc/sys/vm/drop_caches > /dev/null
    it=$ITEMS; [ $qd = 1 ] && it=$((ITEMS / 8))
    echo "round=$r arm=$a items=$it $(taskset -c $C "$B" 4 "$F" $it $qd $mode $((r * 1000 + 7)) 1)"
  done
done
