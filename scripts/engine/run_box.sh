#!/usr/bin/env bash
# run_box.sh: the whole microbenchmark set on one bench box (m4-metal-large).
#   scripts/engine/run_box.sh OUT DATADIR [STEPS]
# OUT: raw outputs; DATADIR: a directory on the data NVMe for fio.
# STEPS (default: hw mem keccak fio exec; decode runs the RPC intake decode
# bench, scripts/engine/decode_bench.sh, admit the RPC admission bench,
# scripts/engine/admit_bench.sh, and xe_intake xe's intake front end,
# scripts/engine/xe_intake_bench.sh with today's stages beside it, on CPU 0).
# env: N (3).
set -u
R=$(cd "$(dirname "$0")/../.." && pwd)
O=${1:?OUT}; D=${2:?DATADIR}; S=${3:-hw mem keccak fio exec}; N=${N:-3}
mkdir -p "$O"
E=$R/scripts/engine
cc -O2 -march=native -pthread "$E/memlat.c" -o "$O/memlat"
cc -O3 -march=native "$E/keccak_ref.c" -o "$O/keccak_ref"
for s in $S; do case $s in
hw) bash "$E/hwinfo.sh" > "$O/hwinfo.txt" 2>&1 ;;
mem)
  {
  for r in $(seq 1 $N); do
    for h in 0 1; do "$O/memlat" chase 4096 1 1 20000000 $h; done
    for c in 2 4 8 16 32; do taskset -c 0 "$O/memlat" chase 4096 1 $c 5000000 1; done
    taskset -c 0-7 "$O/memlat" chase 4096 8 1 10000000 1
    taskset -c 0-7 "$O/memlat" chase 4096 8 16 2000000 1
    "$O/memlat" chase 16 1 1 50000000 1
    "$O/memlat" chase 256 1 1 20000000 1
    taskset -c 0 "$O/memlat" copy 1024 1 8
    taskset -c 0-7 "$O/memlat" copy 1024 8 8
    "$O/memlat" copy 1024 $(nproc) 4
    taskset -c 0 "$O/memlat" freq 3 1
    taskset -c 0-7 "$O/memlat" freq 3 8
    "$O/memlat" freq 3 $(nproc)
  done
  } > "$O/mem.txt" 2>&1 ;;
keccak)
  {
  for r in $(seq 1 $N); do
    echo "round $r"
    taskset -c 0 "$R/target/eb/keccak_many" b 500
    taskset -c 0 "$R/target/eb/hash_bench" keccak256jit 500
    taskset -c 0 "$R/target/eb/hash_bench" keccak256 500
    taskset -c 0 "$O/keccak_ref" 500
    for b in 32 64 136 532; do taskset -c 0 openssl speed -evp sha3-256 -bytes $b -seconds 2 2>/dev/null | tail -1; done
    echo "8 cores in parallel (one process per core 0-7):"
    for c in 0 1 2 3 4 5 6 7; do taskset -c $c "$R/target/eb/keccak_many" b 500 > "$O/km8.$c" & done; wait
    cat "$O"/km8.*; rm -f "$O"/km8.*
  done
  } > "$O/keccak.txt" 2>&1 ;;
fio) N=$N bash "$E/fio_suite.sh" "$D" "$O/fio" > "$O/fio_log.txt" 2>&1; python3 "$E/fio_summary.py" "$O/fio" > "$O/fio_summary.md" ;;
exec)
  {
  for r in $(seq 1 $N); do
    for mix in "0 0 0 0 1" 1; do for ts in 0 0-7; do
      rcw=0; [ "$ts" = 0-7 ] && rcw=2
      echo "nb mix=[$mix] taskset=$ts rcw=$rcw round=$r"
      (cd "$R" && ACCOUNTS=20000 PER=4 FEED=20000 RCW=$rcw MIX="$mix" VALID=25 TASKSET=$ts W=$HOME/nbw VERBOSE=1 sh scripts/node-build/bench.sh 2>&1 | tail -12)
    done; done
  done
  } > "$O/exec.txt" 2>&1 ;;
decode)
  { for r in $(seq 1 $N); do echo "round $r"; CPU=0 SYS=1 sh "$E/decode_bench.sh"; done; } > "$O/decode.txt" 2>&1 ;;
admit)
  { for r in $(seq 1 $N); do echo "round $r"; CPU=0 COUNT=$((r == 1)) sh "$E/admit_bench.sh"; done; } > "$O/admit.txt" 2>&1 ;;
xe_intake)
  { for r in $(seq 1 $N); do echo "round $r"; CPU=0 sh "$E/xe_intake_bench.sh"; done; } > "$O/xe_intake.txt" 2>&1 ;;
esac; echo "run_box: $s done $(date -u +%T)"; done
