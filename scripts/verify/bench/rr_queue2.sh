#!/bin/bash
# rr_queue.sh: Rust tempo 1.19.0 (RR_CHUNK=8) replays, finished public-mix chains first, then /home/ubuntu/chains/*.
# While loads run (no /home/ubuntu/ALL_LOADS_DONE): PAR=${PAR_BUSY:-4} on CPUs 24-31,40-47 (off the node's 0-7,16-23 and txgen's 8-15,32-39), nice 19, ionice idle.
# After: PAR=${PAR_IDLE:-12} on 0-47.
set -u
cd /home/ubuntu/tl
mkdir -p scripts/verify; cp /home/ubuntu/rrverify/rust_replay.sh /home/ubuntu/rrverify/rr_blocks.py scripts/verify/
export SD=/data/storage DS=bloat1gf RETH=/data/storage/bin/tempo-reth RR_CHUNK=8
b=$SD/dd/rr-base-$DS
if [ ! -f $b/.rr_ok ]; then rm -rf $b; cp -a $SD/dd/reth-$DS $b && touch $b/.rr_ok; fi
export RR_BASE=$b
mkdir -p $SD/rr; Q=$SD/rr/queue; mkdir -p $Q
one() { # TAG STORE GENESIS CPUS
  t=$1; echo "$(date -u +%T) start $t cpus=$4" >> $SD/rr/queue.log
  rm -rf $SD/rr/$t
  nice -n 19 ionice -c3 taskset -c $4 bash scripts/verify/rust_replay.sh run $2 $3 $SD/rr/$t > $SD/rr/$t.log 2>&1
  echo "$t rc=$? $(tail -n 1 $SD/rr/$t.log)" >> $SD/rr/batch.out
  echo "$(date -u +%T) end $t" >> $SD/rr/queue.log; touch $Q/$t.done
}
while :; do
  if [ -f /home/ubuntu/ALL_LOADS_DONE ]; then par=${PAR_IDLE:-12}; cpus=0-47; else par=${PAR_BUSY:-4}; cpus=24-31,40-47; fi
  running=$(ls $Q/*.run 2>/dev/null | wc -l)
  [ "$running" -ge "$par" ] && { sleep 15; continue; }
  next=
  # finished tempolang public-mix runs (vf_runs.log says done) with a store
  for t in $(sed -n 's/^[^ ]* \(pm[1rx]-[^ ]*\) done in .*/\1/p' $SD/results/vf_runs.log 2>/dev/null); do
    [ -f $SD/results/$t.store ] || continue; [ -e $Q/$t.run ] || [ -e $Q/$t.done ] || { next="$t $SD/results/$t.store $SD/$DS/node-devnet/genesis.json"; break; }
  done
  if [ -z "$next" ]; then
    for d in /home/ubuntu/chains/*/; do t=$(basename $d); [ -f $d/$t.store ] && [ -f $d/.ready ] || continue
      [ -e $Q/$t.run ] || [ -e $Q/$t.done ] || { next="$t $d/$t.store $d/genesis.json"; break; }; done
  fi
  if [ -z "$next" ]; then [ -f /home/ubuntu/QUEUE_STOP ] && break; sleep 20; continue; fi
  set -- $next; touch $Q/$1.run
  ( one $1 $2 $3 $cpus; rm -f $Q/$1.run ) &
  sleep 2
done
wait; echo RR_QUEUE_DONE >> $SD/rr/batch.out
