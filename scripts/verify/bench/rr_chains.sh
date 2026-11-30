#!/bin/bash
# rr_chains.sh DS PAR CHAINDIR...: Rust tempo 1.19.0 re-executes each chain dir's <tag>.store against its genesis.json (RR_CHUNK=8), PAR at once, pinned to RR_CPUS
set -u
DS=$1; par=$2; shift 2
cd /home/ubuntu/tl
mkdir -p scripts/verify; cp /home/ubuntu/rrverify/rust_replay.sh /home/ubuntu/rrverify/rr_blocks.py scripts/verify/
export SD=/data/storage DS RETH=/data/storage/bin/tempo-reth RR_CHUNK=${RR_CHUNK:-8} RR_CPUS=${RR_CPUS:-0-47}
b=$SD/dd/rr-base-$DS
if [ ! -f $b/.rr_ok ]; then rm -rf $b; cp -a $SD/dd/reth-$DS $b && touch $b/.rr_ok; fi
export RR_BASE=$b
mkdir -p $SD/rr
printf '%s\n' "$@" | xargs -P $par -I{} sh -c 'd={}; t=${d##*/}; g=$d/genesis.json; [ -f $g ] || g=$SD/$DS/node-devnet/genesis.json; rm -rf $SD/rr/$t; taskset -c $RR_CPUS bash scripts/verify/rust_replay.sh run $d/$t.store $g $SD/rr/$t > $SD/rr/$t.log 2>&1; echo "$t rc=$? $(tail -n 1 $SD/rr/$t.log)"' | tee -a $SD/rr/batch.out
echo RR_CHAINS_DONE | tee -a $SD/rr/batch.out
