#!/bin/bash
# rr_batch.sh DS PAR TAG... : Rust tempo 1.19.0 re-executes each tempolang run's block store (rust_replay.sh, RR_CHUNK=8), PAR at once
set -u
DS=$1; par=$2; shift 2
cd /home/ubuntu/tl
mkdir -p scripts/verify; cp /home/ubuntu/rrverify/rust_replay.sh /home/ubuntu/rrverify/rr_blocks.py scripts/verify/
export SD=/data/storage DS RETH=/data/storage/bin/tempo-reth RR_CHUNK=${RR_CHUNK:-8}
b=$SD/dd/rr-base-$DS
if [ ! -f $b/.rr_ok ]; then rm -rf $b; cp -a $SD/dd/reth-$DS $b && touch $b/.rr_ok; fi
export RR_BASE=$b
mkdir -p $SD/rr
printf '%s\n' "$@" | xargs -P $par -I{} sh -c 'rm -rf $SD/rr/{}; bash scripts/verify/rust_replay.sh run $SD/results/{}.store $SD/$DS/node-devnet/genesis.json $SD/rr/{} > $SD/rr/{}.log 2>&1; echo "{} rc=$? $(tail -n 1 $SD/rr/{}.log)"' | tee -a $SD/rr/batch.out
echo RR_BATCH_DONE | tee -a $SD/rr/batch.out
