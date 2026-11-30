#!/bin/bash
# vf_run.sh TAG ARM: one load of one arm on this box (throughput verification lane).
# ARM: reth | full | xe | xebr | disk3. Run as root.
set -u
tag=$1; arm=$2
# ARM[:MEM_CAP[:ref]]: ref = the reference harness budget (bench-e2e.nu E2E_A_CPUS 0-7,16-23), txgen on 8-15,32-39
case $arm in *:*:ref) export CPUS=0-7,16-23 TXGEN_CPUS=8-15,32-39; arm=${arm%:ref} ;; esac
case $arm in *:*) export MEM_CAP=${arm#*:}; arm=${arm%%:*} ;; esac
cd /home/ubuntu/tl
export SD=/data/storage DS=${DS:-bloat1gf}
export CPUS=${CPUS:-0-7} MEM_CAP=${MEM_CAP:-24G} COLD=1 DURATION=${DURATION:-60} TPS=${TPS:-150000}
export TXGEN_PIPES=${TXGEN_PIPES:-4} TXGEN_CPUS=${TXGEN_CPUS:-8-23,32-47} PROFILE=0 PHASES=${PHASES:-cold warm}
export TXGEN_SEND_ARGS="--max-pending 0" DRAIN_TIMEOUT=${DRAIN_TIMEOUT:-20} READY_TIMEOUT=1800
R=$SD/results; mkdir -p $R
HOLD="TL_RPC_HOLD=110000 TL_POOL_PENDING=120000"
case $arm in
reth)  impl=reth; nenv="" ;;
full)  impl=tempolang@mem; export TL_FRONT_MEM=$SD/bundle/full-main; nenv="$HOLD" ;;
xe)    impl=tempolang@mem; export TL_FRONT_MEM=$SD/bundle/xe-main
       nenv="TL_XE=3 TL_XE_SRC=1 TL_FULL_R3=1 TL_FULL_R3_W=4 TL_PAR=0 TL_WARM_BUILD=0 TL_XE_ACCTS=262144 TL_RPCW=8 $HOLD" ;;
xebr)  impl=tempolang@mem; export TL_FRONT_MEM=$SD/bundle/xe-br
       nenv="TL_XE_SRC=1 TL_XE_ADM_PROC=1 TL_RPCW=8 TL_XE=3 TL_FULL_R3=1 TL_FULL_R3_W=4 TL_PAR=0 TL_WARM_BUILD=0 TL_BS_W=1 $HOLD" ;;
xe2)   impl=tempolang@mem; export TL_FRONT_MEM=$SD/bundle/xe-main
       nenv="TL_XE_SRC=1 TL_XE_ADM_PROC=1 TL_RPCW=8 TL_XE=3 TL_FULL_R3=1 TL_FULL_R3_W=4 TL_PAR=0 TL_WARM_BUILD=0 TL_BS_W=1 $HOLD" ;;
disk3) impl=tempolang@disk3; export TL_FRONT_DISK3=$SD/bundle/disk3-main; nenv="" ;;
*) echo "arm?"; exit 2 ;;
esac
nenv="$nenv ${EXTRA_ENV:-}"
echo "$(date -u +%FT%TZ) $tag $arm impl=$impl DS=$DS MEM_CAP=$MEM_CAP CPUS=$CPUS TXGEN_CPUS=$TXGEN_CPUS WORKLOAD=${WORKLOAD:-hot} TPS=$TPS LOAD_ACCOUNTS=${LOAD_ACCOUNTS:-} PRESET=${PRESET:-tip20} PHASES=$PHASES env: $nenv" | tee -a $R/vf_runs.log
( while :; do t=$(date +%s%3N); for c in /sys/fs/cgroup/storage-sb.*; do [ -f $c/cpu.stat ] || continue
    echo "$t ${c##*/} $(awk '$1=="usage_usec"{print $2}' $c/cpu.stat) $(cat $c/memory.current 2>/dev/null) $(cat $c/memory.peak 2>/dev/null)"; done; sleep 0.5; done ) > $R/$tag.cg.txt 2>/dev/null & cgp=$!
st=; case $impl in tempolang*) st="LOAD_STORE=$R/$tag.store"; rm -f $R/$tag.store ;; esac
t0=$(date +%s)
eval env $nenv $st GROUP=$tag sh scripts/storage/stage100.sh load $impl > $R/$tag.stage.out 2>&1 || echo "vf_run: load $tag failed" | tee -a $R/vf_runs.log
kill $cgp; wait $cgp 2>/dev/null
ls -t "$SD"/logs/load-${impl%%@*}-$DS-*.log 2>/dev/null | head -1 > "$R/$tag.logname"
lg=$(cat $R/$tag.logname)
for f in blocks-cold.jsonl blocks-warm.jsonl sum-cold sum-warm offer-cold offer-warm argv; do cp "$lg.d/$f" "$R/$tag.$f" 2>/dev/null; done
grep -h '"metric"' $R/$tag.*.out 2>/dev/null > $R/$tag.jsonl
WORKLOAD=${WORKLOAD:-hot} python3 /home/ubuntu/vf_sum.py $tag > $R/$tag.vf.json 2>&1
echo "$(date -u +%FT%TZ) $tag done in $(( $(date +%s) - t0 )) s" | tee -a $R/vf_runs.log
