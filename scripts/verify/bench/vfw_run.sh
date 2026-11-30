#!/bin/bash
# vfw_run.sh TAG ARM: one replay of the fixed workload (w2m) into one arm (throughput lane). Run as root.
set -u
tag=$1; arm=$2
case $arm in *:*) export MEM_CAP=${arm#*:}; arm=${arm%%:*} ;; esac
cd /home/ubuntu/tlw
export SD=/data/storage DS=${DS:-bloat1gf} TPS=${TPS:-150000} DURATION=${DURATION:-120} VERIFY=0 DRAIN_TIMEOUT=${DRAIN_TIMEOUT:-20}
WL=${WL:-/data/storage/wl/w2m}
R=$SD/results; mkdir -p $R
HOLD="TL_RPC_HOLD=110000 TL_POOL_PENDING=120000"
case $arm in
reth)  c="bash scripts/verify/workload.sh run reth $tag $WL" ;;
full)  c="env BUNDLE=$SD/bundle/full-main bash scripts/verify/workload.sh run mem $tag $WL $HOLD" ;;
xe)    c="env BUNDLE=$SD/bundle/xe-main bash scripts/verify/workload.sh run mem $tag $WL TL_XE=3 TL_XE_SRC=1 TL_FULL_R3=1 TL_FULL_R3_W=4 TL_PAR=0 TL_WARM_BUILD=0 TL_XE_ACCTS=262144 TL_RPCW=8 $HOLD" ;;
xebr)  c="env BUNDLE=$SD/bundle/xe-br bash scripts/verify/workload.sh run mem $tag $WL TL_XE_SRC=1 TL_XE_ADM_PROC=1 TL_RPCW=8 TL_XE=3 TL_FULL_R3=1 TL_FULL_R3_W=4 TL_PAR=0 TL_WARM_BUILD=0 TL_BS_W=1 $HOLD" ;;
disk3) c="env TL_FRONT_DISK3=$SD/bundle/disk3-main bash scripts/verify/workload.sh run disk3 $tag $WL" ;;
*) echo "arm?"; exit 2 ;;
esac
echo "$(date -u +%FT%TZ) $tag $arm DS=$DS MEM_CAP=${MEM_CAP:-24G} TPS=$TPS DURATION=$DURATION: $c" | tee -a $R/vf_runs.log
( while :; do t=$(date +%s%3N); for cg in /sys/fs/cgroup/storage-sb.*; do [ -f $cg/cpu.stat ] || continue
    echo "$t ${cg##*/} $(awk '$1=="usage_usec"{print $2}' $cg/cpu.stat) $(cat $cg/memory.current 2>/dev/null) $(cat $cg/memory.peak 2>/dev/null)"; done; sleep 0.5; done ) > $R/$tag.cg.txt 2>/dev/null & cgp=$!
t0=$(date +%s)
$c > $R/$tag.stage.out 2>&1 || echo "vfw_run: $tag failed" | tee -a $R/vf_runs.log
kill $cgp; wait $cgp 2>/dev/null
lg=$(cat $R/$tag.logname)
for f in blocks-cold.jsonl sum-cold offer-cold argv; do cp "$lg.d/$f" "$R/$tag.$f" 2>/dev/null; done
grep -h '"metric"' $R/$tag.*.out 2>/dev/null > $R/$tag.jsonl
python3 /home/ubuntu/vf_sum.py $tag > $R/$tag.vf.json 2>&1
echo "$(date -u +%FT%TZ) $tag done in $(( $(date +%s) - t0 )) s" | tee -a $R/vf_runs.log
