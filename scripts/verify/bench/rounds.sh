#!/bin/bash
# rounds.sh PREFIX N ARM... : N interleaved rounds, the arm order rotated by one each round
p=$1; n=$2; shift 2; arms=("$@"); k=${#arms[@]}
for r in $(seq 1 $n); do
  for j in $(seq 0 $((k - 1))); do
    a=${arms[$(( (j + r - 1) % k ))]}
    bash /home/ubuntu/vf_run.sh $p-r$r-$a $a
  done
done
echo ROUNDS_DONE
