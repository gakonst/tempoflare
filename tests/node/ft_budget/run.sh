#!/bin/sh
# The fast lanes' serial cost as a checked bound: the offline builder bench
# (scripts/node-build/bench.sh's builder, node/handler_ft.tl's lanes on) over
# 48,000 transfers of 1,000 accounts in blocks of 4,000 (the first 8,000),
# on the two inputs the lanes serve:
#   expiring  MIX "0 0 0 0 1": 0x76 transfers on expiring nonces, txgen's
#             tip20 preset (the fee token inferred from the call)
#   txg       TXG=1: the same as the scoreboard signs it (the fee token
#             named)
# Each runs once with the builder's instruction counter (its tenth argument,
# drivers/node_build.tl: instructions:u of the executing thread through
# perf_event_open(2), around imp_execute less the receipts and state roots),
# and fails when the execution's instructions a transaction (exec_ins_tx,
# over every block) exceed the budget in budget.txt here. Instruction counts
# are deterministic (the same input and binary count within about 1,000 of
# 3.2 billion), unlike time, so the budget holds about 2% of headroom over
# the figure it was set from; a change that costs more fails here, and one
# that saves lowers the line in the same change (each line says where its
# figure came from).
# The inputs are signed with SIGNERS=2: the signed input is the same bytes
# for the same signer count, but the count changes how the signing groups
# interleave (TXG=1 with 5 signers counts 68,431 a transaction, with 2
# 69,463), so it is pinned rather than nproc.
# Without a counter (perf_event_paranoid above 2, a container without
# perf events) the builder prints ins=none and this test says skip.
# usage: tests/node/ft_budget/run.sh <tlc>   (from the repository root)
# Env: W (a work dir to keep the signed inputs and the builder in; default
# a temporary one), BUDGET (another budget file).
set -eu
TLC=$1
TL0C=${TL0C:-$TLC}
export TL0C
BF=${BUDGET:-tests/node/ft_budget/budget.txt}
if [ -n "${W:-}" ]; then mkdir -p "$W"; else W=$(mktemp -d); trap 'rm -rf "$W"' EXIT; fi
fail=0
for inp in expiring txg; do
  mix="0 0 0 0 1"; txg=0; [ $inp = txg ] && txg=1
  d=$W/$inp; mkdir -p "$d"
  # the second input reuses the first one's builder (bench.sh keys it by
  # the sources)
  [ $inp = txg ] && [ -d "$W/expiring" ] && cp -pR "$W"/expiring/bin-* "$d"/ 2> /dev/null || :
  W=$d ACCOUNTS=1000 PER=48 FEED=4000 VALID=25 SIGNERS=2 MIX="$mix" TXG=$txg TLC=tests/crypto/tlc.sh sh scripts/node-build/bench.sh > "$d/bench.log" 2>&1 || { echo "ft_budget: bench failed ($inp): $(tail -3 "$d/bench.log")" >&2; exit 1; }
  nb=$(ls -t "$d"/bin-*/nb | head -1); in=$(ls -t "$d"/in-* | head -1)
  out=$("$nb" 500 4000 0 0 0 0 0 1 0 1 < "$in" 2> /dev/null | grep '^RESULT') || { echo "ft_budget: builder failed ($inp)" >&2; exit 1; }
  case $out in *all_built=1*) ;; *) echo "ft_budget: $inp: not every block built: $out" >&2; exit 1 ;; esac
  case $out in *ins=none*) echo "ft_budget: skip ($inp: no instructions:u counter)"; continue ;; esac
  got=$(echo "$out" | sed -n 's/.* exec_ins_tx=\([0-9]*\).*/\1/p')
  max=$(awk -v k=$inp '$1 == k { print $2 }' "$BF")
  [ -n "$got" ] && [ -n "$max" ] || { echo "ft_budget: $inp: no figure (got '$got', budget '$max')" >&2; exit 1; }
  if [ "$got" -le "$max" ]; then
    echo "ft_budget: $inp: $got instructions a transaction (budget $max)"
  else
    echo "ft_budget: $inp: $got instructions a transaction over the budget $max ($BF)"; fail=1
  fi
done
[ $fail = 0 ] && echo "ft_budget: ok" || { echo "ft_budget: FAILED"; exit 1; }
