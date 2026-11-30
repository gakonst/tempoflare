#!/bin/sh
# Speed gates (docs/TYPES_LEDGER.md, "proofs to speed"): functions of xe's
# files (src-tl/xe/*.tl, the leader's per-transaction path) whose
# instruction count tl0c bounds on every build (@insns, tl0c/cost.tl: a
# change that grows one past its budget does not compile) or that state an
# assumed cost (@cost). Ratchet: "Speed-gate ratchet: speed_gates >= N".
set -eu
sgates=$(cat src-tl/xe/*.tl | grep -c '@insns(\|@cost(' || :)
xefns=$(cat src-tl/xe/*.tl | grep -c '^[^/]*\bfn [a-z_0-9]*(' || :)
echo "meter speed_gates $sgates functions of $xefns xe/ functions with @insns or @cost"
