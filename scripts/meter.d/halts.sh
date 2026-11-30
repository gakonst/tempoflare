#!/bin/sh
# Halt sites in input-facing code (docs/ARCHITECTURE.md, "Halts are counted
# sites"): calls of exit, of a raw exit syscall or of a "fn ... -> !" in
# node/, store/, exec/, xe/, net/, consensus/, proto/, crypto/, lib/ and
# world/, where a peer's block, message or transaction reaches. meter.sh
# counts them while it reads tlc meter0's per-function rows (its "haltin"
# line); a new halt there fails the ratchet unless another goes.
set -eu
n=$(sed -n 's/^haltin //p' "$METER_DIR/sum")
echo "meter halts_input ${n:-0} sites (node/ store/ exec/ xe/ net/ consensus/ proto/ crypto/ lib/ world/)"
