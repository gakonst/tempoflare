#!/bin/sh
# From the repository root: load.sh's per-pipeline offer accounting
# (scripts/storage/load_offer.py: totals, pipes_died for a pipeline that
# died during its send, pipes_failed for one that exited nonzero after
# reporting, p<i>_sent_tps) on fixed logs, and load.sh parses. No compiler.
set -eu
python3 -I scripts/storage/load_offer.py --self-test 2> /dev/null
sh -n scripts/storage/load.sh
echo "load_offer: ok"
