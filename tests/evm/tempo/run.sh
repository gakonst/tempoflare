#!/usr/bin/env bash
# Tempo semantics vectors: builds src-tl/exec/drivers/tempotest.tl against the
# exec build list and runs it. Run from the repo root:  TLC=... tests/evm/tempo/run.sh
set -euo pipefail
TLC=${TLC:-$HOME/pyramid-workspace/wt/tl-exec/target/release/tlc}
out=$(mktemp -d)
"$TLC" build0 $(tests/evm/files.sh src-tl/exec/drivers/tempotest.tl) -o "$out/tempotest" >/dev/null
"$out/tempotest"
