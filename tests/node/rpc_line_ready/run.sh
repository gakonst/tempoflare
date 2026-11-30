#!/bin/sh
# Actual follower sources and driver: only its entry point is replaced.
# Usage: sh tests/node/rpc_line_ready/run.sh tests/crypto/tlc.sh [new evidence dir]
set -eu
TLC=${1:-tests/crypto/tlc.sh}
D=tests/node/rpc_line_ready
OUT=${2:-}
if [ -n "$OUT" ]; then
    [ ! -e "$OUT" ]
    mkdir -p "$OUT"
else
    OUT=$(mktemp -d)
    trap 'rm -rf "$OUT"' EXIT
fi
OUT=$(cd "$OUT" && pwd)
unset CRYPTO_DIR STORE_DIR EXEC_DIR PC_FILES HANDLER_FILES FIN CERT_FILES KEEP_SRC DRIVER
# Keep TL0C and the build-wrapper identities, not runtime policy knobs.
for name in $(python3 -c 'import os; print(" ".join(k for k in os.environ if k.startswith(("TL_", "NB_"))))'); do
    unset "$name"
done
python3 - "$OUT/driver.tl" <<'PY'
from pathlib import Path
import sys

driver = Path("src-tl/drivers/node_follow.tl").read_text()
entry = "fn main() -> u64 {"
assert driver.count(entry) == 1
driver = driver.replace(entry, "fn rr_production_main() -> u64 {", 1)
test = Path("tests/node/rpc_line_ready/check.tl").read_text()
Path(sys.argv[1]).write_text(driver + "\n" + test)
PY
STATE_FILES=full DRIVER="$OUT/driver.tl" \
    sh scripts/node-follow/build.sh "$TLC" "$OUT/check"
python3 "$D/check.py" "$OUT/check" "$OUT"
