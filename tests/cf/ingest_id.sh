#!/bin/sh
# tests/cf/ingest_id.sh [CORE.wasm]: the block ingest's network identity
# offline (tests/cf/ingest_id.mjs): from the anchor (epoch 2042) every
# boundary block up to the window's epoch proven (its header rebuilt from the
# JSON hashes to its hash, its certificate verifies against the epoch's
# proven identity) before its outcome is learned, committed, and not proven
# again by a boot; a boundary whose extra data or certificate was changed,
# or that is checked against a different key, refused and never learned.
# Fixtures: tests/cf/fixtures/ingest_ids_2042_2406.bin.gz (tests/cf/fetch_ids.mjs
# 2042 2406) and the ingest's 24-block window.
set -eu
core=${1:-target/cf/ingest.wasm}
d=$(dirname "$0")
nice node "$d/ingest_id.mjs" "$core" "$d/fixtures/ingest_ids_2042_2406.bin.gz" "$d/fixtures/ingest_51972210_24.bin.gz" 51972210 24
