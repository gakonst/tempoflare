#!/bin/sh
# Golden archives: tests/golden/<driver>.tar.gz holds <driver>/<case>.in,
# .out (and .args/.stdin for cases run with arguments), the reference
# outputs frozen from the deleted Rust implementation (see scripts/test.sh).
# One archive per driver keeps thousands of cases in a few files.
#
#   scripts/golden.sh unpack DIR     extract every archive under DIR
#   scripts/golden.sh pack DIR       rewrite the archives from DIR/<driver>/
#
# pack is deterministic (sorted names, zero mtimes and owners, gzip -n), so
# repacking unchanged cases gives the same bytes.
set -eu
cd "$(dirname "$0")/.."
cmd=${1:-}; dir=${2:-}
[ -n "$cmd" ] && [ -n "$dir" ] || { echo "usage: $0 pack|unpack DIR" >&2; exit 2; }
case $cmd in
  unpack)
    mkdir -p "$dir"
    for a in tests/golden/*.tar.gz; do
      [ -f "$a" ] || continue
      gzip -dc "$a" | tar -xf - -C "$dir"
    done ;;
  pack)
    for d in "$dir"/*/; do
      [ -d "$d" ] || continue
      drv=$(basename "$d")
      (cd "$dir" && find "$drv" -type f | LC_ALL=C sort | tar --owner=0 --group=0 --numeric-owner --mtime=@0 --mode=a+rX,u+w,go-w -cf - -T -) \
        | gzip -n -9 > "tests/golden/$drv.tar.gz"
      echo "tests/golden/$drv.tar.gz: $(ls "$d" | grep -c '\.out$') cases"
    done ;;
  *) echo "usage: $0 pack|unpack DIR" >&2; exit 2 ;;
esac
