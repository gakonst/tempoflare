#!/bin/sh
# scripts/tree.sh: the build tree. tempoflare holds only its own sources;
# tempolang (the submodule, pinned) holds the compiler and the node. This
# lays them over each other as symlinks in target/tree, tempolang first and
# tempoflare's files on top, so tempolang's scripts and build lists run
# unchanged and see src-tl/cf, tests/cf and host/ next to their own.
#   sh scripts/tree.sh        prints the tree's path
set -eu
R=$(cd "$(dirname "$0")/.." && pwd)
TL=$R/tempolang
[ -x "$TL/seed/tlc" ] || { echo "tree: tempolang is missing: git submodule update --init" >&2; exit 1; }
T=$R/target/tree
rm -rf "$T"
mkdir -p "$T"
# tempolang's files, without its .git
for f in "$TL"/* "$TL"/.github; do
  [ -e "$f" ] || continue
  cp -as "$f" "$T/"
done
# tempoflare's own, on top
for f in host scripts/cf-core.sh scripts/cf-dev.sh scripts/cf-follow-build.sh scripts/cf-tlc.sh scripts/cf-follow-core.sh scripts/deploy.sh scripts/wasm-mem.mjs scripts/watch.mjs src-tl/cf \
         src-tl/drivers/cf_replica.tl src-tl/drivers/cf_store_dst.tl \
         src-tl/tests/cf_dst.files src-tl/tests/cf_dst.run tests/cf tests/cf_store README.md; do
  rm -rf "$T/$f"
  # per-file links, so a script's own path resolves inside the tree
  (cd "$R" && find "$f" -type f) | while IFS= read -r p; do
    mkdir -p "$T/$(dirname "$p")"
    ln -s "$R/$p" "$T/$p"
  done
done
echo "$T"
