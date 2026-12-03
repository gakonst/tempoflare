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
# tempolang's files, without its .git or target: real directories and a
# symlink per file (cp -as is not used: some cp builds link a directory as one
# symlink, and then the overlay below would write into the submodule)
node -e '
const fs = require("fs"), path = require("path");
const [src, dst] = process.argv.slice(1);
const walk = (rel) => {
  for (const e of fs.readdirSync(path.join(src, rel), { withFileTypes: true })) {
    const r = path.join(rel, e.name);
    if (rel === "" && (e.name === ".git" || e.name === "target")) continue;
    if (e.isDirectory()) { fs.mkdirSync(path.join(dst, r), { recursive: true }); walk(r); }
    else fs.symlinkSync(path.join(src, r), path.join(dst, r));
  }
};
walk("");
' "$TL" "$T"
# tempoflare's own, on top
for f in host scripts/cf-core.sh scripts/cf-dev.sh scripts/cf-follow-build.sh scripts/cf-tlc.sh scripts/cf-follow-core.sh scripts/cf-state-core.sh scripts/cf-full-core.sh scripts/cf-full-rpc-core.sh scripts/cf-ingest-core.sh scripts/cf-p2p-core.sh scripts/cf-p2p-fetch.patch scripts/cf-val-core.sh scripts/deploy.sh scripts/snap-upload.sh scripts/wasm-mem.mjs scripts/watch.mjs src-tl/cf \
         src-tl/drivers/cf_replica.tl src-tl/drivers/cf_store_dst.tl \
         src-tl/tests/cf_dst.files src-tl/tests/cf_dst.run tests/cf tests/cf_store README.md; do
  rm -rf "$T/$f"
  # per-file links, so a script's own path resolves inside the tree
  # (host/ui/node_modules: the homepage's build-time packages, not sources)
  (cd "$R" && find "$f" -path host/ui/node_modules -prune -o -type f -print) | while IFS= read -r p; do
    mkdir -p "$T/$(dirname "$p")"
    ln -s "$R/$p" "$T/$p"
  done
done
echo "$T"
