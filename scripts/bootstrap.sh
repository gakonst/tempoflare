#!/bin/sh
# The bootstrap check (docs/ARCHITECTURE.md, Bootstrap): the committed seed
# rebuilds itself from src-tl/ byte for byte, with no Rust.
#
#   scripts/bootstrap.sh            seed builds tlc, tlc builds tlc, compare
#   scripts/bootstrap.sh --update   after a change to src-tl/: rebuild the
#                                   seed from source until it is a fixed
#                                   point, then commit seed/ by hand
#
# seed/tlc is tlc (src-tl/tlc.tl: check, gen, run and build0, the tl0
# compiler of src-tl/tl0c), built by itself; seed/FILES (= src-tl/tlc.files)
# lists its sources under src-tl/ in build order; seed/SHA256 pins its
# bytes. The check:
#
#   stage1 = seed/tlc build0 < cat FILES   the seed compiles the compiler
#   stage2 = stage1 build0   < cat FILES   which compiles itself
#   seed/tlc == stage1 == stage2, and sha256(seed/tlc) == seed/SHA256
#
# Auditing the seed (diverse double-compiling): the Rust stage0 is in git
# history (the last commit with src/tl0; cargo build --release). Build
# tl0c with it from that commit's src-tl, use that tl0c (it ignores its
# argument) as TL0C=... scripts/build0.sh -o stage1 $(sed 's|^|src-tl/|'
# seed/FILES), and compare stage1 with seed/tlc. The last Rust commit checked that
# the last Rust-built tl0c seed and tlc build0 compile tlc.files to the
# same bytes.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
# the seed is built in the default code layout (tlc build0 reads these)
unset TL_ALIGN_FN TL_ALIGN_LOOP TL_TEXT_PAD
work=${BOOTSTRAP_DIR:-$root/target/bootstrap}
mkdir -p "$work"
files=$(sed 's|^|src-tl/|' seed/FILES)

build() { # compiler out
    if ! TL0C="$1" scripts/build0.sh -o "$2" $files; then
        echo "bootstrap: FAIL: $1 does not compile seed/FILES" >&2
        exit 1
    fi
}

same() { # a b what
    if ! cmp -s "$1" "$2"; then
        echo "bootstrap: FAIL: $3 ($(wc -c < "$1") vs $(wc -c < "$2") bytes; first difference: $(cmp "$1" "$2" 2>&1 | head -1))" >&2
        exit 1
    fi
}

if [ "${1:-}" = "--update" ]; then
    build seed/tlc "$work/stage1"
    build "$work/stage1" "$work/stage2"
    build "$work/stage2" "$work/stage3"
    same "$work/stage2" "$work/stage3" "stage2 and stage3 differ: no fixed point"
    cp "$work/stage2" seed/tlc
    (cd seed && sha256sum tlc > SHA256)
    echo "bootstrap: seed/tlc updated ($(wc -c < seed/tlc) bytes): $(cut -d' ' -f1 seed/SHA256)"
    exit 0
fi

(cd seed && sha256sum -c --quiet SHA256) || { echo "bootstrap: FAIL: seed/tlc does not match seed/SHA256" >&2; exit 1; }
build seed/tlc "$work/stage1"
same seed/tlc "$work/stage1" "the seed does not rebuild itself from src-tl/ (seed/tlc vs stage1)"
build "$work/stage1" "$work/stage2"
same "$work/stage1" "$work/stage2" "stage1 and stage2 differ"
echo "bootstrap: ok: seed/tlc == stage1 == stage2 ($(wc -c < seed/tlc) bytes, sha256 $(cut -d' ' -f1 seed/SHA256))"
