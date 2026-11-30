#!/bin/sh
# The intrinsics whose contracts the checker assumes: the registry
# src-tl/tl0c/intrinsics.tl ("// intrinsic NAME" lines) once it exists,
# until then tl0c/lex.tl's builtin symbols S_EXIT .. S_NW_LAST. A new one
# comes with its spec and differential test. Ratchet: "Trusted base
# ratchet: intrinsics <= N".
set -eu
reg=src-tl/tl0c/intrinsics.tl
if [ -f "$reg" ]; then
    n=$(grep -c '^// intrinsic ' "$reg" || :)
    echo "meter intrinsics $n intrinsics in $reg"
else
    n=$(awk '/^const S_EXIT = /{on=1} on && /^const S_[A-Z0-9_]* = [0-9]+;/{n++} /^const S_NW_LAST /{print n + 0; exit}' src-tl/tl0c/lex.tl)
    echo "meter intrinsics $n intrinsics tl0c/lex.tl S_EXIT .. S_NW_LAST (no registry $reg yet)"
fi
