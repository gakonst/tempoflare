#!/bin/sh
# UNACTIVATED proposal: promote to node/fetch_witness.sh only after acceptance.
# Witness orchestration is TL. This boundary only hashes/builds/caches/execs.
# Linux x86-64; TLC selects the historical file-list frontend when nonempty.
set -eu
R=$(CDPATH= cd -- "$(dirname -- "$(readlink -f -- "$0")")/../.." && pwd -P)
M=stdin; C=${TL0C:-$R/seed/tlc}
if [ -n "${TLC:-}" ]; then M=files; C=$TLC; fi
C=$(readlink -f -- "$(command -v "$C")")
L=$R/src-tl/fetch_witness/sources.list
key() {
  H=$(
    printf '%s\n' "$M"
    sha256sum "$C" "$L" "$R/src-tl/node/fetch_witness.sh" "$R/scripts/build0.sh" || exit
    case "$C" in
      "$R/tests/spf/tlc.sh"|"$R/tests/crypto/tlc.sh")
        E=$(readlink -f -- "$(command -v "${TL0C:-$R/seed/tlc}")") || exit
        sha256sum "$E" || exit ;;
    esac
    while IFS= read -r f; do sha256sum "$R/$f" || exit; done < "$L"
  ) || return
  printf '%s\n' "$H" | sha256sum | cut -d ' ' -f 1
}
K=$(key)
D=$R/target/fetch-witness
mkdir -p -- "$D"
B=$D/$K
(
  flock 9
  [ "$K" = "$(key)" ] || exit 75
  if [ ! -x "$B" ]; then
    T=$(mktemp -d "$D/.build.XXXXXXXX")
    trap 'rm -rf -- "$T"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    set --
    while IFS= read -r f; do set -- "$@" "$R/$f"; done < "$L"
    if [ "$M" = files ]; then
      "$C" build0 "$@" -o "$T/program" > "$T/build.out"
    else
      TL0C="$C" /bin/sh "$R/scripts/build0.sh" -o "$T/program" "$@"
    fi
    [ -s "$T/program" ]
    [ "$K" = "$(key)" ] || exit 75
    chmod 700 "$T/program"
    mv -f -- "$T/program" "$B"
  fi
) 9> "$B.lock"
exec "$B" "$R" "$1" "$2" "$3"
