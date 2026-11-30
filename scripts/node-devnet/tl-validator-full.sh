#!/bin/sh
# Native TL orchestration; shell is only the content-keyed seed build/exec boundary.
# usage: tl-validator-full.sh SLOT GENESIS [JOURNAL]
# Validator env is unchanged. TL_LAUNCHER_CACHE overrides the launcher cache only.
set -eu
case $(uname -sm) in 'Linux x86_64') ;; *) echo 'tl-validator-full: Linux x86_64 required' >&2; exit 69;; esac
R=$(CDPATH= cd -- "$(dirname -- "$(readlink -f -- "$0")")/../.." && pwd -P)
# Never trust a stale exported root, argv[0] symlink directory, cwd or PATH.
export TL_LAUNCHER_ROOT="$R"
C=${TL_LAUNCHER_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/tempolang/launcher}
# cd below affects only build children: SLOT/GENESIS/JOURNAL keep caller-relative semantics.
mkdir -p -- "$C"
C=$(CDPATH= cd -- "$C" && pwd -P)
K=$(/bin/sh "$R/scripts/node-devnet/build-launcher.sh" --key)
B=$C/validator-launcher-$K
(
  flock 9
  # Recheck under lock: never compile different inputs into an old content key.
  [ "$K" = "$(/bin/sh "$R/scripts/node-devnet/build-launcher.sh" --key)" ] || exit 75
  if [ ! -x "$B" ]; then
    /bin/sh "$R/scripts/node-devnet/build-launcher.sh" "$R/seed/tlc" "$B"
    if [ "$K" != "$(/bin/sh "$R/scripts/node-devnet/build-launcher.sh" --key)" ]; then
      rm -f -- "$B"
      exit 75
    fi
  fi
) 9> "$B.lock"
# mixnet callers intentionally invoke THIS file with sh; never pass the ELF to sh.
exec "$B" "$@"
