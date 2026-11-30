#!/bin/sh
# meter result_ignores: the @ignore("why") escapes of tl0c's error-result
# rule (src-tl/tl0c/enum.tl, error 237; docs/ARCHITECTURE.md, "Error results
# are must-use"): each says why a call's failure is dropped on purpose or
# falls through to code that handles it (a flag left at its default, a slot
# read only to warm it). Lexical, like the rest of the meter: the compiler
# rejects an @ignore that covers no such site, so every one counted is a
# real ignore. Ratcheted by "Ignore ratchet: result_ignores <= N"; it only
# goes down. VERBOSE=1 lists them on stderr.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
list=$(grep -rn --include='*.tl' '@ignore("' src-tl | grep -v '^src-tl/tl0c/' || :)
n=0
[ -z "$list" ] || n=$(printf '%s\n' "$list" | wc -l | tr -d ' ')
[ -z "$(printenv VERBOSE || :)" ] || printf '%s\n' "$list" >&2
echo "meter result_ignores $n sites @ignore escapes of the error-result rule (237)"
