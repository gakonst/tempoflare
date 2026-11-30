#!/bin/sh
# The DST's module host for one program (src-tl/dst/g0host.tl), started by
# dst/native_g0.tl from the repository root with stdin and stdout on pipes.
# stdin: gen0's module of the program (prefix g0m) up to the line
# "// ---- end of gen0 module"; then the host's frames. The module, less its
# node bindings (the node's, as tests/oracle/run.sh drops them), is built
# with rt.tl, exec/word.tl, node/pc_lg.tl and g0host.tl by seed/tlc build0
# into a temporary directory, and runs on the rest of stdin. The host's
# copy gets one line at the top of each walk loop (gen0's head "while
# lr_iszero(CUR) == 0 && jS < 16777216 fuel 16777216 {"): it ends the op
# with GH_WALK + S where interp.tl reverts the walk (g0host.tl's header);
# gen0's output is otherwise run as it is. A build that
# fails prints tl0c's error on stderr and exits 1 before the host's ready
# word, which dst/native_g0.tl reports.
set -u
d=$(mktemp -d "${TMPDIR:-/tmp}/tldst.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT INT TERM
sed -n '/^\/\/ ---- end of gen0 module$/q; p' > "$d/m.tl"
{
  for f in rt.tl exec/word.tl node/pc_lg.tl; do cat "src-tl/$f"; printf '\n\034'; done
  sed -e '/^\/\/ ---- node bindings (gen0/,/^\/\/ ---- end of node bindings/d' \
    -e 's/^\( *\)while lr_iszero([^)]*) == 0 \&\& j\([0-9][0-9]*\) < 16777216 fuel 16777216 {$/&\n\1    if gh_walk(j\2) != 0 {\n\1        return GH_WALK + \2;\n\1    }/' "$d/m.tl"; printf '\n\034'
  cat src-tl/dst/g0host.tl
} > "$d/h.src"
seed/tlc build0 < "$d/h.src" > "$d/h" 2> "$d/err" || { echo "dst-host: the module host does not build:" >&2; head -c 2000 "$d/err" >&2; exit 1; }
chmod +x "$d/h"
"$d/h"
