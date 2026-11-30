#!/bin/sh
# The node scorecard (docs/ARCHITECTURE.md, "Node scorecard"): how much of
# the node that runs is checked, proven and generated, hand-written or
# trusted, and how many functions have more than one definition.
#
# The node that runs is the binaries the devnets and bundles run, in every
# build mode:
#   validator  scripts/node-devnet/build-validator.sh (tl-validator-full.sh),
#              once per mode in VMODES below: the default (STATE_FILES=full),
#              the pipelined propose (PIPE_PROPOSE=1), STATE_FILES=xe, and
#              STATE_FILES=disk3 with its stub and its xe seam (D3_XE=1)
#   follower   STATE_FILES=full scripts/node-follow/build.sh (mixnet/tl-follow.sh,
#              node-follow/p2p.sh), and the witness follower (no
#              STATE_FILES: node/witness.tl over node/state_store.tl, the
#              live follower of scripts/node-devnet/follow.sh)
# Their file lists come from running those scripts as written, with a tlc
# that only records what it is given and a sed that records each file it
# reads into a file: the validator's sources are the files its build
# concatenates, the follower's the files it passes to build0, and a staged
# copy (a renamed voter.tl, store/state.tl, ...) counts as the source file
# it was made from. Each source file counts once (seed/tlc meter0).
#
#   scripts/scorecard.sh           the scorecard, with its lists
#   scripts/scorecard.sh --check   also the ratchet (docs/scorecard.txt):
#                                  exit 1 if a max went up or a min went down;
#                                  it gates absolute counts only, the shares
#                                  (%, checked_permille) are reported
#   scripts/scorecard.sh --files   only the node's source files, per build
#   scripts/scorecard.sh --storage the storage scorecard: the measured rows
#                                  of docs/scorecard.txt ("storage" lines,
#                                  scripts/storage/rows.sh), one table per
#                                  dataset and group (docs/ARCHITECTURE.md,
#                                  "Storage scorecard"); --check validates
#                                  those lines too
#
# The compiler is $TL0C (default seed/tlc). Linux only (/proc/self/fd).
set -eu
root=$(cd "$(dirname "$0")/.." && pwd -P)
cd "$root"
tlc=${TL0C:-$root/seed/tlc}
mode=${1:-}
ratchet=docs/scorecard.txt

# ---- the storage scorecard: rows measured on a box (scripts/storage/) ----
# storage <axis.metric> <impl> <dataset> <value> <unit> <group> <cold> <mem_cap>
storage_lines() { awk '$1 == "storage"' "$ratchet"; }
storage_check() { # malformed storage lines -> stderr; status 1 if any
  storage_lines | awk '
    NF != 9 { print "scorecard: FAIL: storage line has " NF " fields, want 9: " $0; bad = 1; next }
    $2 !~ /^(import|writeamp|disk|startup|rss|replay|commit)\.[a-z0-9_]+$/ { print "scorecard: FAIL: storage line: unknown axis.metric " $2; bad = 1 }
    $3 !~ /^(reth|zempo|tempolang)(@[A-Za-z0-9._-]+)?$/ { print "scorecard: FAIL: storage line: unknown impl " $3; bad = 1 }
    $5 !~ /^(-|-?[0-9]+(\.[0-9]+)?(e[+-]?[0-9]+)?)$/ { print "scorecard: FAIL: storage line: value " $5 " is not a number or -"; bad = 1 }
    $8 !~ /^[01]$/ || $9 !~ /^[0-9]+$/ { print "scorecard: FAIL: storage line: cold/mem_cap " $8 " " $9; bad = 1 }
    END { exit bad }' >&2
}
storage_report() {
  echo "storage scorecard (docs/scorecard.txt storage lines; scripts/storage/run.sh, matched runs: every row of a group on one host, interleaved; docs/ARCHITECTURE.md, \"Storage scorecard\")"
  storage_lines | awk '
    { cond = ($8 == 1 ? " cold" ($9 > 0 ? " cap=" sprintf("%.1fG", $9 / 1073741824) : " (no cap)") : "")
      t = $4 " " $7 cond; if (!(t in seen)) { seen[t] = 1; tabs[++nt] = t }
      if (!((t, $3) in hi)) { hi[t, $3] = 1; impls[t] = impls[t] " " $3 }
      if (!((t, $2) in hm)) { hm[t, $2] = 1; mets[t] = mets[t] " " $2; unit[t, $2] = $6 }
      v[t, $2, $3] = $5 }
    function fmt(x, u) { if (x == "-" || x == "") return "-"
      if (u == "B") { if (x >= 1073741824) return sprintf("%.2fG", x / 1073741824); if (x >= 1048576) return sprintf("%.1fM", x / 1048576); if (x >= 1024) return sprintf("%.1fK", x / 1024) }
      return x }
    END { for (i = 1; i <= nt; i++) { t = tabs[i]; ni = split(impls[t], im, " "); nm = split(mets[t], me, " ")
        printf "\n%s\n  %-34s", t, "metric"; for (j = 1; j <= ni; j++) printf " %16s", im[j]; printf "\n"
        for (k = 1; k <= nm; k++) { printf "  %-34s", me[k] " (" unit[t, me[k]] ")"
          for (j = 1; j <= ni; j++) printf " %16s", fmt(v[t, me[k], im[j]], unit[t, me[k]]); printf "\n" } } }'
}
if [ "$mode" = --storage ]; then storage_report; storage_check; exit; fi

T=$(mktemp -d "${TMPDIR:-/tmp}/scorecard.XXXXXX")
trap 'rm -rf "$T"' EXIT INT TERM
mkdir -p "$T/bin" "$T/log" "$T/tmp" "$T/out"
real_sed=$(command -v sed)
# a shell whose sed is a builtin answers "sed": find the sed on PATH
case $real_sed in /*) ;; *) real_sed=$(IFS=:; for d in $PATH; do [ -x "$d/sed" ] && { echo "$d/sed"; break; }; done) ;; esac
[ -n "$real_sed" ] || { echo "scorecard: FAIL: no sed on PATH" >&2; exit 1; }

# ---- the builds' file lists ----
cat > "$T/bin/tlc" <<'EOF'
#!/bin/sh
# records its arguments; reads (and drops) stdin
printf '%s\n' "$@" > "$SC_LOG/tlc.args"
cat > /dev/null
EOF
cat > "$T/bin/sed" <<'EOF'
#!/bin/sh
# records a sed that reads a file into a file: its output, its input (a
# snapshot of it) and its arguments
out=$(readlink -f /proc/$$/fd/1 2> /dev/null || :)
in=""
for a in "$@"; do [ -f "$a" ] && in=$a; done
if [ -n "$in" ] && [ -f "$out" ]; then
  k=$(($(cat "$SC_LOG/n" 2> /dev/null || echo 0) + 1)); echo $k > "$SC_LOG/n"
  cp "$in" "$SC_LOG/snap.$k"
  { printf 'S\t%s\t%s\t%s\n' "$k" "$out" "$(readlink -f "$in")"
    for a in "$@"; do printf 'A\t%s\t%s\n' "$k" "$a"; done; } >> "$SC_LOG/sed.log"
fi
exec "$SC_REAL_SED" "$@"
EOF
chmod +x "$T/bin/tlc" "$T/bin/sed"
run_build() { # name script [env...]
  name=$1; script=$2; shift 2
  mkdir -p "$T/log/$name"
  env -u CRYPTO_DIR -u STORE_DIR -u EXEC_DIR -u PC_FILES -u STATE_FILES -u HANDLER_FILES \
    -u FIN -u DRIVER -u KEEP_SRC "$@" PATH="$T/bin:$PATH" TMPDIR="$T/tmp" \
    SC_LOG="$T/log/$name" SC_REAL_SED="$real_sed" sh "$script" "$T/bin/tlc" "$T/out/$name" < /dev/null > "$T/log/$name/stdout" 2>&1 ||
    { echo "scorecard: FAIL: $script did not run:" >&2; cat "$T/log/$name/stdout" >&2; exit 1; }
  touch "$T/log/$name/sed.log"
}
# The disk node's state seam (STATE_FILES=disk3: node/state_disk3.tl, the
# backend itself; disk2 is retired) is built too, in the background beside the counted builds, and
# must build: a change that checks a function only the full builds can
# prove (53fd6377 marked state_full.tl's sf_store_block @total; the disk
# stores' st_back are not) broke every disk build on main unnoticed. The
# state drivers (tests/node/state_disk/build.sh) link exactly those files
# in seconds, where a disk validator takes minutes. They count toward
# nothing. SC_NO_DISK=1 skips them (--files does already).
disk_build() { # disk3
  mkdir -p "$T/disk"
  env -u STATE_FILES TL0C="$tlc" sh tests/node/state_disk/build.sh "$1" "$T/disk/$1" \
    < /dev/null > "$T/disk/$1.log" 2>&1 && echo ok > "$T/disk/$1.rc" || echo fail > "$T/disk/$1.rc"
}
sc_disk=0
if [ "$mode" != --files ] && [ -z "${SC_NO_DISK:-}" ]; then
  sc_disk=1
  disk_build disk3 & sc_dk3=$!
fi
run_build validator scripts/node-devnet/build-validator.sh
run_build follower scripts/node-follow/build.sh STATE_FILES=full
run_build follower_witness scripts/node-follow/build.sh
# the validator's other modes, name:VAR=v,VAR=v (each counts as a build of
# its own; their files join node.files, so a file only one mode links is
# metered and ratcheted like the rest)
VMODES="validator_pipe:PIPE_PROPOSE=1 validator_xe:STATE_FILES=xe validator_disk3:STATE_FILES=disk3 validator_disk3_xe:STATE_FILES=disk3,D3_XE=1 validator_disk3_pipe:STATE_FILES=disk3,D3_XE=1,PIPE_PROPOSE=1 validator_xe_d3:STATE_FILES=xe,XE_COLD=disk3"
# (all at once: each only reads the tree and writes its own log)
BUILDS="validator follower follower_witness"; pids=""
for m in $VMODES; do
  # shellcheck disable=SC2046
  run_build "${m%%:*}" scripts/node-devnet/build-validator.sh $(echo "${m#*:}" | tr ',' ' ') & pids="$pids $!"
  BUILDS="$BUILDS ${m%%:*}"
done
for p in $pids; do wait "$p" || exit 1; done
# staged copy -> the file it was made from, then the files each build links
cat "$T"/log/*/sed.log | awk -F '\t' '$1 == "S" { print $3 "\t" $4 }' > "$T/stage"
resolve() { # each path on stdin -> a repository path, or "@gen <path>" for a file a script wrote
  awk -F '\t' -v root="$root/" '
  NR == FNR { m[$1] = $2; next }
  { f = $0; if (f !~ /^\//) f = root f
    for (i = 0; i < 20 && (f in m); i++) f = m[f]
    if (index(f, root) == 1) print substr(f, length(root) + 1); else print "@gen " f }' "$T/stage" -
}
# validator (each mode): the files its concatenation reads, in order
for b in $BUILDS; do
  case $b in follower*) continue;; esac
  awk -F '\t' '$1 == "S" && $3 ~ /\/all\.tl$/ && $4 !~ /\/all\.tl$/ { print $4 }' "$T/log/$b/sed.log" | resolve > "$T/$b.all"
done
# follower (each): build0's arguments but -o and its output
for b in follower follower_witness; do
  awk 'NR == 1 && $0 == "build0" { next } $0 == "-o" { skip = 1; next } skip { skip = 0; next } { print }' \
    "$T/log/$b/tlc.args" | resolve > "$T/$b.all"
done
for b in $BUILDS; do
  [ -s "$T/$b.all" ] || { echo "scorecard: FAIL: no source files found for the $b build" >&2; exit 1; }
  grep -v '^@gen ' "$T/$b.all" | awk '!s[$0]++' > "$T/$b.files"
  grep '^@gen ' "$T/$b.all" | sed 's|.*/||' | awk '!s[$0]++' > "$T/$b.gen" || :
done
for b in $BUILDS; do cat "$T/$b.files"; done | awk '!s[$0]++' > "$T/node.files"
# Every source file the node's build scripts name must be in node.files:
# a file only a mode VMODES lacks links (a new backend, a new switch) would
# be invisible to every count below. The scripts name files as $S/, $T/,
# $C/ or $X/ paths (src-tl, its store, crypto, exec) and xe/xe.files lists
# them one per line. Files no node mode links (stubs of test or stub-exec
# builds) are listed in $ratchet as "unlinked <path> <reason>".
{ cat src-tl/node/sources.sh src-tl/node/rpc_files.sh scripts/node-devnet/build-validator.sh scripts/node-follow/build.sh |
    grep -v '^[[:space:]]*#' | grep -oE '\$\{?(S|T|C|X)\}?/[A-Za-z0-9_/.-]+\.tl' |
    "$real_sed" -e 's|^\$[{]\{0,1\}S[}]\{0,1\}/|src-tl/|' -e 's|^\$[{]\{0,1\}T[}]\{0,1\}/|src-tl/store/|' \
      -e 's|^\$[{]\{0,1\}C[}]\{0,1\}/|src-tl/crypto/|' -e 's|^\$[{]\{0,1\}X[}]\{0,1\}/|src-tl/exec/|'
  "$real_sed" -e 's|#.*||' -e '/^[[:space:]]*$/d' -e 's|^[[:space:]]*|src-tl/|' -e 's|[[:space:]]*$||' src-tl/xe/xe.files
} | sort -u | while read -r f; do [ -f "$f" ] && echo "$f"; done > "$T/named"
awk '$1 == "unlinked" { print $2 }' "$ratchet" | sort -u > "$T/unlinked"
sort -u "$T/node.files" > "$T/node.sorted"
comm -23 "$T/named" "$T/node.sorted" | comm -23 - "$T/unlinked" > "$T/uncounted"
comm -12 "$T/unlinked" "$T/node.sorted" > "$T/unlinked.linked"
if [ "$sc_disk" = 1 ]; then
  wait "$sc_dk3"
  for sf in disk3; do
    [ "$(cat "$T/disk/$sf.rc" 2>/dev/null)" = ok ] ||
      { echo "scorecard: FAIL: the STATE_FILES=$sf state seam does not build (tests/node/state_disk/build.sh $sf):" >&2; tail -n 3 "$T/disk/$sf.log" >&2; exit 1; }
  done
  echo "scorecard: the STATE_FILES=disk3 state seam builds"
fi
if [ "$mode" = --files ]; then
  for b in $BUILDS; do sed "s/^/$b /" "$T/$b.files"; sed "s/^/$b (written by the build) /" "$T/$b.gen"; done
  exit 0
fi

# ---- meter0 per file ----
while read -r f; do
  echo "F $f"
  "$tlc" meter0 < "$f" || { echo "scorecard: FAIL: tlc meter0 rejected $f" >&2; exit 1; }
done < "$T/node.files" > "$T/raw"

# ---- proven-generated: gen0's modules, regenerated byte for byte ----
# A build file whose first line says "Generated by gen0 from <program>" and
# that gen0 (built here from src-tl, as tests/oracle/run.sh builds it)
# regenerates byte-identically from that program counts as proven-generated.
S=src-tl
: > "$T/gen0.ok"; : > "$T/gen0.stale"; : > "$T/gen0.why"
grep -l '^// Generated by gen0 from ' $(cat "$T/node.files") > "$T/gen0.cand" 2> /dev/null || :
if [ -s "$T/gen0.cand" ]; then
  for f in $S/rt.tl $S/sys.tl $S/u256.tl $S/num.tl $S/lex.tl $S/parse.tl $S/prover.tl $S/check.tl $S/flow.tl $S/errs.tl $S/lin.tl $S/aara.tl $S/costw.tl $S/gen0.tl $S/drivers/gen0.tl; do
    cat "$f"; printf '\n\034'
  done > "$T/gen0.src"
  "$tlc" build0 < "$T/gen0.src" > "$T/gen0" 2> "$T/gen0.err" || { echo "scorecard: FAIL: cannot build gen0: $(head -c 300 "$T/gen0.err")" >&2; exit 1; }
  chmod +x "$T/gen0"
  # One gen0 per module, all at once (a module's check can take minutes);
  # each writes its own result, collected in the candidates' order.
  i=0
  while read -r f; do
    i=$((i + 1))
    (
    prog=$(sed -n '1s|^// Generated by gen0 from \([^:]*\):.*|\1|p' "$f")
    pre=$(sed -n 's/^const \(tlg_[A-Za-z0-9]*\(_[a-z0-9]*\)*\)_E_.*/\1/p' "$f" | head -1)
    [ -n "$pre" ] || pre=tlg_$(basename "$prog" .tl)
    # gen0 must exit 0 and print the module byte for byte. A gen0 that
    # exits non-zero (killed, out of processes or memory under load) runs
    # once more; its stderr is kept so a stale module says why.
    o="$T/gen0.r.$i.out"; e="$T/gen0.r.$i.err"; rc=1; n=0
    if [ -f "$prog" ]; then
      while [ "$rc" -ne 0 ] && [ "$n" -lt 2 ]; do
        n=$((n + 1)); rc=0
        "$T/gen0" "$prog" "$pre" > "$o" 2> "$e" || rc=$?
      done
    fi
    if [ "$rc" -eq 0 ] && cmp -s "$o" "$f"; then
      printf '%s %s\n' "$f" "$prog" > "$T/gen0.r.$i.ok"
    else
      printf '%s %s\n' "$f" "$prog" > "$T/gen0.r.$i.stale"
      if [ ! -f "$prog" ]; then why="program $prog missing"
      elif [ "$rc" -ne 0 ]; then why="gen0 exit $rc after $n tries: $(tail -c 300 "$e" | tr '\n' ' ')"
      else why="output differs at $(cmp "$o" "$f" 2>&1 | sed 's/.* differ: //')"
      fi
      printf '%s: %s\n' "$f" "$why" > "$T/gen0.r.$i.why"
    fi
    rm -f "$o"
    ) &
  done < "$T/gen0.cand"
  wait
  j=1
  while [ "$j" -le "$i" ]; do
    if [ -f "$T/gen0.r.$j.ok" ]; then cat "$T/gen0.r.$j.ok" >> "$T/gen0.ok"; else cat "$T/gen0.r.$j.stale" >> "$T/gen0.stale"; cat "$T/gen0.r.$j.why" >> "$T/gen0.why"; fi
    j=$((j + 1))
  done
fi

# ---- functions: name, file, normalized body ----
# "file name line body-tokens signature body": tokens without whitespace
# or comments; the function's own name becomes $F and its parameters and let-locals $1, $2, ... in order of first use, so a
# copy renamed (or with renamed locals) hashes the same.
cat > "$T/fns.awk" <<'EOF'
function emit(   i, t, sig, body, seen, k, nb) {
  for (i = 1; i <= n; i++) if (tk[i] == ":" && i > 1 && pdepth[i] == 1 && insig[i]) loc[tk[i - 1]] = 1
  sig = ""; body = ""; k = 0; nb = 0
  for (i = 1; i <= n; i++) {
    t = tk[i]
    if (t == name) t = "$F"
    else if (t in loc) { if (!(t in seen)) seen[t] = "$" (++k); t = seen[t] }
    if (insig[i]) sig = sig " " t; else { body = body " " t; nb++ }
  }
  printf "%s\t%s\t%d\t%d\t%s\t%s\n", FILENAME, name, line, nb, sig, body
  for (t in loc) delete loc[t]
}
function tok(t) {
  if (st == 0) { if (t == "fn") st = 1; return }
  if (st == 1) {
    if (t ~ /^[A-Za-z_]/) { name = t; line = FNR; st = 2; n = 0; pd = 0; prev = ""; return }
    st = 0; return
  }
  if (st == 2) {
    if (t == "(") pd++
    if (t == ";" && pd == 0) { st = 0; return }
    if (t == "{" && pd == 0) { st = 3; bd = 1; n++; tk[n] = t; insig[n] = 0; pdepth[n] = 0; return }
    n++; tk[n] = t; insig[n] = 1; pdepth[n] = pd
    if (t == ")") pd--
    return
  }
  n++; tk[n] = t; insig[n] = 0; pdepth[n] = 0
  if (prev == "let" && t ~ /^[A-Za-z_]/) loc[t] = 1
  prev = t
  if (t == "{") bd++
  else if (t == "}") { bd--; if (bd == 0) { emit(); st = 0 } }
}
FNR == 1 { st = 0 }
{
  s = $0
  while (length(s) > 0) {
    if (match(s, /^[ \t\r]+/)) { s = substr(s, RLENGTH + 1); continue }
    if (substr(s, 1, 2) == "//") break
    if (match(s, /^"([^"\\]|\\.)*"/) || match(s, /^'([^'\\]|\\.)*'/) || match(s, /^[A-Za-z_][A-Za-z0-9_]*/) || match(s, /^[0-9][A-Za-z0-9_]*/)) t = substr(s, 1, RLENGTH)
    else { t = substr(s, 1, 1); RLENGTH = 1 }
    s = substr(s, RLENGTH + 1)
    tok(t)
  }
}
EOF
awk -f "$T/fns.awk" $(cat "$T/node.files") > "$T/fns"

# ---- the numbers ----
awk -v gen="$T/gen0.ok" '
BEGIN { while ((getline l < gen) > 0) { split(l, a, " "); g[a[1]] = 1 } }
/^F / { f = $2; next }
# lines of a gen0 module count as proven (G) only, whatever its annotations
/^C / { if (f in g) G += $2 + $4 + $6; else { C += $2; TT += $4; L += $6 }; next }
/^t / && !(f in g) { n++; r = $0; sub(/^t [^ ]+ /, "", r); if (r ~ /not checked yet|[Ff]orwarder/) { fw++; if ($2 ~ /^vgl_/) vg++ } }
END {
  N = C + TT + L + G
  printf "fn_lines %d\n", N
  printf "hand_written_lines %d %.1f%%\n", L, 100 * L / N
  printf "checked_lines %d %.1f%%\n", C, 100 * C / N
  # checked or proven: a gen0 module (G) is checked, and proven besides
  printf "checked_permille %d\n", int(1000 * (C + G) / N)
  printf "proven_lines %d %.2f%%\n", G, 100 * G / N
  printf "trusted_lines %d %.1f%%\n", TT, 100 * TT / N
  printf "trusted_fns %d\n", n
  printf "forwarders %d (vgl_ %d)\n", fw, vg
}' "$T/raw" > "$T/sum"
build_line() { # one build: its files, function lines and shares
  awk -v b="$1" -v gen="$T/gen0.ok" 'BEGIN { while ((getline l < gen) > 0) { split(l, a, " "); g[a[1]] = 1 } }
    NR == FNR { in_b[$0] = 1; next } /^F / { k = ($2 in in_b); nf += k; p = ($2 in g); next }
    k && /^C / { if (p) G += $2 + $4 + $6; else { C += $2; TT += $4; L += $6 } }
    END { N = C + TT + L + G; printf "build %s files %d fn_lines %d checked %d (%.1f%%) hand_written %d trusted %d proven %d\n", b, nf, N, C, 100 * C / N, L, TT, G }' "$T/$1.files" "$T/raw"
}
# @modifies_assumed: functions whose call2 runs generated code assumed to
# store no tl0 global (tests/jit_stores checks it), counted per source line.
echo "modifies_assumed $(cat $(cat "$T/node.files") | grep -c '@modifies_assumed(' || :)" >> "$T/sum"
echo "legacy_files $(grep -l '^@legacy;' $(awk 'NR == FNR { g[$1] = 1; next } !($0 in g)' "$T/gen0.ok" "$T/node.files") | wc -l)" >> "$T/sum"
# @cost(N, "reason") assumptions (tl0c/cost.tl): instruction counts of
# callees that @insns budgets take on trust, like @trusted. Counted over
# every source file outside src-tl/tests, as meter.sh counts @trusted, not
# only the validator and follower builds: a file linked only by another
# mode (STATE_FILES=xe, the disk3 seam) counts too. An attribute is a line
# that starts with @cost( (comments that mention it don't count).
# gen0's committed modules (first line "// Generated by gen0 from ...") are
# skipped: their @cost lines are computed from the spec (AARA's vector) and a
# gate regenerates every module byte for byte, so none is an assumption.
echo "cost_assumed $(find src-tl -name '*.tl' ! -path 'src-tl/tests/*' -exec awk 'FNR == 1 { gen = ($0 ~ /^\/\/ Generated by gen0 /) } !gen && /^[[:space:]]*@cost[(]/ { n++ } END { print n + 0 }' {} + | awk '{ s += $1 } END { print s + 0 }')" >> "$T/sum"
# @event("reason") cold paths (tl0c/cost.tl): calls the budgets count as 0.
# Counted the same way: every line that starts with @event( outside
# src-tl/tests.
echo "cost_events $(find src-tl -name '*.tl' ! -path 'src-tl/tests/*' -exec grep -hE '^[[:space:]]*@event[(]' {} + | wc -l)" >> "$T/sum"
# @jit(N, "reason") forms (tl0c/cost.tl): calls into generated code whose
# pages the program decodes and checks at setup (crypto/jit_bound.tl), so
# reported beside cost_assumed, not counted in it. Counted the same way.
echo "jit_verified $(find src-tl -name '*.tl' ! -path 'src-tl/tests/*' -exec grep -hE '^[[:space:]]*@jit[(]' {} + | wc -l)" >> "$T/sum"

# ---- duplicate definitions ----
# (a) a name defined in more than one source file of a build
for b in $BUILDS; do
  awk -F '\t' 'NR == FNR { in_b[$0] = 1; next } ($1 in in_b) { print $2 "\t" $1 }' "$T/$b.files" "$T/fns" | sort -u |
    awk -F '\t' '{ c[$1]++; w[$1] = w[$1] " " $2 } END { for (k in c) if (c[k] > 1) print k w[k] }'
done | sort | awk '!s[$1]++' > "$T/dup_names"
# (b) a name a build renames with sed in a file that defines it: two
# definitions linked under two names (SED in node/sources.sh, TRS in
# node-follow/build.sh)
for b in $BUILDS; do
  L=$T/log/$b
  awk -F '\t' '
  function expand(p, repl, k,   pre, alts, suf, parts, i, m, nm, nw) {
    gsub(/\\b/, "", p); gsub(/\\\(/, "(", p); gsub(/\\\)/, ")", p); gsub(/\\\|/, "|", p)
    if (match(p, /\([^()]*\)/)) {
      pre = substr(p, 1, RSTART - 1); alts = substr(p, RSTART + 1, RLENGTH - 2); suf = substr(p, RSTART + RLENGTH)
      m = split(alts, parts, "|")
    } else { pre = p; suf = ""; m = 1; parts[1] = "" }
    for (i = 1; i <= m; i++) {
      nm = pre parts[i] suf; nw = repl; gsub(/\\1/, parts[i], nw)
      if (nm ~ /^[A-Za-z_][A-Za-z0-9_]*$/ && nm != nw) print k "\t" nm "\t" nw
    }
  }
  $1 == "S" { inp[$2] = $4; next }
  $1 == "A" && $3 != "-E" && $3 != "-e" && $3 != "-n" && $3 != inp[$2] {
    np = split($3, pieces, ";")
    for (j = 1; j <= np; j++) {
      x = pieces[j]; sub(/^[ \t]+/, "", x)
      if (x !~ /^s\//) continue
      split(x, f, "/")
      if (f[2] ~ /\\b/) expand(f[2], f[3], $2)
    }
  }' "$L/sed.log" > "$L/renames"
  for k in $(cut -f1 "$L/renames" | sort -u); do
    awk -f "$T/fns.awk" "$L/snap.$k" | cut -f2 | sed "s/^/$k	/"
  done > "$L/snapdefs"
  awk -F '\t' '$1 == "S" { print $2 "\t" $4 }' "$L/sed.log" > "$L/inputs"
  awk -F '\t' -v root="$root/" 'FILENAME ~ /inputs$/ { src[$1] = $2; next } FILENAME ~ /snapdefs$/ { d[$1 "\t" $2] = 1; next }
    ($1 "\t" $2) in d { s = src[$1]; sub("^" root, "", s); print $2 "\t" s "\t" $3 }' "$L/inputs" "$L/snapdefs" "$L/renames"
done > "$T/ren.raw"
# a staged copy counts as its source (resolve), one row per (source, name)
cut -f2 "$T/ren.raw" | resolve > "$T/ren.src"
paste "$T/ren.raw" "$T/ren.src" | awk -F '\t' '!s[$1 "\t" $4]++ { print $1 "\t" $4 "\t" $3 }' | sort > "$T/dup_renames"
# (c) one body under several names: the normalized body (above), the same
# in more than one function. Constant stubs ({ return 0; }, { return E.V; }) and pure
# forwarders ({ return f($1, $2); }) are not compared (forwarders count
# on their own).
awk -F '\t' '{ b = $6
  if (b ~ /^ \{ return [^ ]+ ; \}$/ || b ~ /^ \{ return [A-Za-z_][A-Za-z0-9_]* \. [A-Za-z_][A-Za-z0-9_]* ; \}$/ || b ~ /^ \{ return [A-Za-z_][A-Za-z0-9_]* \( (\$[0-9]+( , \$[0-9]+)*)? \) ; \}$/) next
  k = $5 "#" b; c[k]++; w[k] = w[k] " " $1 ":" $2 }
  END { for (k in c) if (c[k] > 1) print c[k] w[k] }' "$T/fns" | sort -k1,1nr -k2 > "$T/dup_bodies"
{ echo "dup_names $(wc -l < "$T/dup_names")"
  echo "dup_renames $(wc -l < "$T/dup_renames")"
  echo "dup_bodies $(wc -l < "$T/dup_bodies") ($(awk '{ s += $1 } END { print s + 0 }' "$T/dup_bodies") functions)"
  echo "duplicates $( (cut -d' ' -f1 "$T/dup_names"; cut -f1 "$T/dup_renames") | sort -u | wc -l | awk -v c="$(wc -l < "$T/dup_bodies")" '{ print $1 + c }')"
} >> "$T/sum"

# ---- proven programs: generated into the node, or spec only ----
# A tl-ledger program under examples/ is generated into the node when a
# build file is its gen0 module (above), else spec only. Its hand-written
# twin is a node build file (not a gen0 module) whose leading comment cites
# the same reference crate (crates/precompiles/src/<name>/).
crates() { # files -> "file<TAB>crate" from each file's leading comment block
  awk 'function out(  h) { h = hdr; while (match(h, /precompiles\/src\/[a-z0-9_]+\//)) { print FILENAME "\t" substr(h, RSTART + 16, RLENGTH - 17); h = substr(h, RSTART + RLENGTH) } }
    FNR == 1 { hdr = ""; done = 0 }
    !done && /^\/\// { l = $0; sub(/^\/\/[ \t]*/, "", l); if (hdr ~ /\/$/) hdr = hdr l; else hdr = hdr " " l; next }
    !done { done = 1; out() }' "$@"
}
ls examples/*.tl examples/precompiles/*.tl > "$T/programs"
crates $(cat "$T/programs") > "$T/prog.crates"
crates $(awk 'NR == FNR { g[$1] = 1; next } !($0 in g)' "$T/gen0.ok" "$T/node.files") > "$T/node.crates"
awk -F '\t' -v gen="$T/gen0.ok" -v pc="$T/prog.crates" '
BEGIN { while ((getline l < gen) > 0) { split(l, a, " "); isgen[a[2]] = a[1] }
        while ((getline l < pc) > 0) { split(l, a, "\t"); cr[a[1]] = cr[a[1]] " " a[2] } }
FILENAME ~ /node.crates$/ { tw[$2] = tw[$2] " " $1; next }
{ p = $0; t = ""; m = split(cr[p], cs, " ")
  for (i = 1; i <= m; i++) if (cs[i] in tw) t = t tw[cs[i]]
  if (p in isgen) print "generated\t" p "\t" isgen[p] "\t" t
  else print "spec_only\t" p "\t-\t" t }' "$T/node.crates" "$T/programs" > "$T/progs"
{ echo "spec_only $(awk -F '\t' '$1 == "spec_only"' "$T/progs" | wc -l)"
  echo "spec_only_twins $(awk -F '\t' '$1 == "spec_only" && $4 != ""' "$T/progs" | wc -l)"
  echo "generated_twins $(awk -F '\t' '$1 == "generated" && $4 != ""' "$T/progs" | wc -l)"
} >> "$T/sum"

# ---- report ----
echo "scorecard: the node that runs = the validator (scripts/node-devnet/build-validator.sh) in every mode and the full-state follower (STATE_FILES=full scripts/node-follow/build.sh); docs/ARCHITECTURE.md, \"Node scorecard\""
for b in $BUILDS; do build_line "$b"; done
echo "files $(wc -l < "$T/node.files")"
cat "$T/sum"
echo
echo "proven-generated (gen0 modules regenerated byte-identical):"; sed 's/^/  /' "$T/gen0.ok"
[ -s "$T/gen0.stale" ] && { echo "gen0 header but NOT regenerated byte-identical (edited after generation: not proven):"; sed 's/^/  /' "$T/gen0.stale"; echo "why:"; sed 's/^/  /' "$T/gen0.why"; }
echo "proven programs (examples/): kind, program, node module, hand-written twins:"
awk -F '\t' '{ printf "  %s %s%s%s\n", $1, $2, ($3 == "-" ? "" : " -> " $3), ($4 == "" ? "" : ", twin hand-written:" $4) }' "$T/progs"
echo "dup_names (name: files of one build defining it):"; sed 's/^/  /' "$T/dup_names"
echo "dup_renames (name, the file a build renames it in, linked as):"; awk -F '\t' '{ print "  " $1 " " $2 " -> " $3 }' "$T/dup_renames"
echo "dup_bodies (functions with one normalized body):"; sed 's/^/  /' "$T/dup_bodies"
for b in $BUILDS; do [ -s "$T/$b.gen" ] && echo "written by the $b build, not metered: $(tr '\n' ' ' < "$T/$b.gen")"; done
[ "$mode" = --check ] || exit 0

# ---- the ratchet ----
ok=0
# a file the node's build scripts name that no counted build links
while read -r f; do echo "scorecard: FAIL: $f is named by the node's build scripts but linked by no counted build (add its mode to VMODES, or list it as unlinked in $ratchet with the reason)" >&2; ok=1; done < "$T/uncounted"
while read -r f; do echo "scorecard: FAIL: $f is listed unlinked in $ratchet but a counted build links it: drop the line" >&2; ok=1; done < "$T/unlinked.linked"
while read -r kind key want; do
  case "$kind" in max|min) ;; *) continue;; esac
  case "$key" in *_permille) echo "scorecard: FAIL: $ratchet gates $key, a share: gate absolute counts only" >&2; ok=1; continue;; esac
  have=$(awk -v k="$key" '$1 == k { print $2 }' "$T/sum")
  [ -n "$have" ] || { echo "scorecard: FAIL: $ratchet names $key, which the scorecard does not print" >&2; ok=1; continue; }
  if [ "$kind" = max ] && [ "$have" -gt "$want" ]; then echo "scorecard: FAIL: $key went up: $have > $want ($ratchet)" >&2; ok=1
  elif [ "$kind" = min ] && [ "$have" -lt "$want" ]; then echo "scorecard: FAIL: $key went down: $have < $want ($ratchet)" >&2; ok=1
  elif [ "$have" != "$want" ]; then echo "scorecard: note: $key improved ($want -> $have): set it to $have in $ratchet"
  fi
done < "$ratchet"
storage_check || ok=1
[ $ok = 0 ] || [ ! -s "$T/gen0.why" ] || sed 's/^/scorecard: gen0 module not proven: /' "$T/gen0.why" >&2
[ $ok = 0 ] && echo "scorecard: ok: no count went the wrong way ($ratchet)"
exit $ok
