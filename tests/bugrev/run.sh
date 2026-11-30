#!/bin/sh
# Past bugs put back (docs/BUGS.md). Each tests/bugrev/NAME.rev reintroduces
# one fixed bug into a private copy of src-tl and builds it: the build must
# stop with the tl0c error the case names, on a line the case names, so the
# bug cannot come back without the compiler refusing it. A .rev file is sh
# that sets:
#
#   class=   the root-cause class (a row of docs/BUGS.md's class table)
#   fix=     the commit or pull request that fixed it
#   file=    the file under src-tl/ the bug goes back into
#   edit=    a perl -0pe expression applied to that file; it must change it
#   build=   validator (scripts/node-devnet/build-validator.sh, the node that
#            runs), validator_pipe (the same with PIPE_PROPOSE=1: the
#            pipelined propose's files), validator_xe (STATE_FILES=xe: xe's
#            files and glue), validator_disk3 (STATE_FILES=disk3: the
#            datadir node over r3 and the v2 store), follow
#            (scripts/node-follow/build.sh: the live follower), files:NAME
#            (src-tl/tests/NAME.files, in order) or list:PATH (a list of
#            repo-relative paths, such as src-tl/witness_fix/sources.list)
#   expect=  the tl0c error number: the first "tl0c: error N line L" must
#            have N = expect
#   at=      an extended regex the program's line L must match (the line the
#            error names, read back from the program tl0c compiled), or the
#            next line that is not blank or a lone brace (a trap site's 65
#            can name the end of the statement before it)
#
# or, for a tl-ledger spec whose stated property (docs/PROPERTIES.md) rules
# the bug out, instead of file=, build=, expect= and at=:
#
#   spec=    the spec under the repository root the bug goes back into
#            (edit= applies to it); tlc check must reject the copy
#   diag=    a fixed string tlc check's output must contain (the property's
#            diagnostic, such as error[ensures]: op `f` may break `...`)
#
# or, for a ledger program whose gen0 rule (docs/ARCHITECTURE.md, gen0) rules
# the bug out:
#
#   gen0=    the program under the repository root the bug goes back into
#            (edit= applies to it); gen0 (src-tl/drivers/gen0.tl, built from
#            the checkout) must accept the program and reject the copy
#   diag=    a fixed string gen0's message must contain (its error[rule])
#
# or, for a bug a repository test catches (file= and edit= as above, on a
# copy of the whole tree, tracked and untracked files):
#
#   test=    a shell command run in that copy's root ($TL0C: the compiler);
#            it must fail
#   want=    an extended regex its output must match
#
# or, for a timing bug the constant-time checks rule out (file= and edit=
# as above; crypto/ctx86.tl with crypto/cttaint.tl, built from the
# checkout, on the edited copy):
#
#   ct=      files:NAME (src-tl/tests/NAME.files) or validator (the program
#            scripts/node-devnet/build-validator.sh keeps in KEEP_SRC, with
#            its // ct- annotations)
#   diag=    a fixed string the first violation in file= must contain (its
#            rule, such as ": branch" for cttaint or ": conditional jump"
#            for the machine-code check)
#   at=      an extended regex that violation's line of file= must match
#
# or, for a class no compile rule closes yet but a test catches at run time:
#
#   run=     the built program's arguments ($d: the case's directory)
#   want=    an extended regex its output must match (it must exit non-zero)
#
# The fixed tree builds in the scorecard job (validator) and in each list's
# own group; FIXED=1 builds it here first as well. bugrev/table checks that
# every case has its row in docs/BUGS.md and every bugrev/NAME there a case.
#
# usage: tests/bugrev/run.sh [NAME...]   env: TL0C (default seed/tlc), ONLY
# (run the cases whose "bugrev/NAME" contains it), KEEP=1 (keep the work
# directory), SHARD=i/n (the i-th of n shards, counting from 1: the cases,
# heaviest first by tests/bugrev/weights.txt, each to the shard with the
# least weight so far, so shards are disjoint and together every case;
# bugrev/table runs in shard 1 only), LIST=1 (print the selected names, one
# a line, and run nothing). Prints PASS bugrev/NAME
# (...) or FAIL bugrev/NAME: why; exits 1 when any case fails. As each
# case ends it prints "time bugrev/NAME Ns", its wall time (a runner's log
# keeps it even when the job is cut off before the verdicts).
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd -P)
TL0C=${TL0C:-$ROOT/seed/tlc}
case $TL0C in /*) ;; *) TL0C=$ROOT/$TL0C ;; esac
D=$ROOT/tests/bugrev
T=$(mktemp -d "${TMPDIR:-/tmp}/tlbugrev.XXXXXX")
[ -z "${KEEP:-}" ] || echo "bugrev: work directory $T"
# Every selected case ends in one verdict line, printed by report even when
# the run stops early (dash exits at a fork that fails: the EXIT trap still
# reports, then removes the work directory unless KEEP=1).
sel= reported= fails=0
trap 'report; [ -n "${KEEP:-}" ] || rm -rf "$T"; [ "$fails" = 0 ] || exit 1' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
pass() { echo "PASS bugrev/$1${2:+ ($2)}"; }
fail() { echo "FAIL bugrev/$1: $2"; }

# compile DIR BUILD OUT: build DIR's src-tl as BUILD; the program tl0c read
# is kept in OUT.src and its messages in OUT.log. Returns tl0c's status.
compile() {
  case $2 in
    validator)
      (cd "$1" && KEEP_SRC="$3.src" sh "$ROOT/scripts/node-devnet/build-validator.sh" "$TL0C" "$3") > "$3.log" 2>&1 ;;
    validator_pipe)
      (cd "$1" && PIPE_PROPOSE=1 KEEP_SRC="$3.src" sh "$ROOT/scripts/node-devnet/build-validator.sh" "$TL0C" "$3") > "$3.log" 2>&1 ;;
    validator_xe)
      (cd "$1" && STATE_FILES=xe KEEP_SRC="$3.src" sh "$ROOT/scripts/node-devnet/build-validator.sh" "$TL0C" "$3") > "$3.log" 2>&1 ;;
    validator_disk3)
      (cd "$1" && STATE_FILES=disk3 KEEP_SRC="$3.src" sh "$ROOT/scripts/node-devnet/build-validator.sh" "$TL0C" "$3") > "$3.log" 2>&1 ;;
    follow)
      (cd "$1" && KEEP_SRC="$3.src" TL0C="$TL0C" sh "$ROOT/scripts/node-follow/build.sh" "$ROOT/tests/crypto/tlc.sh" "$3") > "$3.log" 2>&1 ;;
    files:*)
      lst=$ROOT/src-tl/tests/${2#files:}.files
      [ -f "$lst" ] || { echo "bugrev: no list $lst" > "$3.log"; return 2; }
      (cd "$1/src-tl" && for f in $(cat "$lst"); do cat "$f"; printf '\n\034'; done) > "$3.src" || return 2
      "$TL0C" build0 < "$3.src" > "$3" 2> "$3.log" && chmod +x "$3" ;;
    list:*)
      lst=$ROOT/${2#list:}
      [ -f "$lst" ] || { echo "bugrev: no list $lst" > "$3.log"; return 2; }
      (cd "$1" && for f in $(cat "$lst"); do cat "$f"; printf '
'; done) > "$3.src" || return 2
      "$TL0C" build0 < "$3.src" > "$3" 2> "$3.log" && chmod +x "$3" ;;
    *) echo "bugrev: unknown build $2" > "$3.log"; return 2 ;;
  esac
}

# where SRC LINE FILE REL: REL:N when the program's line LINE is exactly one
# line N of FILE, else the line's text.
where() {
  txt=$(sed -n "${2}p" "$1" | tr -d '\034')
  n=$(grep -nxF -- "$txt" "$3" | cut -d: -f1)
  case $n in ''|*[!0-9]*) echo "line $2: $(echo "$txt" | sed 's/^[[:space:]]*//' | cut -c1-80)" ;;
    *) echo "$4:$n" ;; esac
}

# why EDIT no longer applies to PATH: the commit that removed a line of
# text the edit matches (its longest line no longer in PATH, git log -S),
# else the last commit to touch PATH, so the summary names whose change
# the case must be re-pointed to
stale() {
  lit=$(perl -e '$_ = shift; my $f = shift; s/^s(.)//s or exit; my $d = $1; my ($pat) = split /(?<!\\)\Q$d\E/, $_, 2;
    my $cur = do { local $/; open my $h, "<", $f or exit; <$h> };
    my @l = map { my $x = $_; $x =~ s/\(\?:|\(\?<?[=!]//g; $x =~ s/(?<!\\)\{\d+(,\d*)?\}//g; $x =~ s/(?<!\\)[()*+?|]//g; $x =~ s/(?<!\\)\.//g; $x =~ s/\\(.)/$1/g; $x =~ s/^\s+|\s+$//g; $x } split /\\n/, $pat;
    my @gone = grep { length && index($cur, $_) < 0 } @l;
    my ($b) = sort { length($b) <=> length($a) } @gone; print $b // ""' "$1" "$ROOT/$2" 2> /dev/null)
  c=
  [ -z "$lit" ] || c=$(git -C "$ROOT" log -1 -S"$lit" --format='%h %s' -- "$2" 2> /dev/null)
  [ -n "$c" ] || c=$(git -C "$ROOT" log -1 --format='%h %s' -- "$2" 2> /dev/null)
  # a shallow clone (CI's checkout) has no history to search
  [ "$(git -C "$ROOT" rev-parse --is-shallow-repository 2> /dev/null)" != true ] || c="an unknown commit (shallow clone: fetch the history to name it)"
  echo "edit did not apply to $2: $([ -n "$lit" ] && echo "'$(printf '%s' "$lit" | cut -c1-60)' is gone, ")last changed by ${c:-an unknown commit}; re-point the case's edit= to the current code"
}

one() {
  name=$1
  case "bugrev/$name" in *"${ONLY:-}"*) ;; *) return 0 ;; esac
  [ -f "$D/$name.rev" ] || { fail "$name" "no tests/bugrev/$name.rev"; return; }
  class= fix= file= edit= build= expect= at= run= want= spec= diag= gen0= test= ct=
  . "$D/$name.rev"
  if [ -n "$test" ]; then
    for v in class fix file edit want; do
      eval "[ -n \"\${$v}\" ]" || { fail "$name" "$v= missing in $name.rev"; return; }
    done
    d=$T/$name; mkdir -p "$d/tree"
    # A git checkout copies its tracked and untracked files (not ignored
    # ones); a tree without git (an archive) copies everything but .git and
    # the build outputs under target/.
    if git -C "$ROOT" rev-parse --is-inside-work-tree > /dev/null 2>&1; then
      (cd "$ROOT" && { git ls-files -z; git ls-files -z --others --exclude-standard; } | xargs -0 cp --parents -t "$d/tree") 2> "$d/log" || { fail "$name" "could not copy the tree (git ls-files): $(head -c 200 "$d/log")"; return; }
    else
      (cd "$ROOT" && tar -cf - --exclude=./.git --exclude=./target .) 2> "$d/log" | (cd "$d/tree" && tar -xf -) 2>> "$d/log" || { fail "$name" "could not copy the tree (no git checkout, tar): $(head -c 200 "$d/log")"; return; }
    fi
    f=$d/tree/src-tl/$file
    [ -f "$f" ] || { fail "$name" "no file src-tl/$file"; return; }
    perl -0pe "$edit" "$ROOT/src-tl/$file" > "$f.new" && mv "$f.new" "$f"
    if cmp -s "$ROOT/src-tl/$file" "$f"; then fail "$name" "$(stale "$edit" "src-tl/$file")"; return; fi
    if (cd "$d/tree" && eval "$test") < /dev/null > "$d/out" 2>&1; then fail "$name" "the reintroduced bug passed its test"; return; fi
    if grep -Eq -- "$want" "$d/out"; then pass "$name" "$class: $(grep -Eom1 -- "$want" "$d/out")"
    else fail "$name" "$(tail -n 2 "$d/out" | tr '\n' ' ' | cut -c1-200)"; fi
    return
  fi
  if [ -n "$ct" ]; then
    for v in class fix file edit diag at; do
      eval "[ -n \"\${$v}\" ]" || { fail "$name" "$v= missing in $name.rev"; return; }
    done
    d=$T/$name; mkdir -p "$d" && cp -R "$ROOT/src-tl" "$d/src-tl" || { fail "$name" "could not copy src-tl"; return; }
    f=$d/src-tl/$file
    [ -f "$f" ] || { fail "$name" "no file src-tl/$file"; return; }
    perl -0pe "$edit" "$ROOT/src-tl/$file" > "$f.new" && mv "$f.new" "$f"
    if cmp -s "$ROOT/src-tl/$file" "$f"; then fail "$name" "$(stale "$edit" "src-tl/$file")"; return; fi
    (cd "$ROOT/src-tl" && for x in $(cat "$ROOT/tests/crypto/ctlint/ctx86.files"); do cat "$x"; printf '\n\034'; done) > "$d/cx.src"
    "$TL0C" build0 < "$d/cx.src" > "$d/ctx86" 2> "$d/log" && chmod +x "$d/ctx86" || { fail "$name" "ctx86 does not build"; return; }
    case $ct in
      files:*) lst=src-tl/tests/${ct#files:}.files; rel=$file ;;
      validator)
        printf '#!/bin/sh\ncat > /dev/null\n' > "$d/notlc"; chmod +x "$d/notlc"
        (cd "$d" && KEEP_SRC="$d/val.tl" sh "$ROOT/scripts/node-devnet/build-validator.sh" "$d/notlc" "$d/val.bin") > "$d/log" 2>&1 || { fail "$name" "build-validator: $(tail -n 1 "$d/log")"; return; }
        echo "$d/val.tl" > "$d/val.list"; lst=$d/val.list; rel=$d/val.tl ;;
      *) fail "$name" "unknown ct=$ct"; return ;;
    esac
    if (cd "$d" && "$d/ctx86" "$lst") > "$d/out" 2>&1; then fail "$name" "the reintroduced bug passed ctx86 and cttaint"; return; fi
    v=$(grep -m1 -F " $rel:" "$d/out")
    [ -n "$v" ] || { fail "$name" "no violation in $file: $(grep -m1 '^ct' "$d/out" | cut -c1-160)"; return; }
    echo "$v" | grep -qF -- "$diag" || { fail "$name" "want $diag, got: $v"; return; }
    ln=$(echo "$v" | sed -n "s|.* $rel:\([0-9]*\):.*|\1|p")
    src=$f; [ "$ct" = validator ] && src=$d/val.tl
    sed -n "${ln:-0}p" "$src" | grep -Eq -- "$at" || { fail "$name" "on the wrong line: $v: $(sed -n "${ln:-0}p" "$src" | sed 's/^[[:space:]]*//' | cut -c1-80)"; return; }
    pass "$name" "$class: $v"
    return
  fi
  if [ -n "$gen0" ]; then
    for v in class fix edit diag; do
      eval "[ -n \"\${$v}\" ]" || { fail "$name" "$v= missing in $name.rev"; return; }
    done
    d=$T/$name; mkdir -p "$d"
    [ -f "$ROOT/$gen0" ] || { fail "$name" "no program $gen0"; return; }
    (cd "$ROOT/src-tl" && for f in rt.tl sys.tl u256.tl num.tl lex.tl parse.tl prover.tl check.tl flow.tl errs.tl lin.tl aara.tl costw.tl gen0.tl drivers/gen0.tl; do cat "$f"; printf '\n\034'; done) > "$d/g.src"
    "$TL0C" build0 < "$d/g.src" > "$d/gen0" 2> "$d/log" && chmod +x "$d/gen0" || { fail "$name" "gen0 does not build"; return; }
    "$d/gen0" "$ROOT/$gen0" tlbr > /dev/null 2> "$d/log" || { fail "$name" "gen0 rejects the fixed $gen0: $(head -c 200 "$d/log")"; return; }
    perl -0pe "$edit" "$ROOT/$gen0" > "$d/prog.tl"
    if cmp -s "$ROOT/$gen0" "$d/prog.tl"; then fail "$name" "$(stale "$edit" "$gen0")"; return; fi
    if "$d/gen0" "$d/prog.tl" tlbr > /dev/null 2> "$d/log"; then fail "$name" "gen0 accepts the reintroduced bug"; return; fi
    if grep -qF -- "$diag" "$d/log"; then pass "$name" "$class: $( (grep -m1 -o 'error\[[a-z_]*\].*' "$d/log" || sed -n '1s/^gen0: //p' "$d/log") | cut -c1-120)"
    else fail "$name" "$(head -c 200 "$d/log")"; fi
    return
  fi
  if [ -n "$spec" ]; then
    for v in class fix edit diag; do
      eval "[ -n \"\${$v}\" ]" || { fail "$name" "$v= missing in $name.rev"; return; }
    done
    d=$T/$name; mkdir -p "$d"
    [ -f "$ROOT/$spec" ] || { fail "$name" "no spec $spec"; return; }
    perl -0pe "$edit" "$ROOT/$spec" > "$d/spec.tl"
    if cmp -s "$ROOT/$spec" "$d/spec.tl"; then fail "$name" "$(stale "$edit" "$spec")"; return; fi
    if "$TL0C" check "$d/spec.tl" > "$d/log" 2>&1; then fail "$name" "the reintroduced bug checked"; return; fi
    if grep -qF -- "$diag" "$d/log"; then pass "$name" "$class: $(grep -m1 -F 'error[' "$d/log" | sed 's|^[^:]*:||' | cut -c1-140)"
    else fail "$name" "$(head -n 2 "$d/log" | tr '\n' ' ' | cut -c1-200)"; fi
    return
  fi
  for v in class fix file edit build; do
    eval "[ -n \"\${$v}\" ]" || { fail "$name" "$v= missing in $name.rev"; return; }
  done
  [ -n "$run$expect" ] || { fail "$name" "neither expect= nor run= in $name.rev"; return; }
  d=$T/$name
  # a real copy, never symlinks: an edit can't write through to the checkout
  mkdir -p "$d/run" && cp -R "$ROOT/src-tl" "$d/src-tl" || { fail "$name" "could not copy src-tl"; return; }
  f=$d/src-tl/$file
  [ -f "$f" ] || { fail "$name" "no file src-tl/$file"; return; }
  if [ -n "${FIXED:-}" ] && ! compile "$d" "$build" "$d/fixed"; then
    fail "$name" "the fixed tree does not build: $(grep -m1 '^tl0c: error' "$d/fixed.log" || tail -n 1 "$d/fixed.log")"; return
  fi
  perl -0pe "$edit" "$ROOT/src-tl/$file" > "$f.new" && mv "$f.new" "$f"
  if cmp -s "$ROOT/src-tl/$file" "$f"; then fail "$name" "$(stale "$edit" "src-tl/$file")"; return; fi
  if [ -n "$run" ]; then
    compile "$d" "$build" "$d/bin" || { fail "$name" "build: $(grep -m1 '^tl0c: error' "$d/bin.log" || tail -n 1 "$d/bin.log" | cut -c1-200)"; return; }
    if (cd "$d" && eval "\"$d/bin\" $run") < /dev/null > "$d/out" 2>&1; then fail "$name" "the reintroduced bug ran clean"; return; fi
    if grep -Eq -- "$want" "$d/out"; then pass "$name" "$class: $(grep -Eom1 -- "$want" "$d/out")"
    else fail "$name" "$(tail -n 2 "$d/out" | tr '\n' ' ' | cut -c1-200)"; fi
    return
  fi
  if compile "$d" "$build" "$d/bin"; then fail "$name" "the reintroduced bug compiled"; return; fi
  e=$(grep -m1 '^tl0c: error' "$d/bin.log")
  [ -n "$e" ] || { fail "$name" "no tl0c error: $(tail -n 2 "$d/bin.log" | tr '\n' ' ' | cut -c1-200)"; return; }
  num=$(echo "$e" | sed -n 's/^tl0c: error \([0-9]*\) line \([0-9]*\).*/\1/p')
  ln=$(echo "$e" | sed -n 's/^tl0c: error \([0-9]*\) line \([0-9]*\).*/\2/p')
  [ "$num" = "$expect" ] || { fail "$name" "want error $expect, got: $e"; return; }
  # A trap site's 65 can name the line before its statement (the last token
  # read before it), so the line after L's blank or brace-only lines counts.
  nx=$(awk -v L="${ln:-0}" 'NR > L && $0 !~ /^[[:space:]]*[}]?[[:space:]]*$/ { print NR; exit }' "$d/bin.src")
  if [ -n "$at" ] && ! sed -n "${ln:-0}p" "$d/bin.src" | grep -Eq -- "$at" && ! sed -n "${nx:-0}p" "$d/bin.src" | grep -Eq -- "$at"; then
    fail "$name" "error $num on the wrong line: $(where "$d/bin.src" "$ln" "$f" "$file")"; return
  fi
  pass "$name" "$class: error $num at $(where "$d/bin.src" "$ln" "$f" "$file")"
}

if [ $# -gt 0 ]; then names=$*; else names=$(cd "$D" && ls -- *.rev | sed 's/\.rev$//'); fi
# report: each selected case's output, in order. A case without exactly one
# verdict line of its own (its subshell never started, was killed, or died
# on a full disk) is a FAIL that says so, never a silent gap.
report() {
  [ -z "$reported" ] || return 0
  reported=1
  for n in $sel; do
    r=$T/$n.res
    if [ -f "$r" ] && [ "$(grep -Ec "^(PASS bugrev/$n( |$)|FAIL bugrev/$n:)" "$r")" = 1 ]; then
      cat "$r"
      grep -q '^FAIL ' "$r" && fails=$((fails + 1))
    else
      fail "$n" "no verdict (the case did not start or did not finish: a failed fork, a kill, a full disk): $(if [ -s "$r" ]; then tail -n 2 "$r" | tr '\n' ' ' | cut -c1-200; else echo no output; fi)"
      fails=$((fails + 1))
    fi
  done
}

# weigh: "W NAME" for each name on stdin, W its seconds in
# tests/bugrev/weights.txt ("NAME seconds [mem|solo]" lines, # comments; a
# case not listed weighs WDEF), heaviest first, then by name in C-locale
# order, with "mem" or "solo" after a case marked so.
WDEF=30
weigh() {
  wf=$D/weights.txt; [ -f "$wf" ] || wf=/dev/null
  awk -v wf="$wf" -v def="$WDEF" 'FILENAME == wf { if ($1 !~ /^#/ && NF >= 2) { w[$1] = $2; if ($3 == "mem" || $3 == "solo") m[$1] = $3 }; next }
    NF { print (($1 in w) ? w[$1] : def), $1, (($1 in m) ? m[$1] : "") }' "$wf" - | LC_ALL=C sort -k1,1nr -k2,2
}
# res: the host's free disk under T, available memory and this user's
# processes, for the time lines (a case that stops the runner or loses
# its lanes leaves these as the last word on why).
res() {
  printf 'disk %sM free, mem %sM avail, %s procs' "$(df -Pm "$T" 2> /dev/null | awk 'NR == 2 { print $4 }')" \
    "$(awk '/^MemAvailable:/ { print int($2 / 1024) }' /proc/meminfo 2> /dev/null)" "$(ps -u "$(id -u)" -o pid= 2> /dev/null | wc -l | tr -d ' ')"
}
# run1 NAME: one case, its work directory removed after (unless KEEP=1),
# then its "time bugrev/NAME Ns" line with res before and after.
run1() {
  t0=$(date +%s) r0=$(res)
  ( one "$1"; [ -n "${KEEP:-}" ] || rm -rf "${T:?}/$1" ) > "$T/$1.res" 2>&1
  echo "time bugrev/$1 $(($(date +%s) - t0))s (before: $r0; after: $(res))"
}
# spread N: "B NAME" for weigh's lines, each name to the bin (1..N) with the
# least weight so far, the lowest such bin on a tie: deterministic. A mem
# or solo case (a big state suite, or a localnet of validators: two at once
# on one 16 GB runner have stopped it) goes to the lightest bin holding no
# such case while there is one.
spread() {
  awk -v n="$1" '{ b = 0
    if ($3 != "") for (k = 1; k <= n; k++) if (!h[k] && (b == 0 || l[k] < l[b])) b = k
    if (b == 0) { b = 1; for (k = 2; k <= n; k++) if (l[k] < l[b]) b = k }
    l[b] += $1; if ($3 != "") h[b] = 1; print b, $2 }'
}
# The cases run at once in JOBS lanes (default nproc), each lane its share
# of the cases (spread by weight) one after another, so a long case holds
# one lane and not a whole batch; the verdicts print in order. A solo case
# (weights.txt) runs after the lanes, alone: tests/node/tlnet/verify_net.sh's
# five validators took some 12 GB and 145 processes on their own, and
# beside three other lanes they stopped a 16 GB runner ("The runner has
# received a shutdown signal") and took every case left in their lanes
# with them. Each case's work directory goes as soon as it finishes
# (unless KEEP=1), so the disk holds JOBS copies of the tree at most, not
# one per case.
JOBS=${JOBS:-$(nproc 2>/dev/null || echo 2)}
# SHARD=i/n keeps the names spread puts in bin i of n (the light CI gate
# runs n shards as parallel jobs): the heaviest cases land in different
# shards, which also keeps the state suites' runs (and their memory) apart.
keep=
case ${SHARD:-} in
  '') ;;
  *[!0-9/]*|*/*/*|/*|*/) fail shard "SHARD=$SHARD: want i/n, 1 <= i <= n"; fails=1; exit 1 ;;
  */*)
    si=${SHARD%/*} sn=${SHARD#*/}
    if [ "$sn" -lt 1 ] || [ "$si" -lt 1 ] || [ "$si" -gt "$sn" ]; then fail shard "SHARD=$SHARD: want i/n, 1 <= i <= n"; fails=1; exit 1; fi
    keep=$(for n in $names; do echo "$n"; done | weigh | spread "$sn" | awk -v i="$si" '$1 == i { print $2 }') ;;
  *) fail shard "SHARD=$SHARD: want i/n, 1 <= i <= n"; fails=1; exit 1 ;;
esac
for n in $names; do
  if [ -n "${SHARD:-}" ]; then
    case "
$keep
" in *"
$n
"*) ;; *) continue ;; esac
  fi
  case "bugrev/$n" in *"${ONLY:-}"*) sel="$sel $n" ;; esac
done
if [ -n "${LIST:-}" ]; then
  for n in $sel; do echo "$n"; done
  reported=1; exit 0
fi
wsel=$(for n in $sel; do echo "$n"; done | weigh)
solo=$(echo "$wsel" | awk '$3 == "solo" { print $2 }')
lanes=$(echo "$wsel" | awk '$3 != "solo"' | spread "$JOBS")
echo "bugrev: $(echo $sel | wc -w) cases, $JOBS lanes, solo after:$(echo "" $solo); $(res)"
j=0
while [ "$j" -lt "$JOBS" ]; do
  j=$((j + 1))
  ln=$(echo "$lanes" | awk -v j="$j" '$1 == j { print $2 }')
  [ -n "$ln" ] || continue
  for n in $ln; do run1 "$n"; done &
done
wait
for n in $solo; do run1 "$n"; done
report

if [ $# -eq 0 ] && case ${SHARD:-} in ''|1/*) true ;; *) false ;; esac; then
  case "bugrev/table" in *"${ONLY:-}"*)
    miss=
    for n in $names; do grep -q "bugrev/$n\b" "$ROOT/docs/BUGS.md" || miss="$miss $n(no row)"; done
    for n in $(grep -o 'bugrev/[a-z0-9_]*' "$ROOT/docs/BUGS.md" | sed 's|bugrev/||' | sort -u); do
      case $n in table|run) continue ;; esac
      [ -f "$D/$n.rev" ] || miss="$miss $n(no case)"
    done
    if [ -z "$miss" ]; then pass table "$(echo $names | wc -w | tr -d ' ') cases, each in docs/BUGS.md"
    else fail table "docs/BUGS.md and tests/bugrev disagree:$miss"; fails=$((fails + 1)); fi ;;
  esac
fi
[ "$fails" = 0 ]
