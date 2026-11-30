#!/bin/sh
# scripts/autototal.sh on a two-file tree it may edit (a copy of the script
# under a temporary root): --apply marks @total exactly the functions check0
# proves (one, a callee that traps, a caller of it), skips callers of a hook
# a stub defines bare and of a @trusted callee whose reason binds its caller,
# AT_EXCL keeps a file
# unmarked, the report is the same for AT_JOBS=1 and 4 over several build
# inputs, and AT_DIR resumes a run stopped after its candidates were marked.
#
#   TL0C=path  the compiler (default seed/tlc)
set -u
cd "$(dirname "$0")/../.."
ROOT=$PWD
TL0C=${TL0C:-$ROOT/seed/tlc}
case $TL0C in /*) ;; *) TL0C=$ROOT/$TL0C ;; esac
T=$(mktemp -d "${TMPDIR:-/tmp}/attest.XXXXXX")
trap 'rm -rf "$T"' EXIT INT TERM
fail=0
bad() { echo "FAIL autototal: $1"; fail=1; }
# a build input: each file, a newline and the 0x1c file separator
inp() { for f in a b; do cat "$T/r/src-tl/$f.tl"; printf '\n\034'; done > "$1"; }
tree() {
    rm -rf "$T/r"; mkdir -p "$T/r/scripts" "$T/r/src-tl" "$T/r/in"
    cp scripts/autototal.sh "$T/r/scripts/"
    cat > "$T/r/src-tl/a.tl" <<'EOF'
@legacy;
var tb: [u64; 8];
fn at_one(x: u64) -> u64 { return 1; }
fn at_get(i: u64) -> u64 { if i == 0 { return 0; } return at_get(i - 1); }
fn at_use(i: u64) -> u64 { return at_get(i); }
@total fn at_hk(x: u64) -> u64 { return x; }
fn at_fw(x: u64) -> u64 { return at_hk(x); }
@total fn at_hk2(x: u64) -> u64 { return x; }
fn at_fw2(x: u64) -> u64 { return at_hk2(x); }
@trusted("reads the caller's word at p") fn at_rd(p: u64) -> u64 { return load64(p); }
fn at_pc(x: u64) -> u64 { return at_rd(x); }
EOF
    # c.tl is a stub of at_hk, as a driver defines a node hook, and a driver
    # build list links it with a.tl; d.tl stubs at_hk2 and no list or script
    # names it, so at_fw2 is still marked
    mkdir -p "$T/r/src-tl/tests"
    cat > "$T/r/src-tl/c.tl" <<'EOF'
@legacy;
fn at_hk(x: u64) -> u64 { return 0; }
EOF
    echo "a.tl c.tl" > "$T/r/src-tl/tests/at_drv.files"
    cat > "$T/r/src-tl/d.tl" <<'EOF'
@legacy;
fn at_hk2(x: u64) -> u64 { return 0; }
EOF
    cat > "$T/r/src-tl/b.tl" <<'EOF'
@legacy;
fn at_two(x: u64) -> u64 { return 2; }
fn main() -> u64 { return at_one(0) + at_two(0) - 3 + at_use(5) * 0 + at_fw(0) + at_fw2(0) + at_pc(0) * 0; }
EOF
    for k in 1 2 3; do inp "$T/r/in/b$k.tl"; done
}
at() { (cd "$T/r" && TL0C=$TL0C "$@"); }
has() { grep -q "@total fn $2(" "$T/r/src-tl/$1"; }
tree
at bash scripts/autototal.sh --apply in > "$T/o1" 2>&1 || bad "--apply exited $?: $(tail -n 3 "$T/o1")"
has a.tl at_one || bad "at_one not marked"
has b.tl at_two || bad "at_two not marked"
has a.tl at_get && bad "at_get marked (recursive)"
has a.tl at_use && bad "at_use marked (calls an unchecked function)"
has a.tl at_fw && bad "at_fw marked (calls at_hk, a hook c.tl's stub defines bare)"
has a.tl at_pc && bad "at_pc marked (calls at_rd, whose @trusted reason puts a promise on its caller)"
grep -q 'skips at_fw (a.tl): calls hook at_hk' "$T/o1" || bad "no skip line for at_fw: $(grep skips "$T/o1")"
has a.tl at_fw2 || bad "at_fw2 not marked (at_hk2's stub d.tl is in no build list or script)"
grep -q 'skips at_pc (a.tl): calls promise at_rd' "$T/o1" || bad "no skip line for at_pc"
tree
AT_EXCL='^b\.tl$' at bash scripts/autototal.sh --apply in > "$T/o2" 2>&1 || bad "AT_EXCL --apply exited $?"
has a.tl at_one || bad "AT_EXCL: at_one not marked"
has b.tl at_two && bad "AT_EXCL: at_two marked in an excluded file"
tree
AT_JOBS=1 at bash scripts/autototal.sh in > "$T/j1" 2>&1
AT_JOBS=4 at bash scripts/autototal.sh in > "$T/j4" 2>&1
cmp -s "$T/j1" "$T/j4" || bad "AT_JOBS=1 and 4 report differently"
grep -q '^file a.tl ' "$T/j1" || bad "no report line for a.tl: $(head -n 3 "$T/j1")"
# resume: a run stopped after marking (its marks in src-tl/ and in the copies
# of AT_DIR/in, the list in AT_DIR/marked) drops the mark check0 rejects
tree
AT_DIR=$T/w at bash scripts/autototal.sh --apply in > "$T/o3" 2>&1 || bad "AT_DIR --apply exited $?"
[ -f "$T/w/applied" ] || bad "AT_DIR: no applied list after a finished run"
tree
sed -i 's/^fn at_one(/@total fn at_one(/; s/^fn at_use(/@total fn at_use(/' "$T/r/src-tl/a.tl"
mkdir -p "$T/v/in"
for k in 1 2 3; do inp "$T/v/in/in_b$k.tl"; done
printf 'a.tl 3 at_one\na.tl 5 at_use\n' > "$T/v/marked"
AT_DIR=$T/v at bash scripts/autototal.sh --apply in > "$T/o4" 2>&1 || bad "resume exited $?: $(tail -n 3 "$T/o4")"
grep -q resuming "$T/o4" || bad "AT_DIR with marked did not resume"
has a.tl at_one || bad "resume: at_one lost its mark"
has a.tl at_use && bad "resume: at_use kept a mark check0 rejects"
has b.tl at_two && bad "resume: marked a function outside the resumed list"
[ $fail = 0 ] && echo "PASS autototal"
exit $fail
