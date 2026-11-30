#!/bin/sh
# The bench harness's refusals (docs/BUGS.md, the harness rows): each case
# puts back the misconfiguration a past result rested on and checks the
# harness now refuses it, without a bench box (fake validator ELFs packed
# by scripts/harness/pack.sh).
#
#   inline_root   a bench bundle packed without FULL_R3=1 roots inline on
#                 the leader; xe_box.sh run refuses it (and a run without
#                 TL_FULL_R3=1), and the bundle's front refuses TL_FULL_R3=1
#   self_verify   a verify whose verifier is the producer's build, or roots
#                 with the producer's engine (r3 both: a bug in r3 roots
#                 both chains the same wrong way), is refused
#   bench_self    scripts/node-build/bench.sh CHECK=1 refuses a checker
#                 that roots with the builder's engine (r3 both)
#   bench_chain   bench.sh CHECK=1 refuses a chain to import whose block
#                 hashes are not the timed run's H lines (a kept block that
#                 differs, fake builder and validator in BENCH_BIN), and takes
#                 one that is; the builder runs once, in keep mode (chain 2)
#   doc_cut       scripts/lint-tree.sh refuses docs/REAL_STATE.md rewritten
#                 from a cut-off copy (its tail lost, as e28baa34 and
#                 a433e0cd8 did) and a committed merge conflict marker
#   doc_append    lint-tree.sh refuses rows appended after a doc's end
#                 line, and --fix moves them above it
#   generic_env   lint-tree.sh refuses a script that takes ONLY or BIN from
#                 the environment (3814e95c, aa9a8fe0, 1967b171)
#   preflight     scripts/gate-preflight.sh names a missing host tool
#                 (perl) before any test runs (cb83d066)
#   unverified    show labels a row's tx/s UNVERIFIED when its chain did not
#                 import all_ok (a verifier import failure), SELF when only
#                 a self-check passed, INLINE for an inline-root leader
#   pack_owner    xe_box.sh pack into a directory it cannot write (a root
#                 setup's $SD, as the first Rust replay run found) is
#                 refused up front with the fix, not a bare write error
#
# usage: sh tests/harness/guards.sh [CASE...]   prints PASS/FAIL harness/CASE
set -u
cd "$(dirname "$0")/../.."
T=$(mktemp -d "${TMPDIR:-/tmp}/guards.XXXXXX")
trap 'rm -rf "$T"' EXIT INT TERM
fail=0
pass() { echo "PASS harness/$1"; }
bad() { echo "FAIL harness/$1: $2"; fail=1; }
want() { case " ${CASES:-} " in "  "|*" $1 "*) return 0 ;; esac; return 1; }
CASES="$*"
# two fake validators: one linking state_r3.tl's r3 (its message), one not
printf '\177ELF fake validator, r3: state_full: r3 roots, workers \n' > "$T/elf_r3"
printf '\177ELF fake validator, inline roots\n' > "$T/elf_mem"
printf '\177ELF another fake validator, r3: state_full: r3 roots, workers \n' > "$T/elf_r3b"
for x in r3 mem r3b; do
  STATE_FILES=xe sh scripts/harness/pack.sh "$T/b_$x" "$T/elf_$x" > "$T/pack_$x.log" 2>&1 || { bad pack "pack.sh $x: $(tail -1 "$T/pack_$x.log")"; exit 1; }
done
X="bash scripts/engine/xe_box.sh"
if want inline_root; then
  ok=1
  head -c 4096 "$T/b_r3" | grep -q '^# tempolang-bundle: state_files=xe root=r3 elf=' || { ok=0; bad inline_root "pack.sh did not stamp root=r3"; }
  head -c 4096 "$T/b_mem" | grep -q '^# tempolang-bundle: state_files=xe root=mpt_mem elf=' || { ok=0; bad inline_root "pack.sh did not stamp root=mpt_mem"; }
  # the incident: a bundle packed without FULL_R3=1, run with TL_FULL_R3=1
  if SD=$T/sd $X run t1 "$T/b_mem" TL_FULL_R3=1 > "$T/o1" 2>&1; then ok=0; bad inline_root "run took an inline-root bundle"
  elif ! grep -q 'roots inline on the leader' "$T/o1"; then ok=0; bad inline_root "run refused, but not for its root: $(head -c 200 "$T/o1")"; fi
  # an r3 bundle run without TL_FULL_R3=1 roots inline too
  if $X guard-run "$T/b_r3" > "$T/o2" 2>&1; then ok=0; bad inline_root "guard-run took a run without TL_FULL_R3=1"; fi
  [ "$($X guard-run "$T/b_r3" TL_FULL_R3=1 2> /dev/null)" = r3 ] || { ok=0; bad inline_root "guard-run refused the bench's own config"; }
  [ "$(ROOT_INLINE=1 $X guard-run "$T/b_mem" 2> /dev/null)" = mpt_mem ] || { ok=0; bad inline_root "ROOT_INLINE=1 did not let an inline-root row through"; }
  # an unstamped (old) bundle is refused
  printf '#!/bin/sh\n' > "$T/b_old"
  if $X guard-run "$T/b_old" TL_FULL_R3=1 > /dev/null 2>&1; then ok=0; bad inline_root "guard-run took a bundle with no root line"; fi
  # the front itself: TL_FULL_R3=1 on an mpt_mem bundle stops before the node
  if TL_FULL_R3=1 TL_BUNDLE_DIR=$T/unpack "$T/b_mem" node --datadir "$T/none" > "$T/o3" 2>&1; then ok=0; bad inline_root "the front ran TL_FULL_R3=1 on an inline-root bundle"
  elif ! grep -q 'this bundle roots inline' "$T/o3"; then ok=0; bad inline_root "the front stopped, but not for its root: $(head -c 300 "$T/o3")"; fi
  [ $ok = 0 ] || pass "inline_root (run, guard-run, the front)"
fi
if want self_verify; then
  ok=1
  # the producer's own bundle as its verifier
  if $X guard-verify "$T/b_r3" r3 "$T/b_r3" > "$T/v1" 2>&1; then ok=0; bad self_verify "a verifier that is the producer's build passed"
  elif ! grep -q "the producer's own build" "$T/v1"; then ok=0; bad self_verify "refused for another reason: $(cat "$T/v1")"; fi
  # another build, but rooting with r3 like the producer: a producer that
  # roots inline is verified by an r3 verifier; two inline ones share mpt_mem
  if $X guard-verify "$T/b_mem" mpt_mem "$T/b_mem" > /dev/null 2>&1; then ok=0; bad self_verify "an inline producer verified by itself passed"; fi
  [ "$($X guard-verify "$T/b_mem" mpt_mem "$T/b_r3" 2> /dev/null)" = TL_FULL_R3=1 ] || { ok=0; bad self_verify "an inline producer is not verified with r3"; }
  # the bench's case: an r3 producer, verified by another build with mpt_mem
  [ "$($X guard-verify "$T/b_r3" r3 "$T/b_r3b" 2> /dev/null)" = TL_FULL_R3=0 ] || { ok=0; bad self_verify "an r3 producer is not verified with TL_FULL_R3=0"; }
  # VERIFY_SELF=1: a self-check, exit 2
  VERIFY_SELF=1 $X guard-verify "$T/b_r3" r3 "$T/b_r3" > /dev/null 2>&1; [ $? = 2 ] || { ok=0; bad self_verify "VERIFY_SELF=1 did not mark a self-check"; }
  [ $ok = 0 ] || pass "self_verify (own build, same engine, VERIFY_SELF)"
fi
if want bench_self; then
  if CHECK=1 FULL_R3=1 VR3=1 W=$T/bw sh scripts/node-build/bench.sh > "$T/bs" 2>&1; then bad bench_self "CHECK ran a checker with the builder's own r3"
  elif grep -q "CHECK refused: the importing validator would root with r3" "$T/bs"; then pass "bench_self (CHECK with a checker on r3)"
  else bad bench_self "refused for another reason: $(head -c 200 "$T/bs")"; fi
fi
if want bench_chain; then
  ok=1; F=$T/bc; mkdir -p "$F"
  # fakes: keys and load sign nothing; nb's one run (argument 5, chain,
  # must be 2: keep) prints H lines, RESULT, then the kept B/R lines, whose
  # block 2 is BC_B2's; val (and val-mm, the mpt_mem checker) reports
  # catching up to the last B line it read
  printf '#!/bin/sh\necho "k $1 0x0000000000000000000000000000000000000000"\n' > "$F/keys"
  printf '#!/bin/sh\ncat > /dev/null; echo "X 0 0 0x02"\n' > "$F/load"
  cat > "$F/nb" << 'EOF'
#!/bin/sh
cat > /dev/null
h1=0x1111111111111111111111111111111111111111111111111111111111111111
h2=0x2222222222222222222222222222222222222222222222222222222222222222
[ "$5" = 2 ] || { echo "fake nb: chain $5, not 2" >&2; exit 9; }
echo "H 1 $h1"; echo "H 2 $h2"; echo "RESULT fake"
echo "B 0 0x0000000000000000000000000000000000000000000000000000000000000000 0"; echo "R 0x00"
echo "B 1 $h1 0"; echo "R 0x01"; echo "B 2 ${BC_B2:-$h2} 0"; echo "R 0x02"
EOF
  cat > "$F/val" << 'EOF'
#!/bin/sh
awk '$1 == "B" { n = $2; h = substr($3, 3) } END { print "node: caught up to", n, h }'
EOF
  cp "$F/val" "$F/val-mm"
  chmod +x "$F/keys" "$F/load" "$F/nb" "$F/val" "$F/val-mm"
  b() { CHECK=1 BENCH_BIN=$F W=$T/bcw ACCOUNTS=2 PER=1 SIGNERS=1 sh scripts/node-build/bench.sh; }
  if BC_B2=0x3333333333333333333333333333333333333333333333333333333333333333 b > "$T/bc1" 2>&1; then ok=0; bad bench_chain "CHECK imported a chain whose block 2 is not the measured one"
  elif ! grep -q 'bench: CHECK refused: the chain to import is not the measured one: block 2 is 0x3333.* in the imported chain, 0x2222.* in the measured run (tips: imported 2, measured 2)' "$T/bc1"; then ok=0; bad bench_chain "refused for another reason: $(grep -v '^bench: input' "$T/bc1" | head -c 300)"; fi
  b > "$T/bc2" 2>&1 && grep -q '^RESULT check all_ok=1 blocks=2 ' "$T/bc2" || { ok=0; bad bench_chain "CHECK did not take the measured chain: $(head -c 300 "$T/bc2")"; }
  [ $ok = 0 ] || pass "bench_chain (CHECK imports only the measured chain)"
fi
if want doc_cut; then
  ok=1; L=$T/lt; mkdir -p "$L/docs" "$L/tests"
  for f in docs/REAL_STATE.md docs/EXEC_ENGINE.md docs/ARCHITECTURE.md docs/BUGS.md docs/TYPES_LEDGER.md; do cp "$f" "$L/$f"; done
  sh scripts/lint-tree.sh "$L" > /dev/null 2>&1 || { ok=0; bad doc_cut "the lint refused the tree's own docs"; }
  n=$(wc -l < docs/REAL_STATE.md); head -n $((n - 520)) docs/REAL_STATE.md > "$L/docs/REAL_STATE.md"; echo "Measured (dev-georgios, " >> "$L/docs/REAL_STATE.md"
  if sh scripts/lint-tree.sh "$L" > "$T/lc" 2>&1; then ok=0; bad doc_cut "a REAL_STATE.md without its last 520 lines passed"
  elif ! grep -q 'docs/REAL_STATE.md has no end line' "$T/lc"; then ok=0; bad doc_cut "refused for another reason: $(head -c 200 "$T/lc")"; fi
  cp docs/REAL_STATE.md "$L/docs/REAL_STATE.md"
  printf 'a\n<<<<<<< HEAD\nb\n=======\nc\n>>>>>>> topic\n' > "$L/tests/p384.sh"
  if sh scripts/lint-tree.sh "$L" > "$T/lm" 2>&1; then ok=0; bad doc_cut "a merge conflict marker passed"
  elif ! grep -q 'merge conflict markers in: tests/p384.sh' "$T/lm"; then ok=0; bad doc_cut "markers refused for another reason: $(head -c 200 "$T/lm")"; fi
  [ $ok = 0 ] || pass "doc_cut (a cut-off REAL_STATE.md, a merge marker)"
fi
if want doc_append; then
  # rows appended after docs/TYPES_LEDGER.md's end line (8202b934 on):
  # refused with where to put them, and --fix moves them above it
  ok=1; L=$T/la; mkdir -p "$L/docs"
  for f in docs/REAL_STATE.md docs/EXEC_ENGINE.md docs/ARCHITECTURE.md docs/BUGS.md docs/TYPES_LEDGER.md; do cp "$f" "$L/$f"; done
  printf '| a lane row appended at the end of the file |\n' >> "$L/docs/TYPES_LEDGER.md"
  if sh scripts/lint-tree.sh "$L" > "$T/la1" 2>&1; then ok=0; bad doc_append "a row after the ledger's end line passed"
  elif ! grep -q 'docs/TYPES_LEDGER.md has 1 lines after its end line .*add new rows and sections above the end line' "$T/la1"; then ok=0; bad doc_append "refused for another reason: $(head -c 200 "$T/la1")"; fi
  sh scripts/lint-tree.sh --fix "$L" > /dev/null 2>&1
  sh scripts/lint-tree.sh "$L" > /dev/null 2>&1 && grep -q '^| a lane row appended' "$L/docs/TYPES_LEDGER.md" || { ok=0; bad doc_append "--fix did not move the row above the end line"; }
  [ $ok = 0 ] || pass "doc_append (a row after the end line, and --fix)"
fi
if want generic_env; then
  # 3814e95c: tests/node/xe_m1/run.sh took its inputs from ONLY, test.sh's
  # test selector; aa9a8fe0: the tlnet scripts ran a bare BIN
  ok=1; L=$T/ge; mkdir -p "$L/docs" "$L/tests/node/xe_m1" "$L/tests/node/tlnet"
  for f in docs/REAL_STATE.md docs/EXEC_ENGINE.md docs/ARCHITECTURE.md docs/BUGS.md docs/TYPES_LEDGER.md; do cp "$f" "$L/$f"; done
  printf 'set -eu\nINPUTS=\044{ONLY:-all}\n' > "$L/tests/node/xe_m1/run.sh"
  if sh scripts/lint-tree.sh "$L" > "$T/ge1" 2>&1; then ok=0; bad generic_env "a script reading ONLY passed"
  elif ! grep -q 'takes a generic name from the environment.*tests/node/xe_m1/run.sh' "$T/ge1"; then ok=0; bad generic_env "refused for another reason: $(head -c 200 "$T/ge1")"; fi
  rm "$L/tests/node/xe_m1/run.sh"; printf 'V=\044{BIN:-./sx_validator_full}\n' > "$L/tests/node/tlnet/rpc.sh"
  if sh scripts/lint-tree.sh "$L" > "$T/ge2" 2>&1; then ok=0; bad generic_env "a script reading BIN passed"; fi
  [ $ok = 0 ] || pass "generic_env (ONLY, BIN from the environment)"
fi
if want preflight; then
  # cb83d066: test.sh checked only jq, so a host without perl failed far
  # from the cause; gate-preflight.sh names what a group needs first
  P=$T/pf; mkdir -p "$P"
  for t in sh jq awk tar sed mktemp git python3 xxd sha256sum cat head; do x=$(command -v $t) && ln -sf "$x" "$P/$t"; done
  if PATH=$P sh scripts/gate-preflight.sh core > "$T/pf.out" 2>&1; then bad preflight "a host without perl passed the preflight"
  elif grep -q '^needs perl' "$T/pf.out"; then pass "preflight (a host without perl)"
  else bad preflight "refused for another reason: $(head -c 200 "$T/pf.out")"; fi
fi
if want unverified; then
  ok=1; mkdir -p "$T/sd/results"
  printf '{"metric":"tps","value":78114}\n{"metric":"import_ok","value":0}\n{"metric":"import_self","value":0}\n' > "$T/sd/results/a.jsonl"
  printf '{"metric":"tps","value":81291}\n{"metric":"import_ok","value":1}\n{"metric":"import_self","value":1}\n' > "$T/sd/results/b.jsonl"
  printf '{"metric":"root_inline","value":1}\n{"metric":"tps","value":67000}\n{"metric":"import_ok","value":1}\n{"metric":"import_self","value":0}\n' > "$T/sd/results/c.jsonl"
  printf '{"metric":"tps","value":105257}\n{"metric":"import_ok","value":1}\n{"metric":"import_self","value":0}\n' > "$T/sd/results/d.jsonl"
  SD=$T/sd $X show a b c d > "$T/s" 2>&1
  grep -q '^a tps=UNVERIFIED:78114 ' "$T/s" || { ok=0; bad unverified "a failed import's tx/s not UNVERIFIED: $(grep '^a ' "$T/s")"; }
  grep -q '^b tps=SELF:81291 ' "$T/s" || { ok=0; bad unverified "a self-check's tx/s not SELF: $(grep '^b ' "$T/s")"; }
  grep -q '^c tps=INLINE:67000 ' "$T/s" || { ok=0; bad unverified "an inline-root row not INLINE: $(grep '^c ' "$T/s")"; }
  grep -q '^d tps=TL_ONLY:105257 ' "$T/s" || { ok=0; bad unverified "a row only tempolang imported not TL_ONLY: $(grep '^d ' "$T/s")"; }
  [ $ok = 0 ] || pass "unverified (UNVERIFIED, SELF, INLINE, TL_ONLY)"
fi
if want rustreplay; then
  # verify's Rust replay with fakes (no box): a tempo-reth stub, a
  # rust_replay.sh stub copying the result.json RRF names, a node log that
  # finalized block 5; only Rust's replay of all 5 blocks prints tps=N
  ok=1; S=$T/rr; mkdir -p "$S/results" "$S/bin" "$S/bloat1gf/node-devnet"
  printf '#!/bin/sh\necho "Tempo Version: 0.0.0-fake"\n' > "$S/bin/tempo-reth"
  printf '#!/bin/sh\n# tempolang-bundle: elf=0123 root=r3\nexit 0\n' > "$S/bin/tl"
  printf '#!/bin/sh\nmkdir -p "$4"; [ -z "${RRF:-}" ] || cp "$RRF" "$4/result.json"; [ -n "${RRF:-}" ] && grep -q "all_ok.:true" "$RRF"\n' > "$S/bin/rr.sh"
  chmod +x "$S/bin/tempo-reth" "$S/bin/tl" "$S/bin/rr.sh"
  echo '{}' > "$S/bloat1gf/node-devnet/genesis.json"; echo 'F 1 0xaaaa n=5' > "$S/node.log"
  rres() { printf '{"all_ok":%s,"accepted":%s,"blocks":%s,"first_bad":%s,"field":"%s","chain_tip_hash":"%s","wall_s":1,"rust_version":"fake"}\n' "$@" > "$S/$1.$2.$3.json"; echo "$S/$1.$2.$3.json"; }
  for t in tlonly zero bad good nobin; do
    echo x > "$S/results/$t.store"; echo "$S/node.log" > "$S/results/$t.logname"; echo '{"metric":"tps","value":120000}' > "$S/results/$t.jsonl"
  done
  rv() { t=$1; shift; env SD=$S VERIFY_TL=0 VERIFY_RETH=$S/bin/tempo-reth VERIFY_RR=$S/bin/rr.sh "$@" $X verify "$t" > "$T/rv.$t" 2>&1; }
  # 1. a tempolang-only import: a tempolang bundle in Rust's place, and no
  # Rust binary, are refused; VERIFY_TL_ONLY=1 with VERIFY_TL=0 has no
  # verifier left; a row only tempolang imported prints TL_ONLY
  if rv tlonly VERIFY_RETH=$S/bin/tl; then ok=0; bad rustreplay "a tempolang bundle as the Rust verifier passed"
  elif ! grep -q "refused: $S/bin/tl is a tempolang bundle, not Rust tempo" "$T/rv.tlonly"; then ok=0; bad rustreplay "bundle refused for another reason: $(head -c 200 "$T/rv.tlonly")"; fi
  if rv nobin VERIFY_RETH=$S/bin/none; then ok=0; bad rustreplay "a verify without Rust passed"
  elif ! grep -q "refused: no Rust tempo-reth at $S/bin/none" "$T/rv.nobin"; then ok=0; bad rustreplay "no-Rust refused for another reason: $(head -c 200 "$T/rv.nobin")"; fi
  if rv nobin VERIFY_RETH=$S/bin/none VERIFY_TL_ONLY=1; then ok=0; bad rustreplay "VERIFY_TL_ONLY=1 VERIFY_TL=0 passed"
  elif ! grep -q 'refused: VERIFY_TL_ONLY=1 with VERIFY_TL=0 leaves no verifier' "$T/rv.nobin"; then ok=0; bad rustreplay "no-verifier refused for another reason: $(head -c 200 "$T/rv.nobin")"; fi
  printf '{"metric":"import_ok","value":1}\n{"metric":"import_self","value":0}\n' >> "$S/results/tlonly.jsonl"
  # 2. Rust with zero blocks: a store Rust read no block of, and a row that
  # claims rust_import_ok=1 over 0 blocks
  if rv zero RRF=$(rres true 0 0 0 "" ""); then ok=0; bad rustreplay "a Rust replay of 0 blocks passed"
  elif ! grep -q 'FAIL: Rust.s replay of 1..5 accepted 0 of the store.s 0: first bad block 1 (short_chain)' "$T/rv.zero"; then ok=0; bad rustreplay "0 blocks refused for another reason: $(head -c 300 "$T/rv.zero")"; fi
  printf '{"metric":"tps","value":120000}\n{"metric":"verify_n","value":0}\n{"metric":"rust_import_ok","value":1}\n{"metric":"rust_blocks","value":0}\n' > "$S/results/zero0.jsonl"
  # 3. Rust disagrees at block 3's state root, and Rust's tip is not the
  # block the run finalized
  if rv bad RRF=$(rres false 2 5 3 state_root ""); then ok=0; bad rustreplay "a Rust replay that disagrees passed"
  elif ! grep -q 'FAIL: Rust.s replay of 1..5 accepted 2 of the store.s 5: first bad block 3 (state_root)' "$T/rv.bad"; then ok=0; bad rustreplay "disagreement refused for another reason: $(head -c 300 "$T/rv.bad")"; fi
  echo x > "$S/results/tip.store"; echo "$S/node.log" > "$S/results/tip.logname"; echo '{"metric":"tps","value":120000}' > "$S/results/tip.jsonl"
  if rv tip RRF=$(rres true 5 5 0 "" 0xbbbb); then ok=0; bad rustreplay "a Rust tip other than the finalized block passed"
  elif ! grep -q 'first bad block 5 (finalized_hash)' "$T/rv.tip"; then ok=0; bad rustreplay "tip refused for another reason: $(head -c 300 "$T/rv.tip")"; fi
  # 4. Rust replays all 5, its tip the finalized block: verified
  rv good RRF=$(rres true 5 5 0 "" 0xaaaa) || { ok=0; bad rustreplay "Rust's replay of all 5 blocks failed: $(head -c 300 "$T/rv.good")"; }
  SD=$S $X show tlonly zero zero0 bad tip good > "$T/rs" 2>&1
  grep -q '^tlonly tps=TL_ONLY:120000 ' "$T/rs" || { ok=0; bad rustreplay "a tempolang-only import not TL_ONLY: $(grep '^tlonly ' "$T/rs")"; }
  for t in zero zero0 bad tip; do grep -q "^$t tps=UNVERIFIED:120000 " "$T/rs" || { ok=0; bad rustreplay "$t not UNVERIFIED: $(grep "^$t " "$T/rs")"; }; done
  grep -q '^bad .* rust_first_bad=3 .* rust_field=state_root$' "$T/rs" || { ok=0; bad rustreplay "the disagreement's block and field not shown: $(grep '^bad ' "$T/rs")"; }
  grep -q '^good tps=120000 .*verify_n=5 rust_import_ok=1 rust_blocks=5 ' "$T/rs" || { ok=0; bad rustreplay "Rust's full replay lost its tx/s: $(grep '^good ' "$T/rs")"; }
  [ $ok = 0 ] || pass "rustreplay (a tempolang-only import, Rust with 0 blocks, Rust disagreeing, refused as verified)"
fi
if want pack_owner; then
  # root writes anywhere: the case needs a user whose -w can fail
  if [ "$(id -u)" = 0 ]; then pass "pack_owner (skipped as root)"
  else
    mkdir -p "$T/ro"; chmod 555 "$T/ro"
    if STATE_FILES=xe $X pack "$T/ro/bundle" > "$T/po" 2>&1; then bad pack_owner "pack into an unwritable directory passed"
    elif ! grep -q "xe_box: pack: $T/ro is not writable by $(id -un)" "$T/po"; then bad pack_owner "refused for another reason: $(head -c 200 "$T/po")"
    else pass "pack_owner (an unwritable output directory refused up front)"; fi
    chmod 755 "$T/ro"
  fi
fi
exit $fail
