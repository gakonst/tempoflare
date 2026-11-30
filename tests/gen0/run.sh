#!/bin/sh
# gen0's unit tests: persistent packed field cells ("node slot C = N field
# OFF WIDTH", src-tl/gen0.tl). packed.tl's module runs over a stub node
# (stub.tl, drive.tl), its words and metered calls checked, and packed_abi.tl's
# behind the abi (drive_abi.tl), cond.tl's cached condition read
# (drive_cond.tl), acct.tl's account cell (drive_acct.tl), fresh_let.tl's
# fresh lets (drive_fresh_let.tl), pad_whole.tl's whole and kept pads
# (drive_pad_whole.tl), tscalar.tl's transient scalars beside packed cells
# (drive_tscalar.tl), checked.tl's checked narrow reads
# (drive_checked.tl), bool_word.tl's bool reads (drive_bool_word.tl), bytes_arg.tl's host-decoded bytes argument and model
# cell (drive_bytes_arg.tl), input_word.tl's word-wide plain inputs
# (drive_input_word.tl), view_field.tl's field cell views
# (drive_view_field.tl), revert_let.tl's computed revert arguments
# (drive_revert_let.tl), ev_ghost.tl's when on a ghost (drive_ev_ghost.tl),
# abi_host.tl's abi group prelude host (drive_abi_host.tl), hook2.tl's two
# hooks on one op (drive_hook2.tl), ghost6.tl's six ghosts (drive_ghost6.tl),
# ghost12.tl's twelve ghosts, all returned (drive_ghost12.tl), revert3.tl's
# three-word revert from an abi and a metered entry (drive_revert3.tl),
# slot_host.tl's host loads and stores (drive_slot_host.tl),
# input_u64.tl's u64-keyed host input (drive_input_u64.tl), cast.tl's cast
# cells and int16 returns (drive_cast.tl), walk.tl's walk over linked
# records (drive_walk.tl);
# gen0 rejects each bad_*.tl.
# TL0C: the compiler (default seed/tlc). Optional GEN0_BASELINE: an already
# built pre-change gen0 executable; compare all original fixtures byte-for-byte.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd -P)
D=$ROOT/tests/gen0
S=$ROOT/src-tl
TL0C=${TL0C:-$ROOT/seed/tlc}
T=$(mktemp -d "${TMPDIR:-/tmp}/tlgen0.XXXXXX")
trap 'rm -rf "$T"' EXIT INT TERM
fail=0
for f in $S/rt.tl $S/sys.tl $S/u256.tl $S/num.tl $S/lex.tl $S/parse.tl $S/prover.tl $S/check.tl $S/flow.tl $S/errs.tl $S/lin.tl $S/aara.tl $S/costw.tl $S/gen0.tl $S/drivers/gen0.tl; do cat "$f"; printf '\n\034'; done > "$T/gen0.src"
"$TL0C" build0 < "$T/gen0.src" > "$T/gen0" 2> "$T/err" || { echo "FAIL gen0 build: $(head -c 300 "$T/err")"; exit 1; }
chmod +x "$T/gen0"
# run NAME PREFIX DRIVER WHAT: NAME.tl's module over the stub node and DRIVER
run() {
  "$T/gen0" "$D/$1.tl" "$2" > "$T/$1.mod.tl" || { echo "FAIL gen0 $1: gen0 rejects it"; fail=1; return; }
  if [ -n "${GEN0_BASELINE:-}" ] && [ "$1" != input_host ] && [ "$1" != pad_whole ] && [ "$1" != tscalar ] && [ "$1" != checked ] && [ "$1" != bytes_arg ] && [ "$1" != input_word ] && [ "$1" != hook ] && [ "$1" != bool_word ] && [ "$1" != view_field ] && [ "$1" != revert_let ] && [ "$1" != ev_ghost ] && [ "$1" != abi_host ] && [ "$1" != hook2 ] && [ "$1" != ghost6 ] && [ "$1" != ghost12 ] && [ "$1" != revert3 ] && [ "$1" != slot_host ] && [ "$1" != input_u64 ] && [ "$1" != walk ]; then
    # P_rev's out-of-gas check aside (rev_norm.sh), byte for byte
    if ! "$GEN0_BASELINE" "$D/$1.tl" "$2" > "$T/$1.old.tl" || ! { sh "$D/rev_norm.sh" < "$T/$1.old.tl" > "$T/$1.old.n.tl" && sh "$D/rev_norm.sh" < "$T/$1.mod.tl" | cmp -s - "$T/$1.old.n.tl"; }; then
      echo "FAIL gen0 $1: legacy module differs from baseline"; fail=1; return
    fi
  fi
  for f in $S/rt.tl $S/sys.tl $S/exec/word.tl $S/node/pc_lg.tl $T/$1.mod.tl $D/stub.tl $D/$3.tl; do cat "$f"; echo; done > "$T/t.src"
  "$TL0C" build0 < "$T/t.src" > "$T/t" 2> "$T/err" || { echo "FAIL gen0 $1: build: $(head -c 300 "$T/err")"; fail=1; return; }
  chmod +x "$T/t"
  if "$T/t" > "$T/out"; then echo "PASS gen0 $1: $4"; else echo "FAIL gen0 $1: checks (number got want): $(cat "$T/out")"; fail=1; fi
}
run packed tlp drive "persistent packed fields"
run packed_abi tlq drive_abi "packed views, reads, metered entry, struct returns"
run cond tlc0 drive_cond "an if's condition read reused in its branches"
run acct tla drive_acct "an account cell: a packed field of the keyed account's slot, metered"
run acct_write tlw drive_acct_write "mutable account fields: isolation, byte preservation, call order and failures"
run input_host tli drive_input_host "fallible keyed factory host: prefix before code, aliases, order and first error"
run migrate_batch tlm drive_migrate_batch "batch migration count, keyed foreign writes and metered failures"
run arr tlr drive_arr "for loops over an ABI address[] argument, a revert before any write"
run ev tle drive_ev "several events of one op: each element, when, constants and ghosts"
run rb tlb drive_rb "a rollback op: a revert after writes, each write metered"
run fresh_let tlf drive_fresh_let "a fresh let loads its packed word again, other kept words stay"
run stale_ok tls drive_stale_ok "a read of a record word at a new key reloads it (node fresh), one key shares it"
run pad_whole tlh drive_pad_whole "a whole pad cleared by its word's writes from T4, kept before; a kept pad stays, its metered write loads the word again from T4"
run tscalar tlt drive_tscalar "transient scalars beside packed cells: one tload each, a tstore when written"
run view_field tlv drive_view_field "scalar views of field cells: one metered sload, the field right-aligned"
run checked tlk drive_checked "checked narrow reads: Panic(0x11) above the width, metered and unmetered; packed unchecked"
run bool_word tlo drive_bool_word "a bool cell is its stored word's != 0: a whole word or packed byte of 2 reads true"
run input_word tlw drive_input_word "plain inputs as wide as their externs: an address and a bytes32 read whole"
run ev_ghost tlg drive_ev_ghost "an event whose when names a ghost: a log only when the op set it"
run revert_let tlj drive_revert_let "a revert's computed argument: the let at its require, as the error's word"
run abi_host tlu drive_abi_host "an abi group's prelude host: after the input's gas, before n < 4 and the selector; its failure is the call's"
# list.tl: list cells, a scalar view, system N and a raw entry (gen0 accepts
# it; the node runs the generated current_committee module, whose behavior
# tests/node/pcvec/committee.txt checks against the reference)
if "$T/gen0" "$D/list.tl" tll > "$T/list.mod.tl" && grep -q 'fn tll_lset' "$T/list.mod.tl" &&
   grep -q 'fn tll_lst' "$T/list.mod.tl" && grep -q 'return np_uns(153)' "$T/list.mod.tl" &&
   grep -q 'fn tll_do_set(' "$T/list.mod.tl"; then
  echo "PASS gen0 list: list cells, a scalar view, system N, a raw entry"
else
  echo "FAIL gen0 list: gen0 rejects tests/gen0/list.tl or its module lacks a list part"; fail=1
fi
run bytes_arg tlx drive_bytes_arg "a bytes argument decoded by a host before the op, a model cell"
run hook tlo drive_hook "lazy bool host inputs in an unpacked op, a hook at a ghost's write, an emit after the op"
run hook2 tlh2 drive_hook2 "two hooks on one op, both armed, each at its ghost's write"
run ghost6 tlg6 drive_ghost6 "six ghosts, each its own word: a hook on the fifth, the sixth an event's when"
run ghost12 tlg12 drive_ghost12 "twelve ghosts, each its own word, all twelve returned: the last an event's when"
run revert3 tlr3 drive_revert3 "InsufficientBalance(current, amount, token): a cell, a parameter and the account, from the abi and a metered entry"
run slot_host tlsh drive_slot_host "host loads and stores for metered cells: the hosts in place of np_sload and np_sstore, a seed read none, a failure the call's"
run input_u64 tln drive_input_u64 "a u64-keyed lazy bool host input: only where the op reads it, with the key's word"
run cast tlcs drive_cast "cast cells: a whole word and overlapping cast fields beside packed ones, each word loaded once; int16 returns sign-extended"
run walk tlwk drive_walk "a walk over linked records: each link's words read at its own id, metered; an empty list; a failed load mid-walk"
# vec.tl: a vec cell (element i at keccak256(pad32(N)) + i), its view with
# the reference's Panic(0x32) and Panic(0x11), and an address alone in its
# word (field 12 20 whole: written whole, no group load); the node runs the
# generated validator_config module, which tests/node/pcvec/valconf.txt checks
if "$T/gen0" "$D/vec.tl" tlv > "$T/vec.mod.tl" && grep -q 'keccak256(b + 96, 32, b + 64)' "$T/vec.mod.tl" &&
   grep -q 'store8(np_o() + 35, 50)' "$T/vec.mod.tl" && grep -q 'store8(np_o() + 35, 17)' "$T/vec.mod.tl" &&
   ! grep -q 'np_group_load' "$T/vec.mod.tl"; then
  echo "PASS gen0 vec: a vec cell and its view, an address alone in its word"
else
  echo "FAIL gen0 vec: gen0 rejects tests/gen0/vec.tl or its module lacks a vec part"; fail=1
fi
# inner.tl: a map2 cell inside a struct the first map holds (inner K: the
# second map's base is the first map's slot + K, as an Orderbook's bids)
if "$T/gen0" "$D/inner.tl" tlin > "$T/inner.mod.tl" && grep -c 'np_slot_add(b + 96, b + 96, 2);' "$T/inner.mod.tl" | grep -qx 2 &&
   grep -q 'hd_map2(b + 64, b, 32, b + 96);' "$T/inner.mod.tl"; then
  echo "PASS gen0 inner: a map2 cell inside a struct the first map holds"
else
  echo "FAIL gen0 inner: gen0 rejects tests/gen0/inner.tl or its module lacks the inner offset"; fail=1
fi
if "$T/gen0" "$D/record.tl" tlr > "$T/record.mod.tl" && grep -q 'fn tlr_rat(k0: u64)' "$T/record.mod.tl" &&
   grep -q 'let r = vc_rload(b + 300, w);' "$T/record.mod.tl" && grep -q 'let r = vc_rstore(b + 268, b);' "$T/record.mod.tl" &&
   grep -q 'return tlr_oget(d, s, k0, k1);' "$T/record.mod.tl" && grep -c 'tlr_rend(e);' "$T/record.mod.tl" | grep -qx 3 &&
   grep -c 'tlr_rp = 1;' "$T/record.mod.tl" | grep -qx 1; then
  echo "PASS gen0 record: a record loaded and stored whole, its strings kept, a probe op and a once vec cell"
else
  echo "FAIL gen0 record: gen0 rejects tests/gen0/record.tl or its module lacks the record runtime"; fail=1
fi
# recsa.tl: a node record op's string arguments (markers written to its
# string cells and keying a host input), host-built reverts and calldata
# words apart from parameter order (the node runs the generated
# validator_config module's addValidator, which tests/node/pcvec/vc1_add.txt
# checks against the reference)
if "$T/gen0" "$D/recsa.tl" tlrs > "$T/recsa.mod.tl" && grep -q 'var tlrs_sa: \[u8; 64\];' "$T/recsa.mod.tl" &&
   grep -q 'np_need(n, 5) == 0 || vc_str_arg(inp, n, 3, 0, bufaddr(tlrs_sa) + 0) == 0 || vc_str_arg(inp, n, 4, 1, bufaddr(tlrs_sa) + 16) == 0' "$T/recsa.mod.tl" &&
   grep -q 'lr_set(a + 160, np_abi_bool(inp, 2), 0, 0, 0);' "$T/recsa.mod.tl" && grep -q 'return lr_set(d, vc_ip_bad(k0), 0, 0, 0);' "$T/recsa.mod.tl" &&
   grep -q 'if hd_eq(b + 96, b + 288, 32) == 0 && tlrs_rsa(b + 96, b + 288) == 0 {' "$T/recsa.mod.tl" &&
   grep -q 'return vc_rev_inbound();' "$T/recsa.mod.tl" && grep -q 'return vc_rev_outbound();' "$T/recsa.mod.tl"; then
  echo "PASS gen0 recsa: a record op's string arguments, host reverts and calldata words by declaration"
else
  echo "FAIL gen0 recsa: gen0 rejects tests/gen0/recsa.tl or its module lacks the string arguments"; fail=1
fi
# rec.tl: record view cells (node slot C = N rec W word K: element i's word
# K at keccak256(pad32(N)) + W i, a field, a whole word, a string, a hidden
# field), an abi's returns rec G, a view rec .. each over a packed list and
# text cells' views (text.tl: text cells alone, without a record);
# the node runs the generated validator_config_v2_node module, which
# tests/node/pcvec/vc2_records.txt checks against the reference
if "$T/gen0" "$D/rec.tl" tlrc > "$T/rec.mod.tl" && grep -q 'fn tlrc_vrec(i: u64, at: u64)' "$T/rec.mod.tl" &&
   grep -c 'n = tlrc_vstr(b + 32, at + t);' "$T/rec.mod.tl" | grep -qx 1 && grep -q 'hd_copy(o + 108, b + 64 + 4, 20);' "$T/rec.mod.tl" &&
   grep -q 'let g = np_be(b + 64 + 28 - 4 \* (i % 8), 4);' "$T/rec.mod.tl" && grep -q 'return tlrc_vone(tlrc_nw() + 640);' "$T/rec.mod.tl" &&
   grep -q 'return tlrc_veach();' "$T/rec.mod.tl" && ! grep -q 'S_r_key {' "$T/rec.mod.tl" &&
   grep -q 'return tlrc_vtext(5);' "$T/rec.mod.tl" && grep -q 'return tlrc_vtext(9);' "$T/rec.mod.tl" &&
   "$T/gen0" "$D/text.tl" tlx > "$T/text.mod.tl" && grep -q 'return tlx_vtext(1);' "$T/text.mod.tl" &&
   grep -q 'fn tlx_vstr(s32: u64, at: u64)' "$T/text.mod.tl" && ! grep -q 'fn tlx_vrec' "$T/text.mod.tl"; then
  echo "PASS gen0 rec: record view cells, returns rec G, a view rec each and text views"
else
  echo "FAIL gen0 rec: gen0 rejects tests/gen0/rec.tl or text.tl, or a module lacks the record views"; fail=1
fi
# recaddr.tl: a node record's cells as the record views' fields (by
# address; the node runs the generated validator_config module, which
# tests/node/pcvec/valconf_records.txt checks against the reference)
if "$T/gen0" "$D/recaddr.tl" tlra > "$T/recaddr.mod.tl" && grep -q 'fn tlra_vrec(k: u64, at: u64, kf: u64)' "$T/recaddr.mod.tl" &&
   grep -q 'store8(o + 63, hd_iszero(b + 64 + 31, 1) == 0);' "$T/recaddr.mod.tl" && grep -q 'hd_map(b, k + 12, 20, 2);' "$T/recaddr.mod.tl" &&
   grep -q 'let n = tlra_vrec(bufaddr(tlra_vkey), at, 1);' "$T/recaddr.mod.tl" && grep -q 'return tlra_vone(tlra_nw() + ' "$T/recaddr.mod.tl" &&
   grep -q 'hd_copy(o + 108, k + 12, 20);' "$T/recaddr.mod.tl" && grep -q 'let r = vc_rload(b + 300, w);' "$T/recaddr.mod.tl"; then
  echo "PASS gen0 recaddr: a node record's cells as the record views, by address, with a key field"
else
  echo "FAIL gen0 recaddr: gen0 rejects tests/gen0/recaddr.tl or its module lacks the record views"; fail=1
fi
# recop.tl: an op that reads and writes record cells (the op record runtime;
# the node runs the generated validator_config_v2_node module's
# setFeeRecipient, which tests/node/pcvec/vc2_fee.txt checks)
if "$T/gen0" "$D/recop.tl" tlro > "$T/recop.mod.tl" && grep -q 'fn tlro_vld(k0: u64)' "$T/recop.mod.tl" &&
   grep -q 'return tlro_vget(d, s, k0);' "$T/recop.mod.tl" && grep -q 'return tlro_vput(s, k0, v);' "$T/recop.mod.tl" &&
   grep -q 'tlro_vend(e);' "$T/recop.mod.tl" && grep -q 'r = np_store_str(t_acct, b + 32, tlro_vs + 65536 \* 1, tlro_vl\[1\], 1);' "$T/recop.mod.tl" &&
   grep -c 'if tempo_before(Fork.T4) {' "$T/recop.mod.tl" | grep -qx 1; then
  echo "PASS gen0 recop: an op on record cells, the record loaded and stored whole"
else
  echo "FAIL gen0 recop: gen0 rejects tests/gen0/recop.tl or its module lacks the op record runtime"; fail=1
fi
# strarg.tl: an abi op's string argument written to its record's string
# cell (the node runs the generated validator_config_v2_node module's
# setIpAddresses, which tests/node/pcvec/vc2_ip.txt checks), and P_vend
# forgetting the record before its stores (a failed store's call too)
if "$T/gen0" "$D/strarg.tl" tlsa > "$T/strarg.mod.tl" && grep -q 'fn tlsa_vsa(h: u64, t: u64, k: u64)' "$T/strarg.mod.tl" &&
   grep -q 'if np_need(n, 2) == 0 || t_str(inp, n, 1, 0, bufaddr(tlsa_sa) + 0) == 0 {' "$T/strarg.mod.tl" &&
   grep -q 'lr_set(a + 32, 0xffffffffffffff01, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff);' "$T/strarg.mod.tl" &&
   grep -q 'if s == tlsa_S_r_name && tlsa_vsa(w + 32, t, 1) {' "$T/strarg.mod.tl" &&
   grep -A4 'fn tlsa_vend(e: u64)' "$T/strarg.mod.tl" | grep -q 'tlsa_vll = 0;'; then
  echo "PASS gen0 strarg: a string argument written to the op record's string"
else
  echo "FAIL gen0 strarg: gen0 rejects tests/gen0/strarg.tl or its module lacks the string argument"; fail=1
fi
# fields.tl: a fields op's field writes at any record, a base 1 record cell
# and a base 1 list an op pops, and an unsupported revert (the node runs the
# generated validator_config_v2_node module's deactivateValidator, which
# tests/node/pcvec/vc2_deact.txt checks)
if "$T/gen0" "$D/fields.tl" tlrf > "$T/fields.mod.tl" &&
   grep -q 'fn tlrf_vfw(k0: u64, v: u64, k: u64, off: u64, wd: u64, base: u64) -> u64 {' "$T/fields.mod.tl" &&
   grep -q 'return tlrf_vfw(k0, v, 2, 24, 8, 1);' "$T/fields.mod.tl" && grep -q 'if tlrf_vf != 0 && s == tlrf_S_r_at {' "$T/fields.mod.tl" &&
   grep -q 'return tlrf_lget(d, k0);' "$T/fields.mod.tl" && grep -q 'return tlrf_lput(k0, v);' "$T/fields.mod.tl" &&
   grep -q 'return 28 - 4 \* (i % 8);' "$T/fields.mod.tl" && grep -q 'tlrf_vf = 1;' "$T/fields.mod.tl" &&
   grep -A3 'if e == tlrf_E_Empty {' "$T/fields.mod.tl" | grep -q 'return np_uns(150);'; then
  echo "PASS gen0 fields: field writes at any record, base 1 cells, a list's pop, an unsupported revert"
else
  echo "FAIL gen0 fields: gen0 rejects tests/gen0/fields.tl or its module lacks the field writes"; fail=1
fi
# flush.tl: node flush OP CELL, a mid-op store of the packed word kept
# loaded, and a numeric metered host input in a packed program, which
# flushes the pending word first (the node runs the generated
# validator_config_v2_node module's initializeIfMigrated, which
# tests/node/pcvec/vc2_init.txt checks)
if "$T/gen0" "$D/flush.tl" tlfl > "$T/flush.mod.tl" && grep -q 'fn tlfl_pstore() -> u64 {' "$T/flush.mod.tl" &&
   grep -A4 'if tlfl_pf == 1 && s == tlfl_S_owner {' "$T/flush.mod.tl" | grep -q 'return tlfl_pstore();' &&
   grep -B6 'let r = t_word(k0, tlfl_nw() + 800);' "$T/flush.mod.tl" | grep -q 'tlfl_pflush();' &&
   grep -c 'tlfl_pf = 1;' "$T/flush.mod.tl" | grep -qx 2; then
  echo "PASS gen0 flush: a mid-op store kept loaded, a numeric metered host input in a packed program"
else
  echo "FAIL gen0 flush: gen0 rejects tests/gen0/flush.tl or its module lacks the mid-op store"; fail=1
fi
for b in "$D"/bad_*.tl; do
  if "$T/gen0" "$b" tlp > /dev/null 2> "$T/err"; then
    echo "FAIL gen0 accepts $(basename "$b")"; fail=1
  else
    status=$?
    case "$(basename "$b")" in
      bad_input_host_*|bad_input_wide_*|bad_hook_*|bad_acct_mut_*|bad_acct.tl|bad_pad_*|bad_list_*|bad_bytes_*|bad_model_*|bad_vec_*|bad_whole_*|bad_view_field_*|bad_record_*|bad_rec_*|bad_revert_let_*|bad_abi_host_*|bad_flush_*|bad_ghost_*|bad_revert_args_*|bad_slot_host_*|bad_op_*)
        # These must reach binding validation, not fail the ledger checker.
        if [ "$status" -ne 4 ]; then
          echo "FAIL gen0 $(basename "$b"): exit $status, wanted binding rejection 4"; fail=1; continue
        fi ;;
    esac
    # #672's shape stops at the packed cell's line, naming the unused bytes
    if [ "$(basename "$b")" = bad_pad_unused.tl ] && ! grep -q '^gen0: line 19: the packed word of typ has bytes no cell holds' "$T/err"; then
      echo "FAIL gen0 bad_pad_unused.tl: wanted line 19's unused-bytes error, got: $(head -c 300 "$T/err")"; fail=1; continue
    fi
    # a pad on a word no packed cell holds, a pad over a cell's bytes and an op
    # named as the runtime's own function each say so
    case "$(basename "$b")" in
      bad_pad_single.tl) want='^gen0: line 19: node pad on slot .1.: no packed cell holds its word' ;;
      bad_pad_overlap.tl) want='node pad on slot .*overlaps its word.s cell .admin.' ;;
      bad_op_get.tl) want='^gen0: line [0-9]*: op .get. is named as gen0.s runtime tlp_get' ;;
      bad_op_fp.tl) want='^gen0: line [0-9]*: op .fp_move. is named as the footprint function of another op' ;;
      *) want= ;;
    esac
    if [ -n "$want" ] && ! grep -q "$want" "$T/err"; then
      echo "FAIL gen0 $(basename "$b"): wanted its message, got: $(head -c 300 "$T/err")"; fail=1; continue
    fi
    # a revert's let must be set on every path to its require
    case "$(basename "$b")" in bad_revert_let_*)
      if ! grep -q 'error\[revert_let\]: TooBig reverts with let .d.' "$T/err"; then
        echo "FAIL gen0 $(basename "$b"): wanted error[revert_let], got: $(head -c 300 "$T/err")"; fail=1; continue
      fi ;;
    esac
    echo "PASS gen0 rejects $(basename "$b")"
  fi
done
# Footprints (fp.sh): their flags, depths and slots as fp.golden, and the
# fuzz of fp.tl, fp2.tl and tip20_core.tl (FP_MUT=1 there: the mutants).
TL0C="$TL0C" GEN0="$T/gen0" sh "$D/fp.sh" || fail=1
# Reuse the typed-read gate, including both native error-status checks.
TL0C="$TL0C" GEN0_BASELINE="${GEN0_BASELINE:-}" sh "$D/typed_read.sh" || fail=1
exit $fail
