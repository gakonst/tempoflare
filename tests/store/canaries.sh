#!/bin/sh
# Store canaries (src-tl/store/drivers/store_canaries.tl): incremental
# state root vs a full rebuild after a second commit (fixed slot set and
# randomized) and RLP declared lengths bounded by the input. Then each
# mutant below is applied to a temporary copy of the store file it names,
# the canaries are rebuilt against it, and at least one of them must fail:
# that shows the canary catches the behaviour it guards.
# Usage: sh tests/store/canaries.sh [root_dst_seeds]   (default 50)
#   TLC selects the compiler (default tests/store/tlc, the seed).
set -u
cd "$(dirname "$0")/../.."
TLC=${TLC:-tests/store/tlc}
SEEDS=${1:-50}
T=${TMPDIR:-/tmp}/tl-store-canaries.$$
mkdir -p "$T"
trap 'rm -rf "$T"' EXIT
S=src-tl/store
fail=0
run() { i=0; while :; do "$@" && return 0; rc=$?; { [ $rc -ne 126 ] || [ $i -ge 5 ]; } && return $rc; i=$((i+1)); sleep 0.2; done; }

# build OUT DIR: the canary driver from the store files (and rlp.tl)
# in DIR.
build() {
    "$TLC" build0 src-tl/units.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl $2/rlp.tl $2/mpt.tl $2/mpt_mem.tl \
        $2/state_root.tl $2/lines.tl $2/kv_rng.tl $2/state.tl $2/state_r3_none.tl \
        $S/drivers/store_canaries.tl -o "$1.sc" >/dev/null 2>&1 || return 1
}

# check OUT: runs every canary, printing its line unless QUIET; the last
# line is "failed:" and the canaries that failed (none when all passed).
check() {
    bad=
    for m in root "root_dst $SEEDS 12" rlp; do
        out=$(run "$1.sc" $m 2>&1) || bad="$bad ${m%% *}"
        [ -n "${QUIET:-}" ] || echo "store canary $out"
    done
    echo "failed:$bad"
}

mkdir -p "$T/src"
cp $S/*.tl src-tl/rlp.tl "$T/src/"
build "$T/base" "$T/src" || { echo "store canaries build FAILED"; exit 1; }
res=$(check "$T/base")
echo "$res" | sed '$d'
bad=$(echo "$res" | tail -n 1 | sed 's/^failed://')
[ -z "$bad" ] || { echo "store canaries FAILED:$bad"; fail=1; }

# mutant NAME FILE PERL: FILE (src-tl/store's, or src-tl/rlp.tl) edited by
# perl -0pe PERL.
mutant() {
    name=$1 file=$2 expr=$3
    d=$T/m_$name
    mkdir -p "$d"
    cp "$T"/src/*.tl "$d/"
    perl -0pe "$expr" "$T/src/$file" > "$d/$file"
    if cmp -s "$T/src/$file" "$d/$file"; then echo "store mutant $name: FAIL (edit did not apply)"; fail=1; return; fi
    build "$d/bin" "$d" || { echo "store mutant $name: FAIL (does not build)"; fail=1; return; }
    caught=$(QUIET=1 check "$d/bin" | tail -n 1 | sed 's/^failed://')
    if [ -n "$caught" ]; then echo "store mutant $name: caught by$caught"; else echo "store mutant $name: FAIL not caught"; fail=1; fi
}

# The incremental trie descends into an extension whose path merely shares
# a prefix with the key (not all of it), skipping the split for the new leaf.
mutant ext_prefix_descend mpt_mem.tl 's/if t == MmKind\.Ext && c == pl \{/if t == MmKind.Ext && c > 0 {/'
# An insert does not invalidate the cached references on its path, so the
# root keeps reflecting the pre-insert trie.
mutant insert_keeps_cached_ref mpt_mem.tl 's/(let t = MmKind\(load64\(s\)\);\n)    store64\(s \+ 8 \* MM_DIRTY, 1\);\n(    if t == MmKind\.Branch \{)/$1$2/'
# A leaf's new value goes in its old buffer even when it is longer than
# the buffer, over whatever the pool holds after it.
mutant value_reuse_overflow mpt_mem.tl 's/if vp == wadd\(n, MM_VIO\) \|\| wadd\(vl, 8\) \/ 8 > wadd\(load64\(s \+ 8 \* MM_VL\), 8\) \/ 8 \|\| vp < mm_cow_lim \{/if vp == wadd(n, MM_VIO) || vl > 1048576 || vp < mm_cow_lim {/'
# The sync's prefault frees the pool from its start instead of populating
# the pages above the high-water mark (live nodes read back as zero).
# (Anchored on mm_prefault's own call: mm_cow_pop's comes first and the
# canaries fork no root processes, so path copying never runs there; and
# mm_madv lets MADV_DONTNEED (4) through.)
mutant prefault_frees_live mpt_mem.tl 's/mm_madv\(lo, hi - lo, 23\);\n    mm_popd = hi;/mm_madv(mm_pool, wsub(hi, mm_pool), 4);\n    mm_popd = hi;/; s/if adv != 10 && adv != 11 && adv != 23 \{/if adv != 4 && adv != 10 && adv != 11 && adv != 23 {/'
# Path copying copies a branch as a leaf (its upper children are lost).
mutant cow_branch_short mpt_mem.tl 's/    let sz = mm_nsz\(MmKind\(load64\(s\)\)\);\n    mm_pp/    let sz = 128;\n    mm_pp/'
# The batched flush encodes a height's nodes before the hashes of the
# height below are written (parents embed stale child references).
# A rebuild's grouped insert loses slots (every one lands on the first).
mutant compact_group_scatter state.tl 's/store64\(st_srt2_at\(at\), s\);/store64(st_srt2_at(at), load64(st_srt_at(0)));/'
# A parallel rebuild's subtries keep their first nibble (keys of 64, not 63).
mutant par_subtrie_nibble state.tl 's/mm_put\(st_nibbles\(s2 \+ ST_S_HSLOT\) \+ 1, 63, /mm_put(st_nibbles(s2 + ST_S_HSLOT), 64, /'
mutant flush_level_order mpt_mem.tl 's/        mm_hash_batch\(\);\n        lo = hi;/        lo = hi;/'
# The sync's key-ordered pass loses records (every one lands on the first).
mutant sync_order_scatter state.tl 's/store64\(st_cell\(st_dsrt, ST_D_CAP, at\), e\);/store64(st_cell(st_dsrt, ST_D_CAP, at), load64(src));/'
# A branch's batched child hashes are never computed (its references keep
# whatever the scratch held).
mutant branch_batch_unhashed mpt.tl 's/        keccak256_many\(nq, qs, ql, qd\);\n//'
# The sort merges nothing: every input is taken as one ascending run.
mutant sort_one_run mpt.tl 's/if mpt_cmp\(prev, cur\) > 1 \{/if mpt_cmp(prev, cur) > 2 {/'
# An in-place encoding's list header is written where the encoding does
# not start (the reference hashes from the payload's first bytes).
mutant enc_in_offset mpt_mem.tl 's/    mm_eo = 3 - h;/    mm_eo = 0;/'
# A clean child's inline reference loses its last byte.
mutant inline_ref_short mpt_mem.tl 's/                    store8\(out \+ p \+ 32, load8\(r8 \+ 32\)\);\n//'
# An in-place path's string header counts one byte too many.
mutant hp_inplace_len mpt_mem.tl 's/    store8\(h, 0x80 \+ o\);/    store8(h, 0x81 + o);/'
# RLP: the declared length is not checked against the bytes present.
mutant rlp_no_len_bound rlp.tl 's/    if off > n \|\| len > n - off \{/    if off > n {/'
# (A bound computed as off + len cannot wrap here: rlp.tl rejects length
# fields over 7 bytes, so it would be an equivalent mutant.)
# RLP: no nesting bound (the walk's stack and both depth checks raised).
mutant rlp_no_depth_bound rlp.tl 's/\[u64; 1026\]/[u64; 2097154]/g; s/if d > 1024 \{/if d > 2097152 {/; s/d > 1025 \{/d > 2097153 {/'

[ $fail -eq 0 ] && echo "store canaries: all ok" || echo "store canaries: FAILED"
exit $fail
