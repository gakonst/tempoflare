#!/bin/sh
# Memory bounds against configurations (tl0c/mem.tl, scripts/mem-config.sh):
# xe in memory (STATE_FILES=xe) sizes its state tables from the state dump
# (node/state_full.tl prestate_bloat_presize: slots = 2^24 + B/64 + B/640
# for a dump of B bytes; accounts, codes and code bytes at st_init's
# defaults). bloat10gf (B = 10 GiB, 201,326,592 slots) was OOM-killed at
# start-up under MEM_CAP=24G (docs/REAL_STATE.md): its slot slab alone is
# past the cap, and the bound's input terms say so (over). bloat1gf (B = 1
# GiB) ran: its input terms fit; the rest of the bound is finite but far
# above the cap (the RPC front's and the run phase's terms, docs/
# ARCHITECTURE.md "Memory bounds"), so the whole bound does not prove it.
# xe over disk3 (STATE_FILES=xe XE_COLD=disk3) at bloat75gf 150k under
# MEM_CAP=24G, whose warm phase was OOM-killed (docs/REAL_STATE.md, X2 at
# 386fc444): TL_V3_RT_MIB is a sixth of the cgroup, 4096, and the table's
# four @mem_fill mappings count at their capacities from it (8.1 GB of
# slot entries, 1.4 GB of account entries, 0.6 GB of index cells: 10.15 GB
# of 27.6 GB mapped). With the data segment (18.8 GB, r3_pw's 16 GiB pool
# counted whole) that is over 24 GiB: the configuration cannot be proven
# to fit, the slot entries the largest input term; the rest of the bound
# is finite but far above the cap. r3's node pool (r3_pw, claimed by its
# bump r3_top) counts at r3_units' range, 2^27 units of 128 bytes (17.2
# GB, then the largest term): no run measured X2's r3 pool.
# The same configuration's process tree (TREE=1, "mem tree" lines): the
# cgroup holds main's process and its forked children, each of which may
# write its copy of the parent's private pages: the data segment (2.1 GB
# without r3_pw) and the private maps' input terms per child, r3's claimed
# pool among them at its resident form (128 bytes a unit of r3_units: a
# child writes only what its bump bounds), so the tree's fixed parts and
# input terms are over the cap (xe_d3_75g_tree: over, r3_units in the
# copy-on-write form); what leaves the tree without a bound beside that is
# listed ("tree why": forks whose count has no bound, child blocks that
# can leave).
# usage: tests/mem/run.sh   ($TL0C: the compiler, default seed/tlc)
set -u
TL0C=${TL0C:-$PWD/seed/tlc}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export C0_TLC=$TL0C C0_OUT=$T/xe
STATE_FILES=xe sh scripts/node-devnet/build-validator.sh "$PWD/tests/node/check0/run.sh" "$T/b" > /dev/null 2>&1
"$TL0C" mem0 < "$T/xe.tl" > "$T/xe.mem" 2>&1 || :
cap=25769803776
f=0
d=$((16777216 + 10737418240 / 64 + 10737418240 / 640))
sh scripts/mem-config.sh "$T/xe.mem" $cap accounts=4194304 slots=$d codes=262144 code_bytes=1073741824 rpc_ring=6442450944 > "$T/10" 2>&1
c=$?
if [ $c = 1 ] && grep -q '^over: .*largest: maps slots' "$T/10"; then echo "PASS mem/bloat10gf ($(grep '^over' "$T/10"))"; else echo "FAIL mem/bloat10gf: exit $c: $(tail -n 1 "$T/10")"; f=1; fi
d=$((16777216 + 1073741824 / 64 + 1073741824 / 640))
sh scripts/mem-config.sh "$T/xe.mem" $cap accounts=4194304 slots=$d codes=262144 code_bytes=1073741824 rpc_ring=6442450944 > "$T/1" 2>&1
c=$?
if [ $c = 3 ] || [ $c = 0 ] || { [ $c = 1 ] && grep -q '^over: the bound is ' "$T/1"; }; then echo "PASS mem/bloat1gf ($(tail -n 1 "$T/1"))"; else echo "FAIL mem/bloat1gf: exit $c: $(tail -n 1 "$T/1")"; f=1; fi
export C0_OUT=$T/xd3
STATE_FILES=xe XE_COLD=disk3 sh scripts/node-devnet/build-validator.sh "$PWD/tests/node/check0/run.sh" "$T/b3" > /dev/null 2>&1
"$TL0C" mem0 < "$T/xd3.tl" > "$T/xd3.mem" 2>&1 || :
sh scripts/mem-config.sh "$T/xd3.mem" $cap TL_V3_RT_MIB=4096 rpc_ring=6442450944 r3_units=134217728 > "$T/75" 2>&1
c=$?
if [ $c = 1 ] && grep -q '^fill v3t_sslab 8120176639 ' "$T/75" && grep -Eq '^over: .*largest: maps (v3t_smaxn|r3_units)' "$T/75"; then echo "PASS mem/xe_d3_75g ($(grep '^fill v3t_sslab' "$T/75"); $(grep '^over' "$T/75"))"; else echo "FAIL mem/xe_d3_75g: exit $c: $(tail -n 1 "$T/75")"; f=1; fi
TREE=1 sh scripts/mem-config.sh "$T/xd3.mem" $cap TL_V3_RT_MIB=4096 rpc_ring=6442450944 r3_units=134217728 > "$T/75t" 2>&1
c=$?
if [ $c = 1 ] && grep -q "^over: the tree's input terms" "$T/75t" && grep -q '^mem tree cow form maps .* 128 \* r3_units' "$T/xd3.mem" && ! grep -q '^tree cow data .*r3_pw' "$T/75t"; then echo "PASS mem/xe_d3_75g_tree ($(grep -c '^tree child ' "$T/75t") forked children, $(grep -c '^tree why ' "$T/75t") causes without a bound; $(grep '^over' "$T/75t" | cut -c1-200))"; else echo "FAIL mem/xe_d3_75g_tree: exit $c: $(tail -n 1 "$T/75t")"; f=1; fi
exit $f
