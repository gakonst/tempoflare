#!/bin/sh
# Memory bounds (docs/ARCHITECTURE.md, "Memory bounds"; tl0c/mem.tl):
# scripts/mem-meter.sh runs tlc mem0 over the test driver programs and the
# node builds. mem_bounded: driver programs whose whole process bound is
# finite (it only rises); mem_node_causes: the sites that leave a node
# build's mappings without a bound (it only falls); mem_resident: the node
# builds' fixed mappings counted at their fill counter's capacity, not
# their size (@mem_fill claims that hold; it only rises); mem_tree_bounded:
# driver programs whose process tree bound ("mem tree": the parent and its
# forked children with their copy-on-write pages) is finite (it only
# rises); mem_tree_causes: what leaves the node builds' trees without a
# bound ("mem tree why": a fork count with no bound, a child block that can
# leave, a fork with no child block; it only falls). Ratchets: the
# "Memory ratchet:" lines.
set -eu
out=$(TL0C=${TL0C:-seed/tlc} sh scripts/mem-meter.sh)
echo "$out"
b=$(echo "$out" | sed -n 's/^mem programs \([0-9]*\) bounded \([0-9]*\)$/\2 \1/p')
c=$(echo "$out" | sed -n 's/^mem builds [0-9]* bounded [0-9]* mapping_causes \([0-9]*\) .*/\1/p')
nb=$(echo "$out" | sed -n 's/^mem builds [0-9]* bounded \([0-9]*\) .*/\1/p')
ne=$(echo "$out" | sed -n 's/^mem escapes \([0-9]*\)$/\1/p')
r=$(echo "$out" | sed -n 's/^mem resident \([0-9]*\)$/\1/p')
tb=$(echo "$out" | sed -n 's/^mem tree programs \([0-9]*\) bounded \([0-9]*\)$/\2 \1/p')
tc=$(echo "$out" | sed -n 's/^mem tree builds [0-9]* bounded [0-9]* causes \([0-9]*\)$/\1/p')
[ -n "$b" ] && [ -n "$c" ] && [ -n "$nb" ] && [ -n "$ne" ] && [ -n "$r" ] && [ -n "$tb" ] && [ -n "$tc" ] || { echo "mem.sh: scripts/mem-meter.sh printed no totals" >&2; exit 1; }
set -- $b
echo "meter mem_bounded $1 programs of $2 with a proven finite memory bound (tlc mem0)"
echo "meter mem_node_causes $c sites leaving a node build's mappings without a bound"
echo "meter mem_node_bounded $nb node builds of 5 with a finite proven bound (tlc mem0's mem total)"
echo "meter mem_escapes $ne @mem_once and @mem_grow escapes in src-tl"
echo "meter mem_resident $r node fixed mappings with a resident bound (@mem_fill)"
set -- $tb
echo "meter mem_tree_bounded $1 programs of $2 with a finite process-tree bound (tlc mem0's mem tree)"
echo "meter mem_tree_causes $tc causes leaving a node build's process tree without a bound (mem tree why)"
