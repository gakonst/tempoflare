# Paced merges for datadir v2 (TL_V2M_PACE, A2 of docs/EXEC_ENGINE.md idea 6)

Status: spec for W2 (store/v2_merge.tl, v2_wal.tl, v2_root.tl, v2_delta.tl are W2's files). Nothing here is built.
The measurements it rests on are A0's (the stager's "X merge", "X settle" and "X n=" lines, docs/engine/disk3.md
section 11).

## Problem

A merge is all at once: `v2m_after` forks one child at K = 32 finalized layers (or half the layer budget, or a quarter
of the WAL) that rewrites every layer as one batch, rewrites the whole meta chain, syncs and flips the superblock;
the stager then adopts all of it at once (`v2m_adopt`: the superblock, the meta chain, every index chunk, the free
list), finalizing nothing meanwhile, and every forked reader reloads the whole index at its next advance. Both
grow with the store and with the write rate: 0.4-0.5 s of adoption at 10 GiB, 0.6-1.3 s at 75 GiB, merges of
2-10 s at 75 GiB, 10-25x more bytes per merge at 1M tx/s (est.).

## What A0 measured (docs/REAL_STATE.md, "Stager timings and the streamed settle", N=1 per cell)

At 150k the stager's longest finalize-to-finalize gap while entries waited is 22.2 s on bloat75gf and 6.6 s on
bloat10gf, and the longest merge child runs 24.2 s and 8.8 s: `v2m_after` waits for a merge that is still running
once the finalized layers reach 4K (the stall wait), and at 75 GiB that merge is slow. Adoption itself is 500 ms p50
and 780 ms max at 75 GiB, 110 ms and 276 ms at 10 GiB. Merges write 1.75-1.9 KB per transaction at 150k and
12.6 KB under the cold-heavy load. So the paced merge (bounded work per block) matters more than step 1, which
removes only the adoption; step 1 is still the cheaper change and comes first only if a run shows adoptions on the
critical path. Until then, the stall wait is the target: build the paced merge's beat first.

## Step 1: adoption by handoff (TL_V2M_HANDOFF, no format change)

Most of an adoption is re-reading what the child already had: `v2m_parse` reads and checks every index chunk
(`v2_pget`, `v2x_load_chunk`), marks every data page each entry names (`v2_mark`), and `v2m_free` walks every
page to rebuild the free list. That is O(store), not O(merge). Skipping the chunks a merge left alone would not
help: at 10 GiB the index is about 2.6M pages in about 21k chunks of 126 entries, at 75 GiB about 20M pages in
160k chunks *(calc: state bytes / 4 KiB / 126)*, and a 32-block merge rewrites pages under nearly every chunk.

So the child hands its result over instead of the stager reading it back:

- The index's directory and chunk buffers (`v2x_dir`, `v2x_cb`) become two MAP_SHARED generations mapped at
  open, before any fork. The stager and its readers use generation g % 2; the child writes g + 1 into the other
  one (its copy-on-write view of g is its input). The other buffer is free once no reader slot holds g - 1, the
  epoch rule `v2e_min` already applies to pages.
- The child also writes, in a shared word block, the pages it allocated from the free list and the pages it
  retired (with the generation that retires them). The stager allocates no page between fork and adoption, so
  the new free list is the old one less the allocated pages, plus the retired pages whose tag is below emin. (To check first, as a halt in the prototype: `v2_np` and
  `v2_nfl` unchanged between `v2m_start` and `v2m_adopt`.)
- `v2m_adopt` then checks the superblock (as today), checks each changed chunk's checksum against the directory
  the child wrote (the chunks it marked dirty, not all of them), flips the generation word and applies the free-list
  delta: O(pages the merge wrote). Readers' `v2e_advance` flips the same word instead of reloading the index.
- Recovery and the format do not change: the superblock, the meta chain and the chunks on disk are what they are
  today, and a restart parses them as now.
- Tests: tests/store/v2_dst.sh with TL_V2M_HANDOFF=1 alike to 0 (same roots, same free-list size at each adoption,
  compared in a debug line); canaries, each caught: a child that leaves one allocated page off its list (the page
  is handed out twice; the next merge's checksum check fails), a reader that flips to g + 1 before the stager
  adopts.

This removes the adoption stall (0.4-0.5 s at 10 GiB, 0.6-1.3 s at 75 GiB; the X lines' ad_us measure it per
adoption) without pacing the merge. The paced merge below then bounds the merge's own cost per block, and with
slices the handoff carries only the flipped slices' runs.

## Design

**Bar and beats.** A bar is K finalized blocks (v2w_kk, 32); each finalization is a beat. The key space splits into
S slices (TL_V2M_SLICES, default 32 = K). The slice of a record is the top log2(S) bits of
`key XOR H(owner)` (owner 0, the account trie: of the key itself), so every trie's keys spread over every slice.
A trie whose bucket depth D has 4D >= log2(S) bits keeps each bucket inside one slice (a bucket is the run under a
D-nibble key prefix, and XOR with a per-owner constant keeps prefixes together). A smaller trie (4D < log2(S), D = 0
included) belongs whole to the slice of the top bits of H(owner).

**Per-layer slice counts.** At finalization v2 counts each layer's account and slot entries per slice (S u32 in the
layer's table entry, 128 bytes at S = 32; the stager's `v2g_buckets` already walks each entry's buckets).

**Quota.** At a bar's first beat the merger sums the entries of the layers the previous bar left (input I) per slice;
each beat's quota is `div_ceil(input left, beats left)` (TigerBeetle's `compact_trees_start` rule), counted in
entries, so it is deterministic. A beat takes whole slices in round-robin order until its quota is met; a slice
is never split across beats.

**One beat** (the persistent merger process below), for each slice s it takes, through block t (the bar's last
block): stage the slice's entries of every layer <= t over the pages (the overlay off for that slice), write its
dirty buckets copy-on-write into pages reserved at the bar's start, write the slice's index run and the TT pages of
the buckets it rewrote, sync the data, then append a manifest record "slice s merged through t: index run at
pages X, TT pages Y" and write the superblock naming the new manifest head; sync. That is the flip of one slice.
A beat with no slices left (quota met) does nothing.

**Manifest in place of the whole meta chain.** The superblock names a manifest: per slice its index run (pages)
and its mark t_s, then the codes, the live tries' TT pages and the top table (as the meta chain holds them now).
Index entries stay 24 bytes (owner k1 | first key k2 | page id | checksum) but each slice has its own sorted run,
so a lookup computes the slice first, then binary-searches that run, and an adoption reloads only the runs of the
flipped slices: ~1/S of today's index per beat (est. 20-40 ms at 75 GiB against 0.6-1.3 s).

**Reads.** A lookup in slice s reads the layers newer than t_s (newest first), then the pages. A layer is dropped
once every slice is past it, so live layers stay under two bars (a fixed memory bound: today's 4K+ worst case
becomes 2K). The WAL position the superblock names is the one after min(t_s): recovery replays from there and the
replay rebuilds the layers above each slice's mark.

**Summaries and the root check.** Under given roots the summaries above the bucket depth (RAM, the top table)
describe the superblock's state; with slices at different marks that is no single block's state. So the top table
and the RAM summaries change only at a bar's end, when every slice is through the bar's last block T: the merger
then roots the pages (installing r3's bucket records, as flat merges do now) and checks T's given root
(V2_HALT + 23 on a mismatch; the every-16th full re-root stays, exit 119). Level-D summaries (TT pages, one per
bucket) are per slice and flip with it.

**Reservation.** At the bar's start the merger reserves from the free list the pages the bar may write: the previous
bar's dirty buckets per slice times their pages, plus the index runs and TT pages, times 1.25; a beat never searches
the free list. Pages a beat retires join the free list only at the bar's end and only once every pinned reader
holds a later generation (the epoch rule, unchanged).

**Where it runs.** A persistent merger process forked at open beside the stager (fork per beat would cost the
stager's page tables each time). It owns the page file's writes, the authoritative index and the free list; it
reads the layers from the shared delta ring (v2l_ar, already MAP_SHARED) under a reader pin of its own. The stager
posts "beat b: through layer id L" in a shared word after each finalization; the merger answers "slices flipped:
mask, generation g". The stager's adoption is then only: reload those slices' index runs, drop layers every slice
passed, publish the view. Readers do the same at their next advance.

**r3 restarts.** New workers fork over the pages at the slices' marks; the catch-up streams, per layer, only the
entries of slices whose mark is below that layer's block (`v3p_catchup` with a slice filter). With A1
(TL_D3X_SETTLE=stream) this needs no merge at all; `d3x_r3_settle` waits for at most the current beat.

## Knobs

TL_V2M_HANDOFF=1 (step 1, default 0), TL_V2M_PACE=1 (default 0: today's all-at-once merge), TL_V2M_SLICES (32). With PACE=0 the manifest still has one
slice (the whole index), so the format is one format.

## Tests (before the box)

- tests/store/v2_dst.sh with TL_V2M_PACE=1: power loss at every disk op of a beat (each data write, the data sync,
  the manifest append, the superblock write, its sync), the reopened store at a committed block's root and alike
  to the model; a bar end with the root check.
- Canaries, each caught: a slice flipped before its pages sync (the beat's data sync skipped; power loss after the
  flip must find a torn slice), a lookup that skips a slice's newer layers (reads the pages first), a layer dropped
  while one slice's mark is below it, a beat that splits a slice.
- tests/node/state_disk3's stager section (merges every block and every 32, restarts in both settle modes) alike
  to full mode with TL_V2M_PACE=1.

## A/B (box, N=3 interleaved)

TL_V2M_PACE=1 against 0, S = 32, at 50k and 150k on bloat10gf and bloat75gf, and cold-heavy: tx/s, block p50/p99,
RPC polls over 200 ms summed per phase, adoption ms p99 (the X lines' ad_us), bytes written per transaction (X merge
wb), the merger's CPU. Pass: at 75 GiB block p99 within 1.5x of p50 and no poll over 500 ms; at 10 GiB tx/s within
1% of base or better.
